use chrono::{DateTime, Utc};
use sqlx::PgPool;

use super::unavailable;
use crate::domain::advisory::{
    Advisory, Position, Severity, Source,
    ports::{AdvisoryRepository, RepositoryError},
};

#[derive(Debug, Clone)]
pub struct PgAdvisoryRepository(PgPool);

impl PgAdvisoryRepository {
    pub fn new(pool: PgPool) -> Self {
        Self(pool)
    }
}

impl AdvisoryRepository for PgAdvisoryRepository {
    async fn position(
        &self,
        source: Source,
        start: DateTime<Utc>,
    ) -> Result<Position, RepositoryError> {
        sqlx::query(
            "INSERT INTO positions (source, started_at, read_until) VALUES ($1, $2, $2)
             ON CONFLICT DO NOTHING",
        )
        .bind(source.as_str())
        .bind(start)
        .execute(&self.0)
        .await
        .map_err(unavailable)?;
        let (started_at, read_until) =
            sqlx::query_as("SELECT started_at, read_until FROM positions WHERE source = $1")
                .bind(source.as_str())
                .fetch_one(&self.0)
                .await
                .map_err(unavailable)?;
        Ok(Position {
            started_at,
            read_until,
        })
    }

    async fn record(
        &self,
        source: Source,
        position: Position,
        until: DateTime<Utc>,
        advisories: &[Advisory],
    ) -> Result<Vec<String>, RepositoryError> {
        let mut transaction = self.0.begin().await.map_err(unavailable)?;
        let moved = sqlx::query(
            "UPDATE positions SET read_until = $3, updated_at = now()
             WHERE source = $1 AND read_until = $2",
        )
        .bind(source.as_str())
        .bind(position.read_until)
        .bind(until)
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        if moved.rows_affected() == 0 {
            return Err(RepositoryError::AlreadyRead);
        }
        let mut new_ids = Vec::new();
        for advisory in advisories {
            let is_new: Option<bool> = sqlx::query_scalar(
                "INSERT INTO advisories (
                     id, cves, title, summary, products, severity,
                     awaits_rating, sources, urls, published_at
                 )
                 SELECT $1, $2, $3, $4, $5, $6::severity, $7, ARRAY[$8], ARRAY[$9], $10
                 WHERE $10 >= $11 OR EXISTS (SELECT FROM advisories WHERE id = $1)
                 ON CONFLICT (id) DO UPDATE SET
                     cves = ARRAY(SELECT unnest(advisories.cves)
                         UNION SELECT unnest(excluded.cves) ORDER BY 1),
                     title = COALESCE(advisories.title, excluded.title),
                     summary = COALESCE(NULLIF(advisories.summary, ''), excluded.summary),
                     products = ARRAY(SELECT unnest(advisories.products)
                         UNION SELECT unnest(excluded.products) ORDER BY 1),
                     severity = GREATEST(advisories.severity, excluded.severity),
                     awaits_rating = advisories.awaits_rating AND excluded.awaits_rating,
                     sources = ARRAY(SELECT unnest(advisories.sources)
                         UNION SELECT unnest(excluded.sources) ORDER BY 1),
                     urls = ARRAY(SELECT unnest(advisories.urls)
                         UNION SELECT unnest(excluded.urls) ORDER BY 1)
                 RETURNING xmax = 0",
            )
            .bind(&advisory.id)
            .bind(&advisory.cves)
            .bind(&advisory.title)
            .bind(&advisory.summary)
            .bind(&advisory.products)
            .bind(advisory.severity.map(Severity::as_str))
            .bind(source.rates_severity())
            .bind(source.as_str())
            .bind(&advisory.url)
            .bind(advisory.published_at)
            .bind(position.started_at)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(unavailable)?;
            if is_new == Some(true) {
                new_ids.push(advisory.id.clone());
            }
        }
        transaction.commit().await.map_err(unavailable)?;
        Ok(new_ids)
    }
}
