use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};

use super::unavailable;
use crate::domain::{
    advisory::{AdvisoryError, ports::RepositoryError},
    signal::{Signal, Threshold, ports::SignalRepository},
};

#[derive(Debug, Clone)]
pub struct PgSignalRepository(PgPool);

impl PgSignalRepository {
    pub fn new(pool: PgPool) -> Self {
        Self(pool)
    }
}

#[derive(FromRow)]
struct Row {
    id: String,
    cves: Vec<String>,
    title: Option<String>,
    summary: String,
    products: Vec<String>,
    severity: Option<String>,
    sources: Vec<String>,
    urls: Vec<String>,
    published_at: DateTime<Utc>,
}

impl TryFrom<Row> for Signal {
    type Error = AdvisoryError;

    fn try_from(row: Row) -> Result<Self, Self::Error> {
        Ok(Self {
            severity: row.severity.map(|name| name.parse()).transpose()?,
            sources: row
                .sources
                .iter()
                .map(|name| name.parse())
                .collect::<Result<_, _>>()?,
            id: row.id,
            cves: row.cves,
            title: row.title,
            summary: row.summary,
            products: row.products,
            urls: row.urls,
            published_at: row.published_at,
        })
    }
}

impl SignalRepository for PgSignalRepository {
    async fn sent_today(&self) -> Result<u64, RepositoryError> {
        let sent: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM advisories WHERE sent_at >= date_trunc('day', now(), 'UTC')",
        )
        .fetch_one(&self.0)
        .await
        .map_err(unavailable)?;
        Ok(sent.unsigned_abs())
    }

    async fn next_pending(&self, threshold: Threshold) -> Result<Option<Signal>, RepositoryError> {
        let row: Option<Row> = sqlx::query_as(
            "SELECT id, cves, title, summary, products, severity::text, sources, urls, published_at
             FROM advisories
             WHERE sent_at IS NULL AND refused_reason IS NULL
               AND (severity >= $1::severity
                 OR severity IS NULL AND (NOT awaits_rating OR first_seen_at <= $2))
             ORDER BY advisories.severity DESC NULLS LAST, published_at DESC
             LIMIT 1",
        )
        .bind(threshold.min_severity.as_str())
        .bind(threshold.unrated_seen_before)
        .fetch_optional(&self.0)
        .await
        .map_err(unavailable)?;
        row.map(Signal::try_from)
            .transpose()
            .map_err(|error| RepositoryError::Unreadable(error.to_string()))
    }

    async fn mark_sent(&self, id: &str) -> Result<(), RepositoryError> {
        sqlx::query("UPDATE advisories SET sent_at = now() WHERE id = $1")
            .bind(id)
            .execute(&self.0)
            .await
            .map_err(unavailable)?;
        Ok(())
    }

    async fn mark_refused(&self, id: &str, reason: &str) -> Result<(), RepositoryError> {
        sqlx::query("UPDATE advisories SET refused_reason = $2 WHERE id = $1")
            .bind(id)
            .bind(reason)
            .execute(&self.0)
            .await
            .map_err(unavailable)?;
        Ok(())
    }
}
