#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use chrono::{DateTime, TimeDelta, Utc};
use sourcing_cve_core::{
    application::{ReadSource, ReadSourceError, Reading},
    domain::{
        advisory::{
            Advisory, Severity, Source, Window,
            ports::{AdvisoryFeed, AdvisoryRepository, FeedError, RepositoryError},
        },
        watch::Watch,
    },
    infrastructure::postgres::PgAdvisoryRepository,
};
use sqlx::PgPool;

#[derive(Clone, Default)]
struct FakeFeed(Arc<Mutex<Feed>>);

#[derive(Default)]
struct Feed {
    published: Vec<(Source, Advisory)>,
    windows: Vec<Window>,
    is_down: bool,
}

impl FakeFeed {
    fn publish(&self, source: Source, advisory: Advisory) {
        self.0.lock().unwrap().published.push((source, advisory));
    }

    fn windows(&self) -> Vec<Window> {
        self.0.lock().unwrap().windows.clone()
    }
}

impl AdvisoryFeed for FakeFeed {
    async fn changed(&self, source: Source, window: Window) -> Result<Vec<Advisory>, FeedError> {
        let mut feed = self.0.lock().unwrap();
        if feed.is_down {
            return Err(FeedError::Unreachable("down".into()));
        }
        feed.windows.push(window);
        Ok(feed
            .published
            .iter()
            .filter(|(from, _)| *from == source)
            .map(|(_, advisory)| advisory.clone())
            .collect())
    }
}

type Row = (
    String,
    Option<String>,
    Vec<String>,
    Option<String>,
    bool,
    Vec<String>,
);

async fn rows(pool: &PgPool) -> Vec<Row> {
    sqlx::query_as(
        "SELECT id, title, products, severity::text, awaits_rating, sources
         FROM advisories ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

fn at(date: &str) -> DateTime<Utc> {
    date.parse().unwrap()
}

fn now() -> DateTime<Utc> {
    at("2026-12-26T12:00:00Z")
}

fn cve(id: &str, product: &str) -> Advisory {
    Advisory {
        id: id.into(),
        cves: vec![id.into()],
        title: None,
        summary: "A flaw.".into(),
        products: vec![product.into()],
        severity: Some(Severity::Medium),
        url: format!("https://nvd.nist.gov/vuln/detail/{id}"),
        published_at: at("2026-12-26T09:00:00Z"),
    }
}

fn reader(feed: &FakeFeed, pool: &PgPool) -> ReadSource<FakeFeed, PgAdvisoryRepository> {
    ReadSource::new(
        feed.clone(),
        PgAdvisoryRepository::new(pool.clone()),
        Watch::new(vec!["keycloak".parse().unwrap()], vec![]).unwrap(),
        TimeDelta::days(1),
    )
}

fn new_ids(reading: &Reading) -> Vec<&str> {
    reading
        .new
        .iter()
        .map(|advisory| advisory.id.as_str())
        .collect()
}

#[sqlx::test(migrations = "../../migrations")]
async fn spec_cve_1_a_matching_cve_is_recorded_once(pool: PgPool) {
    let feed = FakeFeed::default();
    feed.publish(Source::Nvd, cve("CVE-2026-1", "Keycloak"));
    feed.publish(Source::Nvd, cve("CVE-2026-2", "Samba"));
    let reader = reader(&feed, &pool);

    let first = reader.execute(Source::Nvd, now()).await.unwrap();
    let second = reader
        .execute(Source::Nvd, now() + TimeDelta::hours(2))
        .await
        .unwrap();

    assert_eq!((first.read, new_ids(&first)), (2, vec!["CVE-2026-1"]));
    assert!(first.is_up_to_date);
    assert_eq!(new_ids(&second), Vec::<&str>::new());
    assert_eq!(rows(&pool).await.len(), 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn spec_cve_5_two_sources_complete_the_same_cve(pool: PgPool) {
    let feed = FakeFeed::default();
    feed.publish(
        Source::Nvd,
        Advisory {
            severity: None,
            ..cve("CVE-2026-1", "keycloak-server")
        },
    );
    feed.publish(
        Source::Bugzilla,
        Advisory {
            title: Some("keycloak: Account takeover".into()),
            severity: Some(Severity::High),
            url: "https://bugzilla.redhat.com/show_bug.cgi?id=7".into(),
            ..cve("CVE-2026-1", "keycloak")
        },
    );
    feed.publish(
        Source::Ubuntu,
        Advisory {
            severity: None,
            ..cve("CVE-2026-1", "keycloak")
        },
    );
    let reader = reader(&feed, &pool);

    reader.execute(Source::Nvd, now()).await.unwrap();
    assert!(rows(&pool).await[0].4);
    for source in [Source::Bugzilla, Source::Ubuntu] {
        let reading = reader.execute(source, now()).await.unwrap();
        assert_eq!(new_ids(&reading), Vec::<&str>::new());
    }

    assert_eq!(
        rows(&pool).await,
        [(
            "CVE-2026-1".into(),
            Some("keycloak: Account takeover".into()),
            vec!["keycloak".into(), "keycloak-server".into()],
            Some("high".into()),
            false,
            vec!["bugzilla".into(), "nvd".into(), "ubuntu".into()],
        )]
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn spec_cve_7_reading_resumes_where_it_stopped(pool: PgPool) {
    let feed = FakeFeed::default();
    reader(&feed, &pool)
        .execute(Source::Nvd, now())
        .await
        .unwrap();

    feed.0.lock().unwrap().is_down = true;
    let later = now() + TimeDelta::days(2);
    let down = reader(&feed, &pool).execute(Source::Nvd, later).await;
    assert!(matches!(down, Err(ReadSourceError::Feed(_))));
    feed.0.lock().unwrap().is_down = false;

    let restarted = reader(&feed, &pool);
    let behind = restarted.execute(Source::Nvd, later).await.unwrap();
    let caught_up = restarted.execute(Source::Nvd, later).await.unwrap();

    assert!(!behind.is_up_to_date);
    assert!(caught_up.is_up_to_date);
    let day = |days| now() + TimeDelta::days(days);
    let overlap = TimeDelta::hours(2);
    assert_eq!(
        feed.windows(),
        [(-1, 0), (0, 1), (1, 2)].map(|(from, until)| Window {
            from: day(from) - overlap,
            until: day(until)
        })
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn spec_cve_8_an_old_cve_that_changes_is_not_new(pool: PgPool) {
    let feed = FakeFeed::default();
    feed.publish(
        Source::Nvd,
        Advisory {
            published_at: at("2026-06-01T09:00:00Z"),
            ..cve("CVE-2026-1", "Keycloak")
        },
    );

    let reading = reader(&feed, &pool)
        .execute(Source::Nvd, now())
        .await
        .unwrap();

    assert_eq!(new_ids(&reading), Vec::<&str>::new());
    assert!(rows(&pool).await.is_empty());
}

#[sqlx::test(migrations = "../../migrations")]
async fn two_readers_do_not_record_the_same_window(pool: PgPool) {
    let repository = PgAdvisoryRepository::new(pool);
    let position = repository.position(Source::Nvd, now()).await.unwrap();
    let until = now() + TimeDelta::hours(1);

    let first = repository.record(Source::Nvd, position, until, &[]).await;
    let second = repository.record(Source::Nvd, position, until, &[]).await;

    assert_eq!(first, Ok(vec![]));
    assert_eq!(second, Err(RepositoryError::AlreadyRead));
}
