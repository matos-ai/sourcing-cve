#![allow(clippy::unwrap_used)]

use std::{
    num::NonZeroU32,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use chrono::Utc;
use serde_json::{Value, json};
use sourcing_cve_core::{
    application::{Delivery, SendSignal, SendSignalError},
    domain::{advisory::Severity, signal::ports::PublishError},
    infrastructure::{matos::MatosSource, postgres::PgSignalRepository},
};
use sqlx::PgPool;
use tokio::net::TcpListener;

#[derive(Clone, Default)]
struct FakeMatos(Arc<Mutex<Inbox>>);

#[derive(Default)]
struct Inbox {
    received: Vec<Value>,
    answer: Option<(u16, Option<&'static str>)>,
}

impl FakeMatos {
    async fn start(&self) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new()
            .route("/hooks/sources/secret-token", post(receive))
            .with_state(self.clone());
        tokio::spawn(async move { axum::serve(listener, router).await });
        format!("http://{address}/hooks/sources/secret-token")
    }

    fn answer(&self, status: u16, retry_after: Option<&'static str>) {
        self.0.lock().unwrap().answer = Some((status, retry_after));
    }

    fn accept(&self) {
        self.0.lock().unwrap().answer = None;
    }

    fn received(&self) -> Vec<String> {
        let inbox = self.0.lock().unwrap();
        inbox
            .received
            .iter()
            .map(|payload| payload["id"].as_str().unwrap().to_owned())
            .collect()
    }
}

async fn receive(
    State(matos): State<FakeMatos>,
    Json(payload): Json<Value>,
) -> (StatusCode, HeaderMap) {
    let mut inbox = matos.0.lock().unwrap();
    let mut headers = HeaderMap::new();
    let Some((status, retry_after)) = inbox.answer else {
        inbox.received.push(payload);
        return (StatusCode::ACCEPTED, headers);
    };
    if let Some(seconds) = retry_after {
        headers.insert("retry-after", seconds.parse().unwrap());
    }
    (StatusCode::from_u16(status).unwrap(), headers)
}

type Sender = SendSignal<MatosSource, PgSignalRepository>;

fn sender(hook: &str, pool: &PgPool, max: u32) -> Sender {
    SendSignal::new(
        MatosSource::new(hook).unwrap(),
        PgSignalRepository::new(pool.clone()),
        Severity::Medium,
        NonZeroU32::new(max).unwrap(),
    )
}

async fn next(sender: &Sender) -> Result<Delivery, SendSignalError> {
    sender.execute(Utc::now()).await
}

async fn found(pool: &PgPool, id: &str, severity: Option<&str>, published_at: &str) {
    sqlx::query(
        "INSERT INTO advisories (
             id, cves, title, summary, products, severity,
             awaits_rating, sources, urls, published_at
         ) VALUES (
             $1, ARRAY[$1], 'keycloak: Account takeover', 'A flaw.', ARRAY['Keycloak'],
             $2::severity, true, ARRAY['nvd'],
             ARRAY['https://nvd.nist.gov/vuln/detail/' || $1], $3::timestamptz
         )",
    )
    .bind(id)
    .bind(severity)
    .bind(published_at)
    .execute(pool)
    .await
    .unwrap();
}

async fn change(pool: &PgPool, assignment: &str) {
    sqlx::query(&format!("UPDATE advisories SET {assignment}"))
        .execute(pool)
        .await
        .unwrap();
}

const DATE: &str = "2026-12-26T09:12:00Z";

fn sent(id: &str) -> Delivery {
    Delivery::Sent { id: id.into() }
}

#[sqlx::test(migrations = "../../migrations")]
async fn spec_cve_1_a_cve_is_sent_once(pool: PgPool) {
    let matos = FakeMatos::default();
    let sender = sender(&matos.start().await, &pool, 20);
    found(&pool, "CVE-2026-1", Some("high"), DATE).await;

    assert_eq!(next(&sender).await.unwrap(), sent("CVE-2026-1"));
    assert_eq!(next(&sender).await.unwrap(), Delivery::NothingToSend);

    assert_eq!(
        matos.0.lock().unwrap().received,
        [json!({
            "title": "CVE-2026-1 keycloak: Account takeover",
            "id": "CVE-2026-1",
            "cves": ["CVE-2026-1"],
            "cve_count": 1,
            "products": ["Keycloak"],
            "severity": "high",
            "summary": "A flaw.",
            "signal": "cve",
            "sources": ["nvd"],
            "published_at": "2026-12-26T09:12:00Z",
            "evidence_urls": ["https://nvd.nist.gov/vuln/detail/CVE-2026-1"],
        })]
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn spec_cve_3_a_minor_cve_is_sent_only_once_it_is_raised(pool: PgPool) {
    let matos = FakeMatos::default();
    let sender = sender(&matos.start().await, &pool, 20);
    found(&pool, "CVE-2026-1", Some("low"), DATE).await;

    assert_eq!(next(&sender).await.unwrap(), Delivery::NothingToSend);
    change(&pool, "severity = 'medium'").await;

    assert_eq!(next(&sender).await.unwrap(), sent("CVE-2026-1"));
}

#[sqlx::test(migrations = "../../migrations")]
async fn spec_cve_4_an_unrated_cve_waits_three_days_for_its_rating(pool: PgPool) {
    let matos = FakeMatos::default();
    let sender = sender(&matos.start().await, &pool, 20);
    found(&pool, "CVE-2026-1", None, DATE).await;

    assert_eq!(next(&sender).await.unwrap(), Delivery::NothingToSend);
    change(&pool, "first_seen_at = now() - interval '3 days'").await;

    assert_eq!(next(&sender).await.unwrap(), sent("CVE-2026-1"));
}

#[sqlx::test(migrations = "../../migrations")]
async fn spec_cve_6_a_notice_of_a_source_without_ratings_does_not_wait(pool: PgPool) {
    let matos = FakeMatos::default();
    let sender = sender(&matos.start().await, &pool, 20);
    found(&pool, "USN-1-1", None, DATE).await;
    change(
        &pool,
        "awaits_rating = false,
         cves = ARRAY(SELECT 'CVE-2026-' || n FROM generate_series(1, 5000) AS n),
         summary = repeat('a', 9000)",
    )
    .await;

    assert_eq!(next(&sender).await.unwrap(), sent("USN-1-1"));

    let payload = matos.0.lock().unwrap().received[0].clone();
    assert_eq!(payload["severity"], Value::Null);
    assert_eq!(payload["cve_count"], 5000);
    assert_eq!(payload["cves"].as_array().unwrap().len(), 50);
    assert!(payload.to_string().len() < 10_000);
}

#[sqlx::test(migrations = "../../migrations")]
async fn spec_cve_9_a_cve_waits_while_matos_is_down(pool: PgPool) {
    let matos = FakeMatos::default();
    let sender = sender(&matos.start().await, &pool, 20);
    found(&pool, "CVE-2026-1", Some("high"), DATE).await;

    for status in [500, 404, 301] {
        matos.answer(status, None);
        assert!(matches!(
            next(&sender).await,
            Err(SendSignalError::Publish(PublishError::Unavailable(_)))
        ));
    }
    matos.accept();

    assert_eq!(next(&sender).await.unwrap(), sent("CVE-2026-1"));
}

#[sqlx::test(migrations = "../../migrations")]
async fn spec_cve_9_matos_can_ask_to_wait(pool: PgPool) {
    let matos = FakeMatos::default();
    let sender = sender(&matos.start().await, &pool, 20);
    found(&pool, "CVE-2026-1", Some("high"), DATE).await;

    for (header, seconds) in [(Some("7"), 7), (None, 60), (Some("999999"), 3600)] {
        matos.answer(429, header);
        assert!(matches!(
            next(&sender).await,
            Err(SendSignalError::Publish(PublishError::RateLimited(wait)))
                if wait == Duration::from_secs(seconds)
        ));
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_refused_cve_does_not_block_the_next_one(pool: PgPool) {
    let matos = FakeMatos::default();
    let sender = sender(&matos.start().await, &pool, 20);
    found(&pool, "CVE-2026-1", Some("high"), DATE).await;
    found(&pool, "CVE-2026-2", Some("critical"), DATE).await;

    matos.answer(422, None);
    assert!(matches!(
        next(&sender).await.unwrap(),
        Delivery::Refused { id, .. } if id == "CVE-2026-2"
    ));
    matos.accept();

    assert_eq!(next(&sender).await.unwrap(), sent("CVE-2026-1"));
    assert_eq!(next(&sender).await.unwrap(), Delivery::NothingToSend);
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_daily_limit_keeps_the_most_severe_then_the_latest(pool: PgPool) {
    let matos = FakeMatos::default();
    let sender = sender(&matos.start().await, &pool, 2);
    for (id, severity, published_at) in [
        ("CVE-2026-1", "high", "2026-12-24T09:00:00Z"),
        ("CVE-2026-2", "high", "2026-12-26T09:00:00Z"),
        ("CVE-2026-3", "critical", "2026-12-20T09:00:00Z"),
    ] {
        found(&pool, id, Some(severity), published_at).await;
    }

    next(&sender).await.unwrap();
    next(&sender).await.unwrap();
    assert_eq!(next(&sender).await.unwrap(), Delivery::DailyLimitReached);
    assert_eq!(matos.received(), ["CVE-2026-3", "CVE-2026-2"]);

    change(&pool, "sent_at = sent_at - interval '1 day'").await;
    assert_eq!(next(&sender).await.unwrap(), sent("CVE-2026-1"));
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_error_never_shows_the_token(pool: PgPool) {
    found(&pool, "CVE-2026-1", Some("high"), DATE).await;
    let sender = sender("http://127.0.0.1:1/hooks/sources/secret-token", &pool, 20);

    let error = next(&sender).await.unwrap_err();

    assert!(!format!("{error} {error:?}").contains("secret-token"));
    for address in ["secret-token", "ftp://matos/secret-token"] {
        let error = MatosSource::new(address).err().unwrap();
        assert!(!format!("{error} {error:?}").contains("secret-token"));
    }
}
