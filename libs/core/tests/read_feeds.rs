#![allow(clippy::unwrap_used)]

use std::{collections::HashMap, time::Duration};

use axum::{
    Json, Router,
    extract::Query,
    http::StatusCode,
    routing::{MethodRouter, get},
};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sourcing_cve_core::{
    domain::advisory::{
        Advisory, Severity, Source, Window,
        ports::{AdvisoryFeed, FeedError},
    },
    infrastructure::advisory::{AdvisoryClient, Endpoints},
};
use tokio::net::TcpListener;

type Parameters = Query<HashMap<String, String>>;

async fn client(feed: MethodRouter) -> AdvisoryClient {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}/feed", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, Router::new().route("/feed", feed)).await });
    AdvisoryClient::new(Endpoints {
        nvd: address.clone(),
        nvd_pause: Duration::ZERO,
        bugzilla: address.clone(),
        ubuntu: address,
    })
    .unwrap()
}

fn at(date: &str) -> DateTime<Utc> {
    date.parse().unwrap()
}

fn window() -> Window {
    Window {
        from: at("2026-12-25T00:00:00Z"),
        until: at("2026-12-26T00:00:00Z"),
    }
}

fn ids(advisories: &[Advisory]) -> Vec<&str> {
    advisories
        .iter()
        .map(|advisory| advisory.id.as_str())
        .collect()
}

fn cve(id: &str, status: &str) -> Value {
    json!({"cve": {
        "id": id,
        "published": "2026-12-25T10:15:09.123",
        "vulnStatus": status,
        "descriptions": [
            {"lang": "es", "value": "Un fallo"},
            {"lang": "en", "value": "A flaw was found in Keycloak."}
        ],
        "affected": [{"source": "secalert@redhat.com", "affectedData": [
            {"vendor": "Red Hat", "product": "Red Hat Build of Keycloak", "packageName": "rhbk/keycloak-rhel9"},
            {"vendor": "okta", "product": "auth0-PHP"},
            {"vendor": "n/a", "product": "n/a"}
        ]}],
        "metrics": {
            "cvssMetricV31": [
                {"cvssData": {"baseSeverity": "MEDIUM"}},
                {"cvssData": {"baseSeverity": "HIGH"}}
            ],
            "cvssMetricV2": [{"baseSeverity": "LOW", "cvssData": {}}]
        }
    }})
}

#[tokio::test]
async fn nvd_pages_are_read_to_the_end_and_rejected_entries_are_ignored() {
    let feed = get(|Query(query): Parameters| async move {
        assert_eq!(query["lastModStartDate"], "2026-12-25T00:00:00.000");
        assert_eq!(query["lastModEndDate"], "2026-12-26T00:00:00.000");
        let vulnerabilities = match query["startIndex"].as_str() {
            "0" => vec![cve("CVE-2026-1", "Received"), cve("CVE-2026-2", "Rejected")],
            "2" => vec![cve("CVE-2026-3", "Analyzed")],
            _ => vec![],
        };
        Json(json!({"totalResults": 3, "vulnerabilities": vulnerabilities}))
    });

    let advisories = client(feed)
        .await
        .changed(Source::Nvd, window())
        .await
        .unwrap();

    assert_eq!(ids(&advisories), ["CVE-2026-1", "CVE-2026-3"]);
    assert_eq!(
        advisories[0],
        Advisory {
            id: "CVE-2026-1".into(),
            cves: vec!["CVE-2026-1".into()],
            title: None,
            summary: "A flaw was found in Keycloak.".into(),
            products: vec![
                "Red Hat Build of Keycloak".into(),
                "okta auth0-PHP".into(),
                "rhbk/keycloak-rhel9".into(),
            ],
            severity: Some(Severity::High),
            url: "https://nvd.nist.gov/vuln/detail/CVE-2026-1".into(),
            published_at: at("2026-12-25T10:15:09.123Z"),
        }
    );
}

#[tokio::test]
async fn an_nvd_list_that_moves_is_read_again() {
    let feed = get(|Query(query): Parameters| async move {
        let total = if query["startIndex"] == "0" { 3 } else { 2 };
        Json(json!({
            "totalResults": total,
            "vulnerabilities": [cve("CVE-2026-1", "Received")]
        }))
    });

    let error = client(feed).await.changed(Source::Nvd, window()).await;

    assert_eq!(error, Err(FeedError::Moved));
}

#[tokio::test]
async fn bugzilla_pages_follow_the_last_bug_read() {
    let feed = get(|Query(query): Parameters| async move {
        assert_eq!(query["v1"], "2026-12-25T00:00:00Z");
        assert_eq!(query["v2"], "2026-12-26T00:00:00Z");
        let bug = |id: u64, alias: &[&str], severity: &str, summary: &str| {
            json!({
                "id": id, "alias": alias, "severity": severity, "summary": summary,
                "creation_time": "2026-12-25T08:52:02Z"
            })
        };
        let page = match query["v3"].as_str() {
            "0" => json!({"total_matches": 3, "bugs": [
                bug(7, &["CVE-2026-1"], "urgent", "CVE-2026-1 keycloak: org.keycloak: Account takeover"),
                bug(9, &[], "high", "a bug without a CVE")
            ]}),
            "9" => json!({"total_matches": 1, "bugs": [
                bug(12, &["CVE-2026-2"], "unspecified", "A flaw in okta")
            ]}),
            other => panic!("unexpected page {other}"),
        };
        Json(page)
    });

    let advisories = client(feed)
        .await
        .changed(Source::Bugzilla, window())
        .await
        .unwrap();

    assert_eq!(ids(&advisories), ["CVE-2026-1", "CVE-2026-2"]);
    assert_eq!(
        advisories[0],
        Advisory {
            id: "CVE-2026-1".into(),
            cves: vec!["CVE-2026-1".into()],
            title: Some("keycloak: org.keycloak: Account takeover".into()),
            summary: String::new(),
            products: vec!["keycloak".into()],
            severity: Some(Severity::Critical),
            url: "https://bugzilla.redhat.com/show_bug.cgi?id=7".into(),
            published_at: at("2026-12-25T08:52:02Z"),
        }
    );
    assert_eq!(advisories[1].severity, None);
    assert_eq!(advisories[1].products, Vec::<String>::new());
}

fn notice(id: &str, published: &str, cves: &[&str]) -> Value {
    json!({
        "id": id,
        "title": "FreeIPA vulnerability",
        "summary": "FreeIPA could be made to crash.",
        "description": "It was discovered that FreeIPA…",
        "published": published,
        "is_hidden": false,
        "cves_ids": cves,
        "release_packages": {
            "noble": [
                {"name": "freeipa", "is_source": true},
                {"name": "freeipa-client", "is_source": false}
            ],
            "jammy": [{"name": "freeipa", "is_source": true}]
        }
    })
}

#[tokio::test]
async fn spec_cve_6_ubuntu_notices_are_read_back_to_the_start_of_the_window() {
    let feed = get(|Query(query): Parameters| async move {
        assert_eq!(query["order"], "newest");
        let notices = match query["offset"].as_str() {
            "0" => vec![
                notice("USN-9-1", "2026-12-26T10:00:00", &["CVE-2026-9"]),
                notice(
                    "USN-8-1",
                    "2026-12-25T10:15:48.749454",
                    &["CVE-2026-8", "CVE-2026-7"],
                ),
            ],
            "2" => vec![
                notice("USN-6-1", "2026-12-25T09:00:00", &["CVE-2026-6"]),
                notice("USN-5-2", "2026-12-25T08:00:00", &[]),
                notice("USN-4-1", "2026-12-24T09:00:00", &["CVE-2026-4"]),
            ],
            other => panic!("unexpected page {other}"),
        };
        Json(json!({ "notices": notices }))
    });

    let advisories = client(feed)
        .await
        .changed(Source::Ubuntu, window())
        .await
        .unwrap();

    assert_eq!(ids(&advisories), ["USN-8-1", "CVE-2026-6"]);
    assert_eq!(advisories[0].cves, ["CVE-2026-8", "CVE-2026-7"]);
    assert_eq!(advisories[0].products, ["freeipa"]);
    assert_eq!(advisories[0].severity, None);
    assert_eq!(
        advisories[1].url,
        "https://ubuntu.com/security/notices/USN-6-1"
    );
}

#[tokio::test]
async fn a_source_that_fails_is_reported() {
    for (status, body) in [
        (StatusCode::TOO_MANY_REQUESTS, "{}"),
        (StatusCode::OK, "<html>"),
    ] {
        let client = client(get(move || async move { (status, body) })).await;
        for source in [Source::Nvd, Source::Bugzilla, Source::Ubuntu] {
            let error = client.changed(source, window()).await.unwrap_err();
            assert_eq!(
                matches!(error, FeedError::Unreadable(_)),
                status == StatusCode::OK
            );
        }
    }
}
