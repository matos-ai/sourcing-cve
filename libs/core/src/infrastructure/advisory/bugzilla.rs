use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;

use crate::domain::advisory::{Advisory, Severity, Window};

const BUG_URL: &str = "https://bugzilla.redhat.com/show_bug.cgi?id=";

pub fn query(window: Window, after_id: u64) -> [(&'static str, String); 13] {
    let date = |date: DateTime<Utc>| date.to_rfc3339_opts(SecondsFormat::Secs, true);
    [
        ("product", "Security Response".into()),
        ("component", "vulnerability".into()),
        (
            "include_fields",
            "id,alias,severity,creation_time,summary".into(),
        ),
        ("order", "bug_id".into()),
        ("f1", "delta_ts".into()),
        ("o1", "greaterthaneq".into()),
        ("v1", date(window.from)),
        ("f2", "delta_ts".into()),
        ("o2", "lessthaneq".into()),
        ("v2", date(window.until)),
        ("f3", "bug_id".into()),
        ("o3", "greaterthan".into()),
        ("v3", after_id.to_string()),
    ]
}

#[derive(Deserialize)]
pub struct Page {
    pub total_matches: usize,
    pub bugs: Vec<Bug>,
}

#[derive(Deserialize)]
pub struct Bug {
    pub id: u64,
    #[serde(default)]
    alias: Vec<String>,
    #[serde(default)]
    severity: String,
    creation_time: DateTime<Utc>,
    #[serde(default)]
    summary: String,
}

impl Page {
    pub fn into_advisories(self) -> impl Iterator<Item = Advisory> {
        self.bugs.into_iter().filter_map(Bug::into_advisory)
    }
}

impl Bug {
    fn into_advisory(self) -> Option<Advisory> {
        let mut cves = self.alias;
        cves.retain(|alias| alias.starts_with("CVE-"));
        let id = cves.first()?.clone();
        let title = without_ids(&self.summary);
        let products = title
            .split_once(": ")
            .map(|(component, _)| component.trim().to_owned())
            .into_iter()
            .collect();
        Some(Advisory {
            id,
            cves,
            title: Some(title.to_owned()),
            summary: String::new(),
            products,
            severity: severity(&self.severity),
            url: format!("{BUG_URL}{}", self.id),
            published_at: self.creation_time,
        })
    }
}

fn without_ids(summary: &str) -> &str {
    let mut rest = summary.trim();
    while rest.starts_with("CVE-") {
        let Some((_, after)) = rest.split_once(char::is_whitespace) else {
            break;
        };
        rest = after.trim_start();
    }
    rest
}

fn severity(name: &str) -> Option<Severity> {
    match name {
        "urgent" => Some(Severity::Critical),
        _ => name.parse().ok(),
    }
}
