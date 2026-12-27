use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, NaiveDateTime, Utc};
use serde::Deserialize;

use crate::domain::advisory::{Advisory, Window};

const PAGE_SIZE: usize = 5;
const NOTICE_URL: &str = "https://ubuntu.com/security/notices/";

pub fn query(offset: usize) -> [(&'static str, String); 3] {
    [
        ("order", "newest".into()),
        ("limit", PAGE_SIZE.to_string()),
        ("offset", offset.to_string()),
    ]
}

#[derive(Deserialize)]
pub struct Page {
    pub notices: Vec<Notice>,
}

#[derive(Deserialize)]
pub struct Notice {
    id: String,
    title: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    description: String,
    published: NaiveDateTime,
    #[serde(default)]
    is_hidden: bool,
    #[serde(default)]
    cves_ids: Vec<String>,
    #[serde(default)]
    release_packages: BTreeMap<String, Vec<Package>>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    #[serde(default)]
    is_source: bool,
}

impl Page {
    pub fn goes_before(&self, start: DateTime<Utc>) -> bool {
        self.notices
            .iter()
            .any(|notice| notice.published.and_utc() < start)
    }

    pub fn into_advisories(self, window: Window) -> impl Iterator<Item = Advisory> {
        self.notices
            .into_iter()
            .filter(move |notice| {
                let published = notice.published.and_utc();
                published >= window.from && published <= window.until
            })
            .filter(|notice| !notice.is_hidden && !notice.cves_ids.is_empty())
            .map(Advisory::from)
    }
}

impl From<Notice> for Advisory {
    fn from(notice: Notice) -> Self {
        let products: BTreeSet<String> = notice
            .release_packages
            .into_values()
            .flatten()
            .filter(|package| package.is_source)
            .map(|package| package.name)
            .collect();
        let url = format!("{NOTICE_URL}{}", notice.id);
        let id = match notice.cves_ids.as_slice() {
            [only] => only.clone(),
            _ => notice.id,
        };
        Self {
            id,
            cves: notice.cves_ids,
            title: Some(notice.title),
            summary: [notice.summary, notice.description]
                .join("\n\n")
                .trim()
                .to_owned(),
            products: products.into_iter().collect(),
            severity: None,
            url,
            published_at: notice.published.and_utc(),
        }
    }
}
