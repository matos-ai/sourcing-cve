use std::collections::BTreeSet;

use chrono::NaiveDateTime;
use serde::Deserialize;

use crate::domain::advisory::{Advisory, Severity, Window};

const PAGE_SIZE: usize = 500;
const DATE_FORMAT: &str = "%Y-%m-%dT%H:%M:%S%.3f";
const DETAIL_URL: &str = "https://nvd.nist.gov/vuln/detail/";

pub fn query(window: Window, offset: usize) -> [(&'static str, String); 4] {
    [
        (
            "lastModStartDate",
            window.from.format(DATE_FORMAT).to_string(),
        ),
        (
            "lastModEndDate",
            window.until.format(DATE_FORMAT).to_string(),
        ),
        ("resultsPerPage", PAGE_SIZE.to_string()),
        ("startIndex", offset.to_string()),
    ]
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Page {
    pub total_results: usize,
    pub vulnerabilities: Vec<Vulnerability>,
}

#[derive(Deserialize)]
pub struct Vulnerability {
    cve: Cve,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cve {
    id: String,
    published: NaiveDateTime,
    #[serde(default)]
    vuln_status: String,
    #[serde(default)]
    descriptions: Vec<Description>,
    #[serde(default)]
    affected: Vec<Affected>,
    #[serde(default)]
    metrics: Metrics,
}

#[derive(Deserialize)]
struct Description {
    lang: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Affected {
    #[serde(default)]
    affected_data: Vec<Product>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Product {
    vendor: Option<String>,
    product: Option<String>,
    package_name: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Metrics {
    #[serde(rename = "cvssMetricV40")]
    v40: Vec<Metric>,
    #[serde(rename = "cvssMetricV31")]
    v31: Vec<Metric>,
    #[serde(rename = "cvssMetricV30")]
    v30: Vec<Metric>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metric {
    cvss_data: CvssData,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CvssData {
    base_severity: Option<String>,
}

impl Page {
    pub fn into_advisories(self) -> impl Iterator<Item = Advisory> {
        self.vulnerabilities
            .into_iter()
            .map(|vulnerability| vulnerability.cve)
            .filter(|cve| cve.vuln_status != "Rejected")
            .map(Advisory::from)
    }
}

impl From<Cve> for Advisory {
    fn from(cve: Cve) -> Self {
        let products: BTreeSet<String> = cve
            .affected
            .iter()
            .flat_map(|affected| &affected.affected_data)
            .flat_map(Product::names)
            .collect();
        let summary = cve
            .descriptions
            .into_iter()
            .find(|description| description.lang == "en")
            .map(|description| description.value)
            .unwrap_or_default();
        Self {
            url: format!("{DETAIL_URL}{}", cve.id),
            cves: vec![cve.id.clone()],
            id: cve.id,
            title: None,
            summary,
            products: products.into_iter().collect(),
            severity: cve.metrics.highest(),
            published_at: cve.published.and_utc(),
        }
    }
}

impl Metrics {
    fn highest(&self) -> Option<Severity> {
        [&self.v40, &self.v31, &self.v30]
            .into_iter()
            .flatten()
            .filter_map(|metric| metric.cvss_data.base_severity.as_deref()?.parse().ok())
            .max()
    }
}

impl Product {
    fn names(&self) -> impl Iterator<Item = String> {
        let vendor = known(self.vendor.as_deref());
        let product = known(self.product.as_deref()).map(|product| match vendor {
            Some(vendor) if !starts_with(product, vendor) => format!("{vendor} {product}"),
            _ => product.to_owned(),
        });
        let package = known(self.package_name.as_deref()).map(str::to_owned);
        product.into_iter().chain(package)
    }
}

fn starts_with(product: &str, vendor: &str) -> bool {
    product
        .get(..vendor.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(vendor))
}

fn known(name: Option<&str>) -> Option<&str> {
    name.map(str::trim).filter(|name| {
        !name.is_empty()
            && !["n/a", "unknown", "unspecified"]
                .iter()
                .any(|blank| name.eq_ignore_ascii_case(blank))
    })
}
