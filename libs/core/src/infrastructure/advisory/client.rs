use std::time::Duration;

use reqwest::{Client, Error};
use serde::{Serialize, de::DeserializeOwned};
use tokio::time::sleep;

use super::{bugzilla, nvd, ubuntu};
use crate::domain::advisory::{
    Advisory, Source, Window,
    ports::{AdvisoryFeed, FeedError},
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const USER_AGENT: &str = concat!("sourcing-cve/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone)]
pub struct Endpoints {
    pub nvd: String,
    pub nvd_pause: Duration,
    pub bugzilla: String,
    pub ubuntu: String,
}

impl Default for Endpoints {
    fn default() -> Self {
        Self {
            nvd: "https://services.nvd.nist.gov/rest/json/cves/2.0".into(),
            nvd_pause: Duration::from_secs(6),
            bugzilla: "https://bugzilla.redhat.com/rest/bug".into(),
            ubuntu: "https://ubuntu.com/security/notices.json".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AdvisoryClient {
    http: Client,
    endpoints: Endpoints,
}

impl AdvisoryClient {
    pub fn new(endpoints: Endpoints) -> Result<Self, FeedError> {
        let http = Client::builder()
            .user_agent(USER_AGENT)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(unreachable)?;
        Ok(Self { http, endpoints })
    }

    async fn get<T: DeserializeOwned>(
        &self,
        url: &str,
        query: &(impl Serialize + Sync),
    ) -> Result<T, FeedError> {
        let request = self.http.get(url).query(query);
        let response = request.send().await.map_err(unreachable)?;
        let response = response.error_for_status().map_err(unreachable)?;
        let body = response.bytes().await.map_err(unreachable)?;
        serde_json::from_slice(&body).map_err(|error| FeedError::Unreadable(error.to_string()))
    }

    async fn nvd(&self, window: Window) -> Result<Vec<Advisory>, FeedError> {
        let mut advisories = Vec::new();
        let mut read = 0;
        let mut expected = None;
        loop {
            sleep(self.endpoints.nvd_pause).await;
            let query = nvd::query(window, read);
            let page: nvd::Page = self.get(&self.endpoints.nvd, &query).await?;
            if *expected.get_or_insert(page.total_results) != page.total_results {
                return Err(FeedError::Moved);
            }
            let count = page.vulnerabilities.len();
            read += count;
            advisories.extend(page.into_advisories());
            if count == 0 || Some(read) >= expected {
                return Ok(advisories);
            }
        }
    }

    async fn bugzilla(&self, window: Window) -> Result<Vec<Advisory>, FeedError> {
        let mut advisories = Vec::new();
        let mut last_id = 0;
        loop {
            let query = bugzilla::query(window, last_id);
            let page: bugzilla::Page = self.get(&self.endpoints.bugzilla, &query).await?;
            let Some(last) = page.bugs.last() else {
                return Ok(advisories);
            };
            last_id = last.id;
            let is_last = page.bugs.len() >= page.total_matches;
            advisories.extend(page.into_advisories());
            if is_last {
                return Ok(advisories);
            }
        }
    }

    async fn ubuntu(&self, window: Window) -> Result<Vec<Advisory>, FeedError> {
        let mut advisories = Vec::new();
        let mut read = 0;
        loop {
            let query = ubuntu::query(read);
            let page: ubuntu::Page = self.get(&self.endpoints.ubuntu, &query).await?;
            let count = page.notices.len();
            read += count;
            let is_last = count == 0 || page.goes_before(window.from);
            advisories.extend(page.into_advisories(window));
            if is_last {
                return Ok(advisories);
            }
        }
    }
}

impl AdvisoryFeed for AdvisoryClient {
    async fn changed(&self, source: Source, window: Window) -> Result<Vec<Advisory>, FeedError> {
        match source {
            Source::Nvd => self.nvd(window).await,
            Source::Bugzilla => self.bugzilla(window).await,
            Source::Ubuntu => self.ubuntu(window).await,
        }
    }
}

fn unreachable(error: Error) -> FeedError {
    FeedError::Unreachable(error.to_string())
}
