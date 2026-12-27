use chrono::{DateTime, TimeDelta, Utc};
use thiserror::Error;

use crate::domain::{
    advisory::{
        Advisory, Source,
        ports::{AdvisoryFeed, AdvisoryRepository, FeedError, RepositoryError},
    },
    watch::Watch,
};

#[derive(Debug, Error)]
pub enum ReadSourceError {
    #[error(transparent)]
    Feed(#[from] FeedError),
    #[error(transparent)]
    Repository(#[from] RepositoryError),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Reading {
    pub read: usize,
    pub new: Vec<Advisory>,
    pub is_up_to_date: bool,
}

#[derive(Debug, Clone)]
pub struct ReadSource<F, R> {
    feed: F,
    repository: R,
    watch: Watch,
    lookback: TimeDelta,
}

impl<F: AdvisoryFeed, R: AdvisoryRepository> ReadSource<F, R> {
    pub fn new(feed: F, repository: R, watch: Watch, lookback: TimeDelta) -> Self {
        Self {
            feed,
            repository,
            watch,
            lookback,
        }
    }

    pub async fn execute(
        &self,
        source: Source,
        now: DateTime<Utc>,
    ) -> Result<Reading, ReadSourceError> {
        let start = now - self.lookback;
        let position = self.repository.position(source, start).await?;
        let Some(window) = position.next_window(source, now) else {
            return Ok(Reading {
                read: 0,
                new: vec![],
                is_up_to_date: true,
            });
        };
        let mut advisories = self.feed.changed(source, window).await?;
        let read = advisories.len();
        advisories.retain(|advisory| self.watch.keeps(advisory));
        let new_ids = self
            .repository
            .record(source, position, window.until, &advisories)
            .await?;
        advisories.retain(|advisory| new_ids.contains(&advisory.id));
        Ok(Reading {
            read,
            new: advisories,
            is_up_to_date: window.until == now,
        })
    }
}
