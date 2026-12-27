use chrono::{DateTime, Utc};
use thiserror::Error;

use super::{Advisory, Position, Source, Window};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FeedError {
    #[error("the source cannot be reached: {0}")]
    Unreachable(String),
    #[error("the source gave an unreadable answer: {0}")]
    Unreadable(String),
    #[error("the source changed while it was read")]
    Moved,
}

pub trait AdvisoryFeed: Send + Sync {
    fn changed(
        &self,
        source: Source,
        window: Window,
    ) -> impl Future<Output = Result<Vec<Advisory>, FeedError>> + Send;
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RepositoryError {
    #[error("the database is not available: {0}")]
    Unavailable(String),
    #[error("the database holds an unreadable value: {0}")]
    Unreadable(String),
    #[error("another process reads this source with the same database")]
    AlreadyRead,
}

pub trait AdvisoryRepository: Send + Sync {
    fn position(
        &self,
        source: Source,
        start: DateTime<Utc>,
    ) -> impl Future<Output = Result<Position, RepositoryError>> + Send;

    fn record(
        &self,
        source: Source,
        position: Position,
        until: DateTime<Utc>,
        advisories: &[Advisory],
    ) -> impl Future<Output = Result<Vec<String>, RepositoryError>> + Send;
}
