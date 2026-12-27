use std::time::Duration;

use thiserror::Error;

use super::{Signal, Threshold};
use crate::domain::advisory::ports::RepositoryError;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PublishError {
    #[error("the signal is refused: {0}")]
    Refused(String),
    #[error("the destination asks to wait {} s", .0.as_secs())]
    RateLimited(Duration),
    #[error("the destination does not accept signals: {0}")]
    Unavailable(String),
}

pub trait SignalPublisher: Send + Sync {
    fn publish(&self, signal: &Signal) -> impl Future<Output = Result<(), PublishError>> + Send;
}

pub trait SignalRepository: Send + Sync {
    fn sent_today(&self) -> impl Future<Output = Result<u64, RepositoryError>> + Send;

    fn next_pending(
        &self,
        threshold: Threshold,
    ) -> impl Future<Output = Result<Option<Signal>, RepositoryError>> + Send;

    fn mark_sent(&self, id: &str) -> impl Future<Output = Result<(), RepositoryError>> + Send;

    fn mark_refused(
        &self,
        id: &str,
        reason: &str,
    ) -> impl Future<Output = Result<(), RepositoryError>> + Send;
}
