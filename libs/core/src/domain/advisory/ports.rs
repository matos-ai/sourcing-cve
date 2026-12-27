use thiserror::Error;

use super::{Advisory, Source, Window};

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
