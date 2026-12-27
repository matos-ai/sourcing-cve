use std::num::NonZeroU32;

use chrono::{DateTime, Utc};
use thiserror::Error;

use crate::domain::{
    advisory::{Severity, ports::RepositoryError},
    signal::{
        Threshold,
        ports::{PublishError, SignalPublisher, SignalRepository},
    },
};

#[derive(Debug, Error)]
pub enum SendSignalError {
    #[error(transparent)]
    Publish(PublishError),
    #[error(transparent)]
    Repository(#[from] RepositoryError),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Delivery {
    Sent { id: String },
    Refused { id: String, reason: String },
    NothingToSend,
    DailyLimitReached,
}

#[derive(Debug, Clone)]
pub struct SendSignal<P, R> {
    publisher: P,
    repository: R,
    min_severity: Severity,
    max_per_day: NonZeroU32,
}

impl<P: SignalPublisher, R: SignalRepository> SendSignal<P, R> {
    pub fn new(
        publisher: P,
        repository: R,
        min_severity: Severity,
        max_per_day: NonZeroU32,
    ) -> Self {
        Self {
            publisher,
            repository,
            min_severity,
            max_per_day,
        }
    }

    pub async fn execute(&self, now: DateTime<Utc>) -> Result<Delivery, SendSignalError> {
        if self.repository.sent_today().await? >= u64::from(self.max_per_day.get()) {
            return Ok(Delivery::DailyLimitReached);
        }
        let threshold = Threshold::new(self.min_severity, now);
        let Some(signal) = self.repository.next_pending(threshold).await? else {
            return Ok(Delivery::NothingToSend);
        };
        let id = signal.id.clone();
        match self.publisher.publish(&signal).await {
            Ok(()) => {
                self.repository.mark_sent(&id).await?;
                Ok(Delivery::Sent { id })
            }
            Err(PublishError::Refused(reason)) => {
                self.repository.mark_refused(&id, &reason).await?;
                Ok(Delivery::Refused { id, reason })
            }
            Err(error) => Err(SendSignalError::Publish(error)),
        }
    }
}
