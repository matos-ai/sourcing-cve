use std::time::Duration;

use chrono::Utc;
use sourcing_cve_core::{
    application::{Delivery, SendSignal, SendSignalError},
    domain::signal::ports::{PublishError, SignalPublisher, SignalRepository},
};
use tokio::time::sleep;
use tracing::{info, warn};

const POLL_INTERVAL: Duration = Duration::from_secs(10);
const DAILY_LIMIT_INTERVAL: Duration = Duration::from_secs(600);
const FIRST_RETRY: Duration = Duration::from_secs(1);
const LAST_RETRY: Duration = Duration::from_secs(300);

pub async fn send<P: SignalPublisher, R: SignalRepository>(send_signal: SendSignal<P, R>) {
    let mut retry = FIRST_RETRY;
    loop {
        let wait = match send_signal.execute(Utc::now()).await {
            Ok(delivery) => {
                retry = FIRST_RETRY;
                after(delivery)
            }
            Err(SendSignalError::Publish(PublishError::RateLimited(wait))) => {
                info!(wait = ?wait, "matos asks to wait");
                wait
            }
            Err(error) => {
                let wait = retry;
                warn!(%error, retry_in = ?wait, "cve not sent");
                retry = (retry * 2).min(LAST_RETRY);
                wait
            }
        };
        sleep(wait).await;
    }
}

fn after(delivery: Delivery) -> Duration {
    match delivery {
        Delivery::Sent { id } => {
            info!(id, "cve sent to matos");
            Duration::ZERO
        }
        Delivery::Refused { id, reason } => {
            warn!(id, reason, "cve refused by matos");
            Duration::ZERO
        }
        Delivery::NothingToSend => POLL_INTERVAL,
        Delivery::DailyLimitReached => {
            info!("daily limit reached, the next cves wait for tomorrow");
            DAILY_LIMIT_INTERVAL
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        num::NonZeroU32,
        sync::{Arc, Mutex},
    };

    use sourcing_cve_core::domain::{
        advisory::{Severity, Source, ports::RepositoryError},
        signal::{Signal, Threshold},
    };
    use tokio::time::Instant;

    use super::*;

    #[derive(Clone)]
    struct Busy {
        started: Instant,
        attempts: Arc<Mutex<Vec<u64>>>,
    }

    impl SignalPublisher for Busy {
        async fn publish(&self, _: &Signal) -> Result<(), PublishError> {
            let mut attempts = self.attempts.lock().unwrap();
            attempts.push(self.started.elapsed().as_secs());
            match attempts.len() {
                1 => Err(PublishError::RateLimited(Duration::from_secs(60))),
                2 | 3 => Err(PublishError::Unavailable("down".into())),
                _ => Ok(()),
            }
        }
    }

    impl SignalRepository for Busy {
        async fn sent_today(&self) -> Result<u64, RepositoryError> {
            Ok(self.attempts.lock().unwrap().len().saturating_sub(3) as u64)
        }

        async fn next_pending(&self, _: Threshold) -> Result<Option<Signal>, RepositoryError> {
            Ok(Some(Signal {
                id: "CVE-2026-1".into(),
                cves: vec!["CVE-2026-1".into()],
                title: None,
                summary: "A flaw.".into(),
                products: vec!["Keycloak".into()],
                severity: Some(Severity::High),
                sources: vec![Source::Nvd],
                urls: vec![],
                published_at: "2026-12-26T09:12:00Z".parse().unwrap(),
            }))
        }

        async fn mark_sent(&self, _: &str) -> Result<(), RepositoryError> {
            Ok(())
        }

        async fn mark_refused(&self, _: &str, _: &str) -> Result<(), RepositoryError> {
            Ok(())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn spec_cve_9_the_requested_wait_is_respected_then_failures_are_retried() {
        let busy = Busy {
            started: Instant::now(),
            attempts: Arc::default(),
        };
        let send_signal = SendSignal::new(
            busy.clone(),
            busy.clone(),
            Severity::Medium,
            NonZeroU32::MIN,
        );

        let ended = tokio::time::timeout(Duration::from_secs(3600), send(send_signal)).await;

        assert!(ended.is_err());
        assert_eq!(*busy.attempts.lock().unwrap(), [0, 60, 61, 63]);
    }
}
