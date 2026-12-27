use std::time::Duration;

use chrono::Utc;
use sourcing_cve_core::{
    application::ReadSource,
    domain::advisory::{
        Severity, Source,
        ports::{AdvisoryFeed, AdvisoryRepository},
    },
};
use tokio::time::sleep;
use tracing::{debug, info, warn};

const FIRST_RETRY: Duration = Duration::from_secs(10);
const LAST_RETRY: Duration = Duration::from_secs(600);

const fn poll_interval(source: Source) -> Duration {
    let minutes = match source {
        Source::Nvd => 120,
        Source::Bugzilla => 15,
        Source::Ubuntu => 60,
    };
    Duration::from_secs(minutes * 60)
}

pub async fn follow<F: AdvisoryFeed, R: AdvisoryRepository>(
    read_source: ReadSource<F, R>,
    source: Source,
) {
    let mut retry = FIRST_RETRY;
    loop {
        match read_source.execute(source, Utc::now()).await {
            Ok(reading) => {
                retry = FIRST_RETRY;
                for advisory in &reading.new {
                    info!(
                        %source,
                        id = advisory.id,
                        severity = advisory.severity.map(Severity::as_str),
                        products = ?advisory.products,
                        "cve found"
                    );
                }
                debug!(%source, read = reading.read, "source read");
                if reading.is_up_to_date {
                    sleep(poll_interval(source)).await;
                }
            }
            Err(error) => {
                warn!(%source, %error, retry_in = ?retry, "source not read");
                sleep(retry).await;
                retry = (retry * 2).min(LAST_RETRY);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use chrono::{DateTime, TimeDelta};
    use sourcing_cve_core::domain::{
        advisory::{
            Advisory, Position, Window,
            ports::{FeedError, RepositoryError},
        },
        watch::Watch,
    };
    use tokio::time::{Instant, timeout};

    use super::*;

    #[derive(Clone)]
    struct Unstable {
        started: Instant,
        attempts: Arc<Mutex<Vec<u64>>>,
    }

    impl AdvisoryFeed for Unstable {
        async fn changed(&self, _: Source, _: Window) -> Result<Vec<Advisory>, FeedError> {
            let mut attempts = self.attempts.lock().unwrap();
            attempts.push(self.started.elapsed().as_secs());
            match attempts.len() {
                1 | 2 => Err(FeedError::Unreachable("down".into())),
                _ => Ok(vec![]),
            }
        }
    }

    impl AdvisoryRepository for Unstable {
        async fn position(&self, _: Source, _: DateTime<Utc>) -> Result<Position, RepositoryError> {
            let read_until = Utc::now() - TimeDelta::minutes(5);
            Ok(Position {
                started_at: read_until,
                read_until,
            })
        }

        async fn record(
            &self,
            _: Source,
            _: Position,
            _: DateTime<Utc>,
            _: &[Advisory],
        ) -> Result<Vec<String>, RepositoryError> {
            Ok(vec![])
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_failing_source_is_retried_then_read_at_its_own_pace() {
        let feed = Unstable {
            started: Instant::now(),
            attempts: Arc::default(),
        };
        let watch = Watch::new(vec!["keycloak".parse().unwrap()], vec![]).unwrap();
        let read = ReadSource::new(feed.clone(), feed.clone(), watch, TimeDelta::zero());

        let ended = timeout(Duration::from_secs(1000), follow(read, Source::Bugzilla)).await;

        assert!(ended.is_err());
        assert_eq!(*feed.attempts.lock().unwrap(), [0, 10, 30, 930]);
    }
}
