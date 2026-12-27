pub mod ports;

use std::{fmt, str::FromStr};

use chrono::{DateTime, TimeDelta, Utc};
use thiserror::Error;

const OVERLAP: TimeDelta = TimeDelta::hours(2);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AdvisoryError {
    #[error("the source {0:?} is not one of nvd, bugzilla, ubuntu")]
    Source(String),
    #[error("the severity {0:?} is not one of low, medium, high, critical")]
    Severity(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    Nvd,
    Bugzilla,
    Ubuntu,
}

impl Source {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nvd => "nvd",
            Self::Bugzilla => "bugzilla",
            Self::Ubuntu => "ubuntu",
        }
    }

    const fn longest_window(self) -> TimeDelta {
        match self {
            Self::Nvd | Self::Bugzilla => TimeDelta::days(1),
            Self::Ubuntu => TimeDelta::days(365),
        }
    }

    pub const fn rates_severity(self) -> bool {
        !matches!(self, Self::Ubuntu)
    }
}

impl fmt::Display for Source {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Source {
    type Err = AdvisoryError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        [Self::Nvd, Self::Bugzilla, Self::Ubuntu]
            .into_iter()
            .find(|source| source.as_str().eq_ignore_ascii_case(raw.trim()))
            .ok_or_else(|| AdvisoryError::Source(raw.to_owned()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl FromStr for Severity {
    type Err = AdvisoryError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        [Self::Low, Self::Medium, Self::High, Self::Critical]
            .into_iter()
            .find(|severity| severity.as_str().eq_ignore_ascii_case(raw.trim()))
            .ok_or_else(|| AdvisoryError::Severity(raw.to_owned()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub from: DateTime<Utc>,
    pub until: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub started_at: DateTime<Utc>,
    pub read_until: DateTime<Utc>,
}

impl Position {
    pub fn next_window(&self, source: Source, now: DateTime<Utc>) -> Option<Window> {
        let until = now.min(self.read_until + source.longest_window());
        (until > self.read_until).then(|| Window {
            from: self.read_until - OVERLAP,
            until,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advisory {
    pub id: String,
    pub cves: Vec<String>,
    pub title: Option<String>,
    pub summary: String,
    pub products: Vec<String>,
    pub severity: Option<Severity>,
    pub url: String,
    pub published_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sources_and_severities_are_read_by_name() {
        assert_eq!(" NVD".parse(), Ok(Source::Nvd));
        assert_eq!(
            "debian".parse::<Source>(),
            Err(AdvisoryError::Source("debian".into()))
        );
        assert_eq!("High".parse(), Ok(Severity::High));
        assert_eq!(
            "none".parse::<Severity>(),
            Err(AdvisoryError::Severity("none".into()))
        );
    }

    #[test]
    fn spec_cve_7_a_late_position_catches_up_one_window_at_a_time() {
        let at = |date: &str| date.parse::<DateTime<Utc>>().unwrap();
        let position = Position {
            started_at: at("2026-12-01T00:00:00Z"),
            read_until: at("2026-12-20T00:00:00Z"),
        };
        let from = at("2026-12-19T22:00:00Z");
        let now = at("2026-12-26T00:00:00Z");

        assert_eq!(
            position.next_window(Source::Nvd, now),
            Some(Window {
                from,
                until: at("2026-12-21T00:00:00Z")
            })
        );
        assert_eq!(
            position.next_window(Source::Ubuntu, now),
            Some(Window { from, until: now })
        );
        assert_eq!(position.next_window(Source::Nvd, position.read_until), None);
    }

    #[test]
    fn severities_are_ordered() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
    }
}
