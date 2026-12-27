pub mod ports;

use std::{fmt, str::FromStr};

use chrono::{DateTime, Utc};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AdvisoryError {
    #[error("the source {0:?} is not one of nvd, bugzilla, ubuntu")]
    Source(String),
    #[error("the severity {0:?} is not one of low, medium, high, critical")]
    Severity(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
    fn severities_are_ordered() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
    }
}
