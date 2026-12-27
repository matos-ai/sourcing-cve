use std::{num::NonZeroU32, str::FromStr};

use clap::{Parser, value_parser};

use sourcing_cve_core::domain::{
    advisory::{Severity, Source},
    watch::Keyword,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct List<T>(pub Vec<T>);

impl<T: FromStr> FromStr for List<T> {
    type Err = T::Err;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        raw.split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(str::parse)
            .collect::<Result<_, _>>()
            .map(Self)
    }
}

#[derive(Parser)]
#[command(version, about = "Keeps the new CVEs that name a watched product")]
pub struct Settings {
    #[arg(
        help = "Where to look for CVEs, separated by commas, among `nvd,bugzilla,ubuntu`",
        long,
        env = "SOURCES",
        default_value = "nvd,bugzilla,ubuntu"
    )]
    pub sources: List<Source>,
    #[arg(
        help = "Product names to keep, separated by commas, such as `keycloak,okta`",
        long,
        env = "KEYWORDS"
    )]
    pub keywords: List<Keyword>,
    #[arg(
        help = "Words that discard a CVE, separated by commas, such as `wordpress`",
        long,
        env = "EXCLUDE",
        default_value = ""
    )]
    pub exclude: List<Keyword>,
    #[arg(
        help = "Days of CVEs to read back at the very first start",
        long,
        env = "LOOKBACK_DAYS",
        default_value = "1",
        value_parser = value_parser!(u16).range(0..=90)
    )]
    pub lookback_days: u16,
    #[arg(
        help = "Postgres database of this deployment",
        long,
        env = "DATABASE_URL",
        hide_env_values = true
    )]
    pub database_url: String,
    #[arg(
        help = "Webhook address of the Matos source that receives the CVEs; nothing is sent when empty",
        long,
        env = "MATOS_URL",
        hide_env_values = true,
        default_value = ""
    )]
    pub matos_url: String,
    #[arg(
        help = "Lowest severity sent to Matos: low, medium, high or critical",
        long,
        env = "MIN_SEVERITY",
        default_value = "medium"
    )]
    pub min_severity: Severity,
    #[arg(
        help = "CVEs sent to Matos per day at most, most severe first (UTC)",
        long,
        env = "MAX_PER_DAY",
        default_value = "20"
    )]
    pub max_per_day: NonZeroU32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_skips_blanks_and_reports_a_bad_item() {
        let sources: List<Source> = "nvd, ubuntu,".parse().unwrap();

        assert_eq!(sources.0, [Source::Nvd, Source::Ubuntu]);
        assert_eq!("".parse::<List<Keyword>>().unwrap().0, []);
        assert!("nvd,debian".parse::<List<Source>>().is_err());
    }
}
