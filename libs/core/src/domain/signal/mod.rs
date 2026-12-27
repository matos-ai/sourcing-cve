pub mod ports;

use chrono::{DateTime, TimeDelta, Utc};

use super::advisory::{Severity, Source};

const RATING_WAIT: TimeDelta = TimeDelta::days(3);
const TITLE_MAX_CHARS: usize = 160;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    pub id: String,
    pub cves: Vec<String>,
    pub title: Option<String>,
    pub summary: String,
    pub products: Vec<String>,
    pub severity: Option<Severity>,
    pub sources: Vec<Source>,
    pub urls: Vec<String>,
    pub published_at: DateTime<Utc>,
}

impl Signal {
    pub fn card_title(&self) -> String {
        let text = self.title.as_deref().unwrap_or(&self.summary);
        let words = [self.id.as_str()]
            .into_iter()
            .chain(text.split_whitespace())
            .collect::<Vec<_>>()
            .join(" ");
        shortened(&words, TITLE_MAX_CHARS)
    }
}

pub fn shortened(text: &str, max_chars: usize) -> String {
    match text.char_indices().nth(max_chars) {
        Some((end, _)) => format!("{}…", text[..end].trim_end()),
        None => text.to_owned(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Threshold {
    pub min_severity: Severity,
    pub unrated_seen_before: DateTime<Utc>,
}

impl Threshold {
    pub fn new(min_severity: Severity, now: DateTime<Utc>) -> Self {
        let wait = match min_severity {
            Severity::Low => TimeDelta::zero(),
            _ => RATING_WAIT,
        };
        Self {
            min_severity,
            unrated_seen_before: now - wait,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signal(title: Option<&str>, summary: &str) -> Signal {
        Signal {
            id: "CVE-2026-1".into(),
            cves: vec!["CVE-2026-1".into()],
            title: title.map(str::to_owned),
            summary: summary.into(),
            products: vec![],
            severity: None,
            sources: vec![Source::Nvd],
            urls: vec![],
            published_at: "2026-12-26T09:00:00Z".parse().unwrap(),
        }
    }

    #[test]
    fn the_card_title_names_the_cve_then_the_problem() {
        assert_eq!(
            signal(Some("keycloak: Takeover"), "A flaw.").card_title(),
            "CVE-2026-1 keycloak: Takeover"
        );
        assert_eq!(
            signal(None, "authentik before\n2026.5.9").card_title(),
            "CVE-2026-1 authentik before 2026.5.9"
        );
        let long = signal(None, &"é".repeat(500)).card_title();
        assert_eq!(long.chars().count(), TITLE_MAX_CHARS + 1);
        assert!(long.ends_with('…'));
    }

    #[test]
    fn spec_cve_4_an_unrated_cve_waits_only_if_a_rating_could_discard_it() {
        let now = "2026-12-26T09:00:00Z".parse().unwrap();

        assert_eq!(Threshold::new(Severity::Low, now).unrated_seen_before, now);
        assert_eq!(
            Threshold::new(Severity::Medium, now).unrated_seen_before,
            now - TimeDelta::days(3)
        );
    }
}
