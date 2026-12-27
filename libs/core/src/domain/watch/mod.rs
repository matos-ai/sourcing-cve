use std::str::FromStr;

use thiserror::Error;

use super::advisory::Advisory;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WatchError {
    #[error("the keyword {0:?} has no letter and no digit")]
    Keyword(String),
    #[error("at least one keyword is required")]
    NoKeyword,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keyword(String);

impl FromStr for Keyword {
    type Err = WatchError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let words = words(raw);
        if words.trim().is_empty() {
            return Err(WatchError::Keyword(raw.to_owned()));
        }
        Ok(Self(words))
    }
}

impl Keyword {
    fn is_in(&self, words: &str) -> bool {
        words.contains(&self.0)
    }
}

#[derive(Debug, Clone)]
pub struct Watch {
    keywords: Vec<Keyword>,
    excluded: Vec<Keyword>,
}

impl Watch {
    pub fn new(keywords: Vec<Keyword>, excluded: Vec<Keyword>) -> Result<Self, WatchError> {
        if keywords.is_empty() {
            return Err(WatchError::NoKeyword);
        }
        Ok(Self { keywords, excluded })
    }

    pub fn keeps(&self, advisory: &Advisory) -> bool {
        let products: Vec<String> = advisory.products.iter().map(|name| words(name)).collect();
        let text = [
            words(advisory.title.as_deref().unwrap_or_default()),
            words(&advisory.summary),
        ];
        let named = if products.is_empty() {
            &text[..]
        } else {
            &products
        };
        any(&self.keywords, named) && !any(&self.excluded, &products) && !any(&self.excluded, &text)
    }
}

fn any(keywords: &[Keyword], texts: &[String]) -> bool {
    texts
        .iter()
        .any(|text| keywords.iter().any(|keyword| keyword.is_in(text)))
}

fn words(text: &str) -> String {
    let mut words = String::with_capacity(text.len() + 2);
    words.push(' ');
    for word in text
        .split(|character: char| !character.is_alphanumeric())
        .filter(|word| !word.is_empty())
    {
        words.extend(word.chars().flat_map(char::to_lowercase));
        words.push(' ');
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keywords(raw: &[&str]) -> Vec<Keyword> {
        raw.iter().map(|word| word.parse().unwrap()).collect()
    }

    fn keeps(wanted: &[&str], excluded: &[&str], products: &[&str], summary: &str) -> bool {
        Watch::new(keywords(wanted), keywords(excluded))
            .unwrap()
            .keeps(&Advisory {
                id: "CVE-2026-1".into(),
                cves: vec!["CVE-2026-1".into()],
                title: None,
                summary: summary.into(),
                products: products.iter().map(|name| (*name).to_owned()).collect(),
                severity: None,
                url: "https://nvd.nist.gov/vuln/detail/CVE-2026-1".into(),
                published_at: "2026-12-26T09:00:00Z".parse().unwrap(),
            })
    }

    #[test]
    fn spec_cve_1_a_keyword_is_a_whole_word_of_a_product_name() {
        let wanted = ["keycloak", "microsoft entra"];

        assert!(keeps(&wanted, &[], &["Red Hat Build of Keycloak"], ""));
        assert!(keeps(&wanted, &[], &["org.keycloak:keycloak-services"], ""));
        assert!(keeps(&wanted, &[], &["Microsoft Entra ID"], ""));
        assert!(!keeps(&wanted, &[], &["Microsoft Edge"], ""));
        assert!(!keeps(&["ipa"], &[], &["Principal"], ""));
    }

    #[test]
    fn spec_cve_1_a_product_that_only_mentions_the_keyword_is_dropped() {
        let summary = "The Keycloak login of phpMyFAQ skips a check";

        assert!(!keeps(&["keycloak"], &[], &["phpMyFAQ"], summary));
    }

    #[test]
    fn spec_cve_1_the_text_is_read_when_no_product_is_named() {
        assert!(keeps(&["keycloak"], &[], &[], "A flaw in Keycloak."));
    }

    #[test]
    fn spec_cve_2_an_excluded_word_discards_the_advisory() {
        let excluded = ["wordpress"];

        assert!(!keeps(&["okta"], &excluded, &["Okta for WordPress"], ""));
        assert!(!keeps(
            &["okta"],
            &excluded,
            &["Okta"],
            "A WordPress plugin"
        ));
        assert!(keeps(&["okta"], &excluded, &["Okta"], "A server"));
    }

    #[test]
    fn a_watch_needs_a_readable_keyword() {
        assert_eq!(
            " - ".parse::<Keyword>(),
            Err(WatchError::Keyword(" - ".into()))
        );
        assert_eq!(
            Watch::new(vec![], vec![]).err(),
            Some(WatchError::NoKeyword)
        );
    }
}
