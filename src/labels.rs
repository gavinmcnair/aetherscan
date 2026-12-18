//! UI strings, read from the `*.properties` files in `assets/labels`.

use std::collections::HashMap;
use std::sync::OnceLock;

pub const LANGUAGES: &[&str] = &[
    "system", "en", "ru", "de", "hu", "lt", "pl", "es", "fi", "fr", "it", "ja", "ga_IE", "ku", "tr", "gr", "pt_BR",
    "vi", "zh_CN", "zh_TW",
];

const ENGLISH: &str = include_str!("../assets/labels/messages.properties");
/// Texts of the features that are new in this application
const ENGLISH_EXTRA: &str = include_str!("../assets/labels/aetherscan.properties");

fn source(language: &str) -> Option<&'static str> {
    Some(match language {
        "ru" => include_str!("../assets/labels/messages_ru.properties"),
        "de" => include_str!("../assets/labels/messages_de.properties"),
        "hu" => include_str!("../assets/labels/messages_hu.properties"),
        "lt" => include_str!("../assets/labels/messages_lt.properties"),
        "pl" => include_str!("../assets/labels/messages_pl.properties"),
        "es" => include_str!("../assets/labels/messages_es.properties"),
        "et" => include_str!("../assets/labels/messages_et.properties"),
        "fi" => include_str!("../assets/labels/messages_fi.properties"),
        "fr" => include_str!("../assets/labels/messages_fr.properties"),
        "it" => include_str!("../assets/labels/messages_it.properties"),
        "ja" => include_str!("../assets/labels/messages_ja.properties"),
        "ga_IE" => include_str!("../assets/labels/messages_ga_IE.properties"),
        "ku" => include_str!("../assets/labels/messages_ku.properties"),
        "tr" => include_str!("../assets/labels/messages_tr.properties"),
        "gr" => include_str!("../assets/labels/messages_gr.properties"),
        "pt_BR" => include_str!("../assets/labels/messages_pt_BR.properties"),
        "vi" => include_str!("../assets/labels/messages_vi.properties"),
        "zh_CN" => include_str!("../assets/labels/messages_zh_CN.properties"),
        "zh_TW" => include_str!("../assets/labels/messages_zh_TW.properties"),
        _ => return None,
    })
}

pub struct Labels {
    pub language: String,
    labels: HashMap<String, String>,
    fallback: HashMap<String, String>,
}

static INSTANCE: OnceLock<Labels> = OnceLock::new();

impl Labels {
    pub fn new(language: &str) -> Self {
        let language = if language == "system" { system_language() } else { language.to_string() };
        Labels {
            labels: source(&language).map(parse_properties).unwrap_or_default(),
            fallback: parse_properties(ENGLISH).into_iter().chain(parse_properties(ENGLISH_EXTRA)).collect(),
            language,
        }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.labels.get(key).or_else(|| self.fallback.get(key)).map(String::as_str)
    }
}

/// Selects the language. Only the first call has any effect, so it must come before any label is used.
pub fn init(language: &str) {
    let _ = INSTANCE.set(Labels::new(language));
}

pub fn language() -> &'static str {
    &INSTANCE.get_or_init(|| Labels::new("en")).language
}

/// The label for a key, or the key itself if it does not exist.
pub fn label(key: &str) -> &str {
    label_opt(key).unwrap_or(key)
}

pub fn label_opt(key: &str) -> Option<&'static str> {
    INSTANCE.get_or_init(|| Labels::new("en")).get(key)
}

/// A label without its `&` mnemonic markers.
pub fn plain(key: &str) -> String {
    label(key).replace('&', "")
}

fn system_language() -> String {
    let locale = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|v| !v.is_empty()))
        .unwrap_or_default();
    language_for_locale(&locale)
}

fn language_for_locale(locale: &str) -> String {
    let locale = locale.split(['.', '@']).next().unwrap_or_default();
    let language = locale.split('_').next().unwrap_or_default();
    let language = match language {
        "el" => "gr",
        "pt" => "pt_BR",
        "ga" => "ga_IE",
        "ckb" => "ku",
        "zh" if locale.ends_with("TW") || locale.ends_with("HK") => "zh_TW",
        "zh" => "zh_CN",
        other => other,
    };
    if source(language).is_some() { language.to_string() } else { "en".to_string() }
}

/// Parses the Java `.properties` format.
fn parse_properties(text: &str) -> HashMap<String, String> {
    let mut result = HashMap::new();
    let mut lines = text.trim_start_matches('\u{feff}').lines();
    while let Some(line) = lines.next() {
        let line = line.trim_start();
        if line.is_empty() || line.starts_with(['#', '!']) {
            continue;
        }
        let mut logical = line.to_string();
        // an odd number of trailing backslashes continues the line
        while logical.chars().rev().take_while(|c| *c == '\\').count() % 2 == 1 {
            logical.pop();
            match lines.next() {
                Some(next) => logical.push_str(next.trim_start()),
                None => break,
            }
        }
        if let Some((key, value)) = logical.split_once('=') {
            let value = unescape(value.trim_start());
            result.insert(key.trim_end().to_string(), value);
        }
    }
    result
}

fn unescape(value: &str) -> String {
    let mut result = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            result.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => result.push('\n'),
            Some('r') => result.push('\r'),
            Some('t') => result.push('\t'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                result.extend(u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32));
            }
            Some(other) => result.push(other),
            None => {}
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_escapes_and_continuations() {
        let p = parse_properties("# c\na=b\\u0020c\\n\nlong=one\\n\\\n  two\nkey.x = y\n");
        assert_eq!(p["a"], "b c\n");
        assert_eq!(p["long"], "one\ntwo");
        assert_eq!(p["key.x"], "y");
    }

    #[test]
    fn every_language_loads_and_falls_back_to_english() {
        for language in LANGUAGES.iter().filter(|l| !["system", "en"].contains(l)) {
            let labels = Labels::new(language);
            assert!(labels.labels.contains_key("button.start"), "{language}");
            assert!(labels.get("unit.ms").is_some());
        }
        assert!(Labels::new("de").get("no.such.key").is_none());
    }

    #[test]
    fn locales_map_to_languages() {
        assert_eq!(language_for_locale("de_AT.UTF-8"), "de");
        assert_eq!(language_for_locale("el_GR.UTF-8"), "gr");
        assert_eq!(language_for_locale("zh_TW.UTF-8"), "zh_TW");
        assert_eq!(language_for_locale("zh_CN"), "zh_CN");
        assert_eq!(language_for_locale("C.UTF-8"), "en");
        assert_eq!(language_for_locale("en_GB.UTF-8"), "en");
    }

    #[test]
    fn labels_name_no_other_scanner() {
        for language in LANGUAGES.iter().filter(|l| **l != "system") {
            let labels = Labels::new(language);
            for (key, value) in labels.labels.iter().chain(&labels.fallback) {
                assert!(!value.contains("IP Scanner") && !value.contains("Scanóir IP"), "{language} {key}: {value}");
            }
        }
    }
}
