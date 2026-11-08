use std::borrow::Cow;
use std::io;

use mihomo_config::DnsFallbackFilter;

/// Compiled Clash DNS wildcard labels. A bare '*' matches one label; the '+.'
/// prefix includes the apex and any number of labels. No regex engine or
/// per-request pattern compilation is needed.
pub(super) struct DomainFilter {
    patterns: Vec<Pattern>,
    whitelist: bool,
}
struct Pattern {
    suffix: String,
    minimum_bytes: usize,
    apex: bool,
    recursive: bool,
}
impl DomainFilter {
    /// Go's fallback trie accepts a wider grammar than the fake-IP entrance.
    pub(super) fn new_fallback(patterns: &[String]) -> io::Result<Self> {
        DnsFallbackFilter {
            geoip: false,
            geoip_code: String::new(),
            domain: patterns.to_vec(),
            ..DnsFallbackFilter::default()
        }
        .validate()
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid DNS fallback domain filter",
            )
        })?;
        let patterns = patterns
            .iter()
            .map(|raw| {
                let (text, apex, recursive) = pattern_parts(raw);
                let suffix = go_lower(text);
                Pattern {
                    minimum_bytes: minimum_pattern_bytes(&suffix),
                    suffix,
                    apex,
                    recursive,
                }
            })
            .collect();
        Ok(Self {
            patterns,
            whitelist: false,
        })
    }

    /// Match an already rendered Go DNS presentation key. The transport has
    /// escaped labels and removed trailing dots; do not parse escapes or IDNA.
    pub(super) fn matches(&self, name: &str) -> bool {
        let normalized = if name.is_ascii() {
            Cow::Borrowed(name)
        } else {
            Cow::Owned(go_lower(name))
        };
        self.matches_name(&normalized, true)
    }

    pub(super) fn new(patterns: &[String], whitelist: bool) -> io::Result<Self> {
        let patterns = patterns
            .iter()
            .map(|raw| {
                let (text, apex, recursive) = pattern_parts(raw);
                if text.is_empty()
                    || text.len() > 253
                    || !text.is_ascii()
                    || text.split('.').any(|label| {
                        label.is_empty()
                            || label.len() > 63
                            || (label != "*"
                                && !label
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
                    })
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid DNS fake-IP filter",
                    ));
                }
                Ok(Pattern {
                    suffix: text.to_ascii_lowercase(),
                    minimum_bytes: minimum_pattern_bytes(text),
                    apex,
                    recursive,
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Self {
            patterns,
            whitelist,
        })
    }
    /// True means this name receives a synthetic address.
    pub(super) fn should_fake(&self, name: &str) -> bool {
        let name = name.strip_suffix('.').unwrap_or(name);
        self.matches_name(name, false) == self.whitelist
    }

    fn matches_name(&self, name: &str, go_domain_set: bool) -> bool {
        if name.is_empty() {
            return false;
        }
        self.patterns.iter().any(|pattern| {
            // Internal Go DomainSet wildcards can consume an empty segment.
            // All literal bytes are still required, so oversized patterns can
            // be rejected without scanning their label contents per query.
            if name.len() < pattern.minimum_bytes {
                return false;
            }
            let mut labels = name.rsplit('.');
            let matched = pattern.suffix.rsplit('.').all(|expected| {
                labels.next().is_some_and(|label| {
                    if expected == "*" {
                        !label.is_empty() || go_domain_set && labels.clone().next().is_some()
                    } else {
                        label.eq_ignore_ascii_case(expected)
                    }
                })
            });
            matched
                && (if pattern.recursive {
                    if go_domain_set {
                        match labels.next() {
                            None => pattern.apex,
                            Some(prefix) => !prefix.is_empty() || labels.next().is_some(),
                        }
                    } else {
                        pattern.apex || labels.next().is_some()
                    }
                } else {
                    labels.next().is_none()
                })
        })
    }
}

fn minimum_pattern_bytes(suffix: &str) -> usize {
    suffix.bytes().filter(|byte| *byte != b'*').count()
}

fn pattern_parts(raw: &str) -> (&str, bool, bool) {
    if let Some(text) = raw.strip_prefix("+.") {
        (text, true, true)
    } else if let Some(text) = raw.strip_prefix('.') {
        (text, false, true)
    } else {
        (raw, true, false)
    }
}

/// Go strings.ToLower maps one rune at a time, without Rust str's contextual
/// final sigma or the full lowercase expansion of U+0130.
pub(super) fn go_lower(value: &str) -> String {
    value
        .chars()
        .map(|character| character.to_lowercase().next().unwrap_or(character))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn filters_distinguish_exact_single_label_and_recursive_apex() {
        for (pattern, yes, no) in [
            (
                "exact.test",
                vec!["EXACT.test."],
                vec!["a.exact.test", "notexact.test"],
            ),
            (
                "*.one.test",
                vec!["a.one.test"],
                vec!["one.test", "a.b.one.test"],
            ),
            (
                ".sub.test",
                vec!["a.sub.test", "a.b.sub.test"],
                vec!["sub.test", "notsub.test"],
            ),
            (
                "+.all.test",
                vec!["all.test", "a.all.test", "a.b.all.test"],
                vec!["notall.test"],
            ),
            (
                "*.*.two.test",
                vec!["a.b.two.test"],
                vec!["a.two.test", "a.b.c.two.test"],
            ),
        ] {
            for whitelist in [false, true] {
                let filter = DomainFilter::new(&[pattern.into()], whitelist).unwrap();
                for name in &yes {
                    assert_eq!(filter.should_fake(name), whitelist, "{pattern}/{name}");
                }
                for name in &no {
                    assert_eq!(filter.should_fake(name), !whitelist, "{pattern}/{name}");
                }
            }
        }
    }
    #[test]
    fn unsupported_and_malformed_filters_fail_with_fixed_text() {
        for pattern in [
            "geosite:private",
            "rule-set:provider",
            "a*.test",
            "",
            "+.",
            "a..test",
            "http://x.test",
            "a\nb.test",
        ] {
            assert_eq!(
                DomainFilter::new(&[pattern.into()], false)
                    .err()
                    .unwrap()
                    .to_string(),
                "invalid DNS fake-IP filter"
            );
        }
    }
}
