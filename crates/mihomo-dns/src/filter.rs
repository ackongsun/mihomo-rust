use std::io;

/// Compiled Clash DNS wildcard labels. A bare '*' matches one label; the '+.'
/// prefix includes the apex and any number of labels. No regex engine or
/// per-request pattern compilation is needed.
pub(super) struct DomainFilter {
    patterns: Vec<Pattern>,
    whitelist: bool,
}
struct Pattern {
    suffix: String,
    labels: Vec<String>,
    apex: bool,
    recursive: bool,
}
impl DomainFilter {
    pub(super) fn new(patterns: &[String], whitelist: bool) -> io::Result<Self> {
        let patterns = patterns
            .iter()
            .map(|raw| {
                let (text, apex, recursive) = if let Some(text) = raw.strip_prefix("+.") {
                    (text, true, true)
                } else if let Some(text) = raw.strip_prefix('.') {
                    (text, false, true)
                } else {
                    (raw.as_str(), true, false)
                };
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
                    labels: text.split('.').map(str::to_ascii_lowercase).collect(),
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
        let matched = self.patterns.iter().any(|pattern| {
            if pattern.recursive && !pattern.suffix.contains('*') {
                return (pattern.apex && name.eq_ignore_ascii_case(&pattern.suffix))
                    || name.len() > pattern.suffix.len()
                        && name.as_bytes()[name.len() - pattern.suffix.len() - 1] == b'.'
                        && name.as_bytes()[name.len() - pattern.suffix.len()..]
                            .eq_ignore_ascii_case(pattern.suffix.as_bytes());
            }
            let mut labels = name.rsplit('.');
            let matched = pattern.labels.iter().rev().all(|expected| {
                labels.next().is_some_and(|label| {
                    !label.is_empty() && (expected == "*" || label.eq_ignore_ascii_case(expected))
                })
            });
            matched
                && (if pattern.recursive {
                    pattern.apex || labels.next().is_some()
                } else {
                    labels.next().is_none()
                })
        });
        matched == self.whitelist
    }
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
