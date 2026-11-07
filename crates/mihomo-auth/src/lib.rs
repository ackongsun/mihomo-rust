//! Inbound authentication for mihomo's HTTP and SOCKS5 proxy listeners.
//!
//! Mirrors mihomo's `authentication` semantics:
//!
//! * When NO credentials are configured, the inbound is **open** — anonymous
//!   clients are always accepted.
//! * When credentials exist, a request must match one of the configured
//!   `user:pass` pairs.
//!
//! Supported verification paths:
//!
//! * [`Authenticator::authenticate`] — plain username/password pair
//!   (SOCKS5 username/password auth, or already-decoded HTTP basic auth).
//! * [`Authenticator::authenticate_http_basic`] — the VALUE of an HTTP
//!   `Proxy-Authorization` / `Authorization` header of the form
//!   `Basic <base64(user:pass)>` (scheme matched case-insensitively).
//!
//! # Security notes
//!
//! * Password comparison uses [`subtle::ConstantTimeEq`], never `==`.
//! * On an unknown username we still run a constant-time comparison against a
//!   fixed dummy secret before returning `false`, so the code path does not
//!   trivially leak user existence through timing. This is a cheap mitigation,
//!   not a guarantee: map lookup timing and other factors are out of scope.
//! * Credentials are never logged or formatted into error messages beyond the
//!   malformed-entry text required by [`AuthError`] (which echoes the offending
//!   configuration entry, not runtime traffic).
//!
//! # Open authenticator + malformed header
//!
//! Documented choice: when the authenticator is **open** (no configured
//! users), [`Authenticator::authenticate_http_basic`] returns `true` for ANY
//! input — including malformed headers, garbage, or an empty string — because
//! an open inbound accepts anonymous clients, so the header is irrelevant.
//! It never panics regardless of input.

use std::collections::HashMap;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Errors produced while building an [`Authenticator`] from configuration.
#[derive(Debug, Error)]
pub enum AuthError {
    /// A credential entry was not a well-formed, non-empty `user:pass` pair.
    #[error("invalid credential entry '{entry}': expected non-empty 'user:pass'")]
    MalformedCredential { entry: String },
}

/// Fixed dummy secret used for the constant-time comparison performed on
/// unknown usernames (see the module-level security notes). It is never a
/// valid credential and is never compared against successfully.
const DUMMY_SECRET: &str = "mihomo-auth-dummy-secret-not-a-real-credential";

/// HTTP basic auth scheme token, matched case-insensitively.
const BASIC_SCHEME: &str = "Basic";

/// Inbound authenticator holding a `user -> password` map.
///
/// An empty authenticator (no users) allows anonymous access; otherwise a
/// request must match one of the configured credentials.
#[derive(Debug, Clone, Default)]
pub struct Authenticator {
    users: HashMap<String, String>,
}

impl Authenticator {
    /// Creates an empty authenticator: anonymous access is allowed (open
    /// inbound).
    pub fn new() -> Self {
        Self {
            users: HashMap::new(),
        }
    }

    /// Builds an authenticator from `user:pass` credential entries (mihomo's
    /// `authentication` list).
    ///
    /// Each entry is split at the FIRST `':'`: the part before it is the user,
    /// the part after is the password (so passwords may themselves contain
    /// colons, and an empty password is allowed). The user must be non-empty.
    ///
    /// * An empty input iterator yields an open authenticator.
    /// * An entry without `':'`, or with an empty user, yields
    ///   [`AuthError::MalformedCredential`].
    /// * Duplicate users: the LAST occurrence wins (later entries overwrite
    ///   earlier ones).
    pub fn from_credentials<I, S>(iter: I) -> Result<Self, AuthError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut auth = Self::new();
        for entry in iter {
            let entry = entry.as_ref();
            let (user, pass) = match entry.split_once(':') {
                Some(pair) if !pair.0.is_empty() => pair,
                _ => {
                    return Err(AuthError::MalformedCredential {
                        entry: entry.to_string(),
                    })
                }
            };
            // Last duplicate wins.
            auth.users.insert(user.to_string(), pass.to_string());
        }
        Ok(auth)
    }

    /// Returns `true` when no users are configured (open inbound).
    pub fn is_empty(&self) -> bool {
        self.users.is_empty()
    }

    /// Returns `true` when anonymous access is allowed, i.e. when the
    /// authenticator is empty. Equivalent to [`Self::is_empty`].
    pub fn allow_anonymous(&self) -> bool {
        self.is_empty()
    }

    /// Number of configured users.
    pub fn user_count(&self) -> usize {
        self.users.len()
    }

    /// Verifies a username/password pair.
    ///
    /// * Open authenticator (no users): always `true`.
    /// * Unknown user: `false`, after a constant-time comparison against a
    ///   dummy secret (timing mitigation, see module docs).
    /// * Known user: `true` iff the password matches, compared in constant
    ///   time with [`subtle::ConstantTimeEq`].
    pub fn authenticate(&self, user: &str, pass: &str) -> bool {
        if self.allow_anonymous() {
            return true;
        }
        match self.users.get(user) {
            Some(expected) => constant_time_eq(pass.as_bytes(), expected.as_bytes()),
            None => {
                // Always run a constant-time comparison, even for unknown
                // users, so the failure path length does not trivially differ
                // from a wrong-password failure. The result is discarded.
                let _ = subtle_not_equal(pass.as_bytes(), DUMMY_SECRET.as_bytes());
                false
            }
        }
    }

    /// Verifies the VALUE of an HTTP `Proxy-Authorization` / `Authorization`
    /// header of the form `Basic <base64(user:pass)>`.
    ///
    /// * The scheme is matched case-insensitively and must be separated from
    ///   the base64 token by at least one whitespace character.
    /// * Any malformed input — wrong scheme, invalid base64, decoded bytes
    ///   without `':'`, non-UTF-8 decoded bytes, empty string — returns
    ///   `false` and never panics.
    /// * Open authenticator: returns `true` for ANY input, well-formed or not
    ///   (documented choice, see module docs).
    pub fn authenticate_http_basic(&self, header_value: &str) -> bool {
        // Open inbound: anonymous is accepted, so the header is irrelevant.
        if self.allow_anonymous() {
            return true;
        }

        let Some(token) = parse_basic_token(header_value) else {
            return false;
        };

        // Invalid base64 => deny. Never panic.
        let Ok(decoded) = STANDARD.decode(token) else {
            return false;
        };

        // The decoded credential must contain ':'; split at the FIRST one.
        let Some(colon) = decoded.iter().position(|&b| b == b':') else {
            return false;
        };
        let (user_bytes, pass_bytes) = decoded.split_at(colon);
        let pass_bytes = &pass_bytes[1..];

        // Deny (rather than substitute lossy text) on non-UTF-8 credentials.
        let (Ok(user), Ok(pass)) = (
            std::str::from_utf8(user_bytes),
            std::str::from_utf8(pass_bytes),
        ) else {
            return false;
        };

        self.authenticate(user, pass)
    }
}

/// Extracts the base64 token from a `Basic <token>` header value, or `None`
/// when the value is not a well-formed Basic header (bad scheme, missing
/// whitespace separator, or empty token).
fn parse_basic_token(header_value: &str) -> Option<&str> {
    let trimmed = header_value.trim_start();

    // Scheme must be present and matched case-insensitively.
    let scheme = trimmed.get(..BASIC_SCHEME.len())?;
    if !scheme.eq_ignore_ascii_case(BASIC_SCHEME) {
        return None;
    }

    // There must be at least one whitespace character between scheme and
    // token, so e.g. "Basicxyz" is rejected.
    let after_scheme = &trimmed[BASIC_SCHEME.len()..];
    if !after_scheme
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_whitespace)
    {
        return None;
    }

    let token = after_scheme.trim();
    if token.is_empty() {
        return None;
    }
    Some(token)
}

/// Constant-time byte-slice equality via [`subtle::ConstantTimeEq`].
///
/// Slices of different lengths compare unequal; `subtle` handles the length
/// mismatch without panicking.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Constant-time comparison whose result is expected to be `false`; used for
/// the unknown-user dummy path. Kept separate so intent is explicit.
fn subtle_not_equal(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encodes a synthetic `user:pass` pair as a `Basic <base64>` header
    /// value for tests.
    fn basic_header(cred: &str) -> String {
        format!("Basic {}", STANDARD.encode(cred.as_bytes()))
    }

    fn basic_header_from_bytes(bytes: &[u8]) -> String {
        format!("Basic {}", STANDARD.encode(bytes))
    }

    // ------------------------------------------------------------------
    // Construction / open authenticator
    // ------------------------------------------------------------------

    #[test]
    fn new_and_default_are_open() {
        for auth in [Authenticator::new(), Authenticator::default()] {
            assert!(auth.is_empty());
            assert!(auth.allow_anonymous());
            assert_eq!(auth.user_count(), 0);
            assert!(auth.authenticate("anyone", "anything"));
            assert!(auth.authenticate("", ""));
        }
    }

    #[test]
    fn from_empty_iterator_is_open() {
        let auth = Authenticator::from_credentials(Vec::<String>::new()).unwrap();
        assert!(auth.allow_anonymous());
        assert_eq!(auth.user_count(), 0);
    }

    #[test]
    fn from_credentials_builds_user_map() {
        let auth =
            Authenticator::from_credentials(["alice:s3cret", "bob:pw"]).expect("valid entries");
        assert!(!auth.is_empty());
        assert!(!auth.allow_anonymous());
        assert_eq!(auth.user_count(), 2);
        assert!(auth.authenticate("alice", "s3cret"));
        assert!(auth.authenticate("bob", "pw"));
    }

    #[test]
    fn malformed_entry_without_colon_is_rejected() {
        let err = Authenticator::from_credentials(["alice:s3cret", "nocolon"]).unwrap_err();
        assert!(matches!(&err, AuthError::MalformedCredential { entry } if entry == "nocolon"));
        assert_eq!(
            err.to_string(),
            "invalid credential entry 'nocolon': expected non-empty 'user:pass'"
        );
    }

    #[test]
    fn empty_user_is_rejected() {
        let err = Authenticator::from_credentials([":pw"]).unwrap_err();
        assert!(matches!(err, AuthError::MalformedCredential { entry } if entry == ":pw"));
    }

    #[test]
    fn empty_entry_is_rejected() {
        assert!(Authenticator::from_credentials([""]).is_err());
    }

    #[test]
    fn empty_password_is_allowed_and_split_at_first_colon() {
        let auth = Authenticator::from_credentials(["alice:a:b", "empty:"]).unwrap();
        // "alice:a:b" -> user "alice", pass "a:b" (pass may contain colons).
        assert!(auth.authenticate("alice", "a:b"));
        assert!(!auth.authenticate("alice", "a"));
        // "empty:" -> user "empty", pass "".
        assert!(auth.authenticate("empty", ""));
        assert!(!auth.authenticate("empty", "x"));
    }

    #[test]
    fn duplicate_user_last_wins() {
        let auth = Authenticator::from_credentials(["alice:first", "alice:second", "alice:third"])
            .unwrap();
        assert_eq!(auth.user_count(), 1);
        assert!(auth.authenticate("alice", "third"));
        assert!(!auth.authenticate("alice", "first"));
        assert!(!auth.authenticate("alice", "second"));
    }

    // ------------------------------------------------------------------
    // authenticate
    // ------------------------------------------------------------------

    #[test]
    fn authenticate_correct_and_wrong_password() {
        let auth = Authenticator::from_credentials(["alice:s3cret"]).unwrap();
        assert!(auth.authenticate("alice", "s3cret"));
        assert!(!auth.authenticate("alice", "wrong"));
        assert!(!auth.authenticate("alice", "s3cre")); // prefix, shorter
        assert!(!auth.authenticate("alice", "s3cret!")); // suffix, longer
        assert!(!auth.authenticate("alice", ""));
        assert!(!auth.authenticate("ALICE", "s3cret")); // user match is case-sensitive
    }

    #[test]
    fn authenticate_unknown_user_is_false() {
        let auth = Authenticator::from_credentials(["alice:s3cret"]).unwrap();
        assert!(!auth.authenticate("mallory", "s3cret"));
        assert!(!auth.authenticate("", ""));
    }

    // ------------------------------------------------------------------
    // authenticate_http_basic
    // ------------------------------------------------------------------

    #[test]
    fn http_basic_valid_header() {
        let auth = Authenticator::from_credentials(["alice:s3cret", "bob:pw"]).unwrap();
        assert!(auth.authenticate_http_basic(&basic_header("alice:s3cret")));
        assert!(auth.authenticate_http_basic(&basic_header("bob:pw")));
        assert!(auth.authenticate_http_basic(&format!("  {}", basic_header("alice:s3cret"))));
        // leading whitespace tolerated
    }

    #[test]
    fn http_basic_wrong_password_or_user_is_false() {
        let auth = Authenticator::from_credentials(["alice:s3cret"]).unwrap();
        assert!(!auth.authenticate_http_basic(&basic_header("alice:wrong")));
        assert!(!auth.authenticate_http_basic(&basic_header("mallory:s3cret")));
    }

    #[test]
    fn http_basic_scheme_is_case_insensitive() {
        let auth = Authenticator::from_credentials(["alice:s3cret"]).unwrap();
        let token = STANDARD.encode("alice:s3cret".as_bytes());
        for scheme in ["basic", "Basic", "BASIC", "bAsIc"] {
            assert!(
                auth.authenticate_http_basic(&format!("{scheme} {token}")),
                "scheme {scheme:?} should be accepted"
            );
        }
        // Tab separator and extra whitespace around the token are fine.
        assert!(auth.authenticate_http_basic(&format!("Basic\t{token}  ")));
    }

    #[test]
    fn http_basic_invalid_base64_is_false() {
        let auth = Authenticator::from_credentials(["alice:s3cret"]).unwrap();
        assert!(!auth.authenticate_http_basic("Basic !!!not-base64!!!"));
        assert!(!auth.authenticate_http_basic("Basic ****"));
    }

    #[test]
    fn http_basic_decoded_without_colon_is_false() {
        let auth = Authenticator::from_credentials(["alice:s3cret"]).unwrap();
        assert!(!auth.authenticate_http_basic(&basic_header("nocolonhere")));
    }

    #[test]
    fn http_basic_non_utf8_decoded_bytes_is_false() {
        let auth = Authenticator::from_credentials(["alice:s3cret"]).unwrap();
        // Invalid UTF-8 in both the user and password halves.
        assert!(!auth
            .authenticate_http_basic(&basic_header_from_bytes(&[0xff, 0xfe, b':', b'p', b'w',])));
        assert!(!auth.authenticate_http_basic(&basic_header_from_bytes(&[
            b'a', b':', 0xc3, 0x28, // truncated/invalid UTF-8 sequence
        ])));
    }

    #[test]
    fn http_basic_empty_and_malformed_headers_are_false() {
        let auth = Authenticator::from_credentials(["alice:s3cret"]).unwrap();
        for bad in [
            "",
            "   ",
            "Basic",
            "Basic ",
            "Basic\t",
            "Bearer abc",
            "Digest username=\"alice\"",
            "Basicxyz",          // no whitespace after scheme
            "Basicc29tZXRoaW5n", // valid base64 but no colon decoded
            "ali ce:s3cret",     // not a Basic header at all
        ] {
            assert!(
                !auth.authenticate_http_basic(bad),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn http_basic_open_authenticator_accepts_anything() {
        // Documented choice: an OPEN authenticator returns true for ANY input,
        // well-formed or malformed, because anonymous access is allowed.
        let auth = Authenticator::new();
        assert!(auth.authenticate_http_basic(&basic_header("alice:s3cret")));
        assert!(auth.authenticate_http_basic(""));
        assert!(auth.authenticate_http_basic("Basic !!!!garbage!!!!"));
        assert!(auth.authenticate_http_basic("nonsense"));
    }

    #[test]
    fn http_basic_decoded_credential_with_colons_in_password() {
        let auth = Authenticator::from_credentials(["alice:a:b:c"]).unwrap();
        assert!(auth.authenticate_http_basic(&basic_header("alice:a:b:c")));
    }

    // ------------------------------------------------------------------
    // Fuzz-ish: no panics on arbitrary input
    // ------------------------------------------------------------------

    #[test]
    fn garbage_headers_never_panic() {
        let closed = Authenticator::from_credentials(["alice:s3cret", "bob:pw"]).unwrap();
        let open = Authenticator::new();

        // Deterministic xorshift PRNG (no external dependency).
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        // Arbitrary valid-UTF-8 strings (0xff as a byte becomes U+00FF via
        // `as char`, so generated strings are always valid UTF-8).
        const ALPHABET: &[u8] = b"Basic \t:abcz019+/=\x00\xff!?";
        for _ in 0..4096 {
            let len = (next() % 64) as usize;
            let s: String = (0..len)
                .map(|_| {
                    let idx = (next() % ALPHABET.len() as u64) as usize;
                    (ALPHABET[idx] as char).to_string()
                })
                .collect::<Vec<_>>()
                .join("");
            // Must never panic; closed may accept or reject, open always true.
            let _ = closed.authenticate_http_basic(&s);
            let _ = closed.authenticate(&s, &s);
            assert!(open.authenticate_http_basic(&s));
            assert!(open.authenticate(&s, &s));
        }

        // Well-formed scheme with random (often invalid) base64 payloads.
        for _ in 0..1024 {
            let len = (next() % 48) as usize;
            let payload: String = (0..len)
                .map(|_| {
                    let b = (next() % 128) as u8;
                    char::from(b)
                })
                .collect();
            let header = format!("Basic {payload}");
            let _ = closed.authenticate_http_basic(&header);
            let _ = open.authenticate_http_basic(&header);
        }

        // Random raw bytes encoded as base64 (may be non-UTF-8 when decoded).
        for _ in 0..1024 {
            let len = (next() % 40) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| (next() % 256) as u8).collect();
            let header = basic_header_from_bytes(&bytes);
            let _ = closed.authenticate_http_basic(&header);
            let _ = open.authenticate_http_basic(&header);
        }
    }

    #[test]
    fn error_message_does_not_leak_more_than_the_entry_itself() {
        // The Display text contains only the offending config entry.
        let err = Authenticator::from_credentials(["bad-entry"]).unwrap_err();
        assert!(err.to_string().contains("bad-entry"));
    }
}
