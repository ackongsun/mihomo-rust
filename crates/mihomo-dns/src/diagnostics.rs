//! Static diagnostics for DNS preparation. Arbitrary input and backend errors
//! are deliberately not retained, even as an error source.
use std::{fmt, io};

use mihomo_config::ConfigError;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CompileReason {
    #[default]
    InvalidOptions,
    UnsupportedOptions,
    InvalidEndpoint,
    ResourceLimit,
    InvalidPolicy,
    InvalidFilter,
    InvalidFallback,
    InvalidRuleSetReference,
    ListenerLoop,
    UnsupportedRegex,
    InvalidRegex,
    RegexCompileLimit,
    RegexBindLimit,
    ResourceBinding,
}

impl CompileReason {
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidOptions => "invalid-options",
            Self::UnsupportedOptions => "unsupported-options",
            Self::InvalidEndpoint => "invalid-endpoint",
            Self::ResourceLimit => "resource-limit",
            Self::InvalidPolicy => "invalid-policy",
            Self::InvalidFilter => "invalid-filter",
            Self::InvalidFallback => "invalid-fallback",
            Self::InvalidRuleSetReference => "rule-set-validation-failed",
            Self::ListenerLoop => "listener-loop",
            Self::UnsupportedRegex => "unsupported-regex",
            Self::InvalidRegex => "invalid-regex",
            Self::RegexCompileLimit => "regex-compile-limit",
            Self::RegexBindLimit => "regex-bind-limit",
            Self::ResourceBinding => "resource-binding-failed",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CompileDiagnostic {
    field: &'static str,
    reason: CompileReason,
}

impl fmt::Debug for CompileDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompileDiagnostic")
            .field("field", &self.field)
            .field("code", &self.code())
            .finish()
    }
}

impl Default for CompileDiagnostic {
    fn default() -> Self {
        Self {
            field: "dns",
            reason: CompileReason::default(),
        }
    }
}

impl CompileDiagnostic {
    pub fn field(self) -> &'static str {
        self.field
    }
    pub fn reason(self) -> CompileReason {
        self.reason
    }
    pub fn code(self) -> &'static str {
        self.reason.code()
    }
}

impl fmt::Display for CompileDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DNS preparation failed at {}: {}",
            self.field,
            self.code()
        )
    }
}

impl std::error::Error for CompileDiagnostic {}

/// Read a diagnostic from an error returned by DNS compilation or binding.
pub fn compile_diagnostic(error: &io::Error) -> Option<CompileDiagnostic> {
    error
        .get_ref()?
        .downcast_ref::<CompileDiagnostic>()
        .copied()
}

pub(super) fn error(kind: io::ErrorKind, field: &'static str, reason: CompileReason) -> io::Error {
    io::Error::new(kind, CompileDiagnostic { field, reason })
}

/// Add a fallback role only when a nested failure has no precise diagnostic.
pub(super) fn context(source: io::Error, field: &'static str, reason: CompileReason) -> io::Error {
    let diagnostic = compile_diagnostic(&source).unwrap_or(CompileDiagnostic { field, reason });
    io::Error::new(source.kind(), diagnostic)
}

/// Shared policy code uses the main-policy field by default. At a known proxy
/// call site, substitute that role while preserving the specific reason.
pub(super) fn proxy_policy(source: io::Error) -> io::Error {
    let mut diagnostic = compile_diagnostic(&source).unwrap_or(CompileDiagnostic {
        field: "dns.nameserver-policy",
        reason: CompileReason::InvalidPolicy,
    });
    if diagnostic.field == "dns.nameserver-policy" {
        diagnostic.field = "dns.proxy-server-nameserver-policy";
    }
    io::Error::new(source.kind(), diagnostic)
}

pub(super) fn from_config_error(
    source: ConfigError,
    field: &'static str,
    kind: io::ErrorKind,
) -> io::Error {
    error(
        kind,
        source.safe_field().unwrap_or(field),
        if matches!(source, ConfigError::Unsupported(_)) {
            CompileReason::UnsupportedOptions
        } else {
            CompileReason::InvalidOptions
        },
    )
}

pub(super) fn regex(source: mihomo_regexp::Error, kind: io::ErrorKind) -> io::Error {
    use mihomo_regexp::Error;
    let reason = match source {
        Error::Unsupported => CompileReason::UnsupportedRegex,
        Error::InvalidPattern => CompileReason::InvalidRegex,
        Error::CompileLimit => CompileReason::RegexCompileLimit,
        Error::BindLimit => CompileReason::RegexBindLimit,
        Error::InvalidInput | Error::InvalidIndex | Error::MatchLimit => {
            CompileReason::InvalidFilter
        }
    };
    error(kind, "dns.fake-ip-filter", reason)
}
