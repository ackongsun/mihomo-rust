//! Fixed, credential-free diagnostics owned by the reload supervisor.

use std::{fmt, io};

use mihomo_config::ConfigError;

use crate::ReloadError;

/// Typed preparation context; source messages are never used to classify it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    ConfigRead,
    ConfigParse,
    Compile,
    Policy,
    LogPaths,
    Logging,
    TcpListeners,
    DnsListeners,
    Resources,
    GeoIp,
    GeoSite,
    Dns,
    Tls,
    Resolver,
    Selected,
    SelectedInherit,
    SelectedRestore,
    Provider,
    Health,
    Worker,
    Commit,
    Cleanup,
}

impl Stage {
    fn as_str(self) -> &'static str {
        match self {
            Self::ConfigRead => "config-read",
            Self::ConfigParse => "config-parse",
            Self::Compile => "compile",
            Self::Policy => "policy",
            Self::LogPaths => "log-paths",
            Self::Logging => "logging",
            Self::TcpListeners => "tcp-listeners",
            Self::DnsListeners => "dns-listeners",
            Self::Resources => "resources",
            Self::GeoIp => "geoip",
            Self::GeoSite => "geosite",
            Self::Dns => "dns",
            Self::Tls => "tls",
            Self::Resolver => "resolver",
            Self::Selected => "selected",
            Self::SelectedInherit => "selected-inherit",
            Self::SelectedRestore => "selected-restore",
            Self::Provider => "provider",
            Self::Health => "health",
            Self::Worker => "worker",
            Self::Commit => "commit",
            Self::Cleanup => "cleanup",
        }
    }
}

impl fmt::Display for Stage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::LogPaths => "validating log and runtime resource paths",
            Self::GeoIp => "initializing GEOIP resources",
            Self::GeoSite => "initializing GeoSite resources",
            Self::Dns => "initializing DNS resources",
            Self::Tls => "initializing TLS trust resources",
            Self::Resolver => "initializing the system address resolver",
            Self::Selected => "initializing selected-group persistence",
            Self::SelectedInherit => "inheriting selected routes for rule-provider initialization",
            Self::SelectedRestore => "restoring selected routes for rule-provider initialization",
            Self::Provider => "initializing required rule providers",
            Self::Health => "initializing automatic group health checks",
            Self::Resources => "preparing runtime generation resources",
            _ => self.as_str(),
        })
    }
}

impl std::error::Error for Stage {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SafeDiagnostic {
    pub(crate) stage: Stage,
    pub(crate) field: Option<&'static str>,
    pub(crate) code: Option<&'static str>,
    pub(crate) io_kind: Option<io::ErrorKind>,
}

/// Only these copied safe values survive preparation; the receipt stays public.
#[derive(Debug)]
pub(crate) struct PrepareFailure {
    pub(crate) public: ReloadError,
    pub(crate) diagnostic: Option<SafeDiagnostic>,
}

impl PrepareFailure {
    pub(crate) fn from_config(error: &ConfigError) -> Self {
        Self {
            public: ReloadError::InvalidConfig,
            diagnostic: Some(SafeDiagnostic {
                stage: if error.io_kind().is_some() {
                    Stage::ConfigRead
                } else {
                    Stage::ConfigParse
                },
                field: error.safe_field(),
                code: None,
                io_kind: error.io_kind(),
            }),
        }
    }

    pub(crate) fn from_compile(error: &mihomo_core::CoreError) -> Self {
        Self {
            public: ReloadError::InvalidConfig,
            diagnostic: Some(SafeDiagnostic {
                stage: Stage::Compile,
                field: match error {
                    mihomo_core::CoreError::Config(error) => error.safe_field(),
                    mihomo_core::CoreError::DnsCompile(diagnostic) => Some(diagnostic.field()),
                    _ => None,
                },
                code: match error {
                    mihomo_core::CoreError::DnsCompile(diagnostic) => Some(diagnostic.code()),
                    _ => None,
                },
                io_kind: None,
            }),
        }
    }

    pub(crate) fn from_io(public: ReloadError, stage: Stage, error: &io::Error) -> Self {
        Self {
            public,
            diagnostic: Some(SafeDiagnostic {
                stage,
                field: None,
                code: None,
                io_kind: Some(error.kind()),
            }),
        }
    }

    pub(crate) fn at(public: ReloadError, stage: Stage) -> Self {
        Self {
            public,
            diagnostic: Some(SafeDiagnostic {
                stage,
                field: None,
                code: None,
                io_kind: None,
            }),
        }
    }

    pub(crate) fn from_resources(error: anyhow::Error) -> Self {
        if crate::preparation::is_cancelled(&error) {
            return ReloadError::Stopped.into();
        }
        let dns = error.chain().find_map(|cause| {
            cause
                .downcast_ref::<io::Error>()
                .and_then(mihomo_dns::compile_diagnostic)
        });
        Self {
            public: ReloadError::PreparationFailed,
            diagnostic: Some(SafeDiagnostic {
                stage: error
                    .downcast_ref::<Stage>()
                    .copied()
                    .unwrap_or(Stage::Resources),
                field: dns.map(|diagnostic| diagnostic.field()),
                code: dns.map(|diagnostic| diagnostic.code()),
                io_kind: error
                    .chain()
                    .find_map(|cause| cause.downcast_ref::<io::Error>().map(io::Error::kind)),
            }),
        }
    }

    /// Called once by the owner consuming a failed admitted operation.
    pub(crate) fn emit(&self) {
        if let Some(diagnostic) = self.diagnostic {
            tracing::warn!(
                reason = %self.public,
                stage = diagnostic.stage.as_str(),
                field = diagnostic.field,
                code = diagnostic.code,
                io_kind = diagnostic.io_kind.map(tracing::field::debug),
                "runtime configuration reload rejected"
            );
        }
    }
}

impl From<ReloadError> for PrepareFailure {
    fn from(public: ReloadError) -> Self {
        if public == ReloadError::Stopped {
            Self {
                public,
                diagnostic: None,
            }
        } else {
            Self::at(public, Stage::Policy)
        }
    }
}

#[cfg(test)]
#[path = "reload_diagnostic_tests.rs"]
pub(crate) mod tests;
