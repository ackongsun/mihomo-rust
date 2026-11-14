//! Fixed service identities propagated to the process's failure boundary.
use std::{fmt, io};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ServiceKind {
    TcpListeners,
    Tun,
    Controller,
    DnsListener,
    TransparentUdp,
    TproxyTcp,
    RedirTcp,
    RuleProviders,
    HealthChecks,
    SelectedPersistence,
    DnsPersistence,
}

impl ServiceKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::TcpListeners => "tcp-listeners",
            Self::Tun => "tun",
            Self::Controller => "controller",
            Self::DnsListener => "dns-listener",
            Self::TransparentUdp => "transparent-udp",
            Self::TproxyTcp => "tproxy-tcp",
            Self::RedirTcp => "redir-tcp",
            Self::RuleProviders => "rule-providers",
            Self::HealthChecks => "health-checks",
            Self::SelectedPersistence => "selected-persistence",
            Self::DnsPersistence => "dns-persistence",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExitKind {
    ReturnedError,
    UnexpectedReturn,
    Panic,
    Cancelled,
}

impl ExitKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::ReturnedError => "returned-error",
            Self::UnexpectedReturn => "unexpected-return",
            Self::Panic => "panic",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Credential-free failure metadata; service and exit values are fixed strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeFailure {
    service: ServiceKind,
    exit: ExitKind,
}

impl RuntimeFailure {
    pub fn service(self) -> &'static str {
        self.service.as_str()
    }

    pub fn exit(self) -> &'static str {
        self.exit.as_str()
    }
}

struct TaskFailure {
    diagnostic: RuntimeFailure,
    source: Option<io::Error>,
}

impl fmt::Debug for TaskFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TaskFailure")
            .field("diagnostic", &self.diagnostic)
            .field("source_kind", &self.source.as_ref().map(io::Error::kind))
            .finish()
    }
}

impl fmt::Display for TaskFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} service {}",
            self.diagnostic.service(),
            self.diagnostic.exit()
        )
    }
}

impl std::error::Error for TaskFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_ref().map(|source| source as _)
    }
}

/// Read only the fixed metadata installed by a service task's owner.
pub fn runtime_failure(error: &io::Error) -> Option<RuntimeFailure> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<TaskFailure>())
        .map(|failure| failure.diagnostic)
}

pub(crate) fn task_result(
    service: ServiceKind,
    result: Result<io::Result<()>, tokio::task::JoinError>,
    stopping: bool,
) -> io::Result<()> {
    let (exit, source) = match result {
        Ok(Ok(())) if stopping => return Ok(()),
        Ok(Ok(())) => (ExitKind::UnexpectedReturn, None),
        Ok(Err(error)) => (ExitKind::ReturnedError, Some(error)),
        Err(error) => (
            if error.is_panic() {
                ExitKind::Panic
            } else {
                ExitKind::Cancelled
            },
            None,
        ),
    };
    let kind = source
        .as_ref()
        .map_or(io::ErrorKind::Other, io::Error::kind);
    Err(io::Error::new(
        kind,
        TaskFailure {
            diagnostic: RuntimeFailure { service, exit },
            source,
        },
    ))
}

#[cfg(test)]
#[path = "service_diagnostics_tests.rs"]
mod tests;
