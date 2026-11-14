use super::*;
use crate::ReloadError;
use std::{
    fmt, io,
    sync::{Arc, Mutex},
};

#[derive(Clone, Default)]
pub(crate) struct Capture(Arc<Mutex<Vec<u8>>>);

impl io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Self;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}
impl Capture {
    pub(crate) fn dispatch(&self) -> tracing::Dispatch {
        tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .without_time()
                .with_ansi(false)
                .with_writer(self.clone())
                .finish(),
        )
    }
    pub(crate) fn events(&self) -> Vec<String> {
        String::from_utf8(self.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .filter(|line| line.contains("runtime configuration reload rejected"))
            .map(str::to_owned)
            .collect()
    }
}

struct Unformattable;
impl fmt::Debug for Unformattable {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        panic!("source Debug must not be evaluated")
    }
}
impl fmt::Display for Unformattable {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        panic!("source Display must not be evaluated")
    }
}
impl std::error::Error for Unformattable {}

#[test]
fn resource_diagnostics_use_typed_stages_and_io_kinds_without_formatting_sources() {
    for stage in [
        Stage::LogPaths,
        Stage::GeoIp,
        Stage::GeoSite,
        Stage::Dns,
        Stage::Tls,
        Stage::Resolver,
        Stage::Selected,
        Stage::SelectedInherit,
        Stage::SelectedRestore,
        Stage::Provider,
        Stage::Health,
    ] {
        for kind in [
            io::ErrorKind::NotFound,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::InvalidData,
            io::ErrorKind::Interrupted,
        ] {
            let error = anyhow::Error::new(io::Error::new(kind, Unformattable)).context(stage);
            let failure = PrepareFailure::from_resources(error);
            assert_eq!(failure.public, ReloadError::PreparationFailed);
            assert_eq!(
                failure.diagnostic,
                Some(SafeDiagnostic {
                    stage,
                    field: None,
                    code: None,
                    io_kind: Some(kind)
                })
            );
        }
    }
    let failure =
        PrepareFailure::from_resources(anyhow::Error::new(Unformattable).context(Stage::Tls));
    assert_eq!(failure.diagnostic.unwrap().io_kind, None);
}

#[test]
fn untyped_context_cannot_claim_a_stage_and_nested_typed_context_keeps_the_io_cause() {
    let error = anyhow::Error::new(io::Error::new(io::ErrorKind::NotFound, Unformattable))
        .context("TLS failed at /private/secret?token=private-sentinel")
        .context(Stage::GeoSite);
    let failure = PrepareFailure::from_resources(error);
    assert_eq!(failure.diagnostic.unwrap().stage, Stage::GeoSite);
    let failure = PrepareFailure::from_resources(
        anyhow::Error::new(Unformattable).context("initializing TLS trust resources"),
    );
    assert_eq!(failure.diagnostic.unwrap().stage, Stage::Resources);
}

#[test]
fn typed_cancellation_is_silent_but_plain_interrupted_retains_a_diagnostic() {
    let (stop, stopped) = tokio::sync::watch::channel(true);
    let cancelled = crate::preparation::check_stopped(&stopped).unwrap_err();
    let failure =
        PrepareFailure::from_resources(anyhow::Error::new(cancelled).context(Stage::Provider));
    assert_eq!(failure.public, ReloadError::Stopped);
    assert!(failure.diagnostic.is_none());
    drop(stop);
    let failure = PrepareFailure::from_resources(
        anyhow::Error::new(io::Error::new(io::ErrorKind::Interrupted, Unformattable))
            .context(Stage::Provider),
    );
    assert_eq!(failure.public, ReloadError::PreparationFailed);
    assert_eq!(
        failure.diagnostic.unwrap().io_kind,
        Some(io::ErrorKind::Interrupted)
    );
}

#[test]
fn config_diagnostics_keep_only_whitelisted_fields_and_never_configuration_text() {
    for (yaml, expected) in [
        ("mode: [private-sentinel]", Some("config")),
        ("dns: {enable: [private-sentinel]}", Some("dns.enable")),
        ("private-sentinel: [", Some("config")),
    ] {
        let error = mihomo_config::parse_config_str(yaml).unwrap_err();
        let failure = PrepareFailure::from_config(&error);
        assert_eq!(failure.public, ReloadError::InvalidConfig);
        assert_eq!(
            failure.diagnostic,
            Some(SafeDiagnostic {
                stage: Stage::ConfigParse,
                field: expected,
                code: None,
                io_kind: None
            })
        );
        let capture = Capture::default();
        tracing::dispatcher::with_default(&capture.dispatch(), || failure.emit());
        let events = capture.events();
        assert_eq!(events.len(), 1);
        assert!(!events[0].contains("private-sentinel"));
    }
}

#[test]
fn fixed_policy_reasons_emit_once_and_stopped_emits_nothing() {
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || {
        PrepareFailure::from(ReloadError::Stopped).emit();
        PrepareFailure::from(ReloadError::RequiresRestart).emit();
        PrepareFailure::from_io(
            ReloadError::PreparationFailed,
            Stage::Tls,
            &io::Error::new(io::ErrorKind::PermissionDenied, Unformattable),
        )
        .emit();
    });
    let events = capture.events();
    assert_eq!(events.len(), 2);
    assert!(events[0].contains("runtime changes require restart"));
    assert!(events[1].contains("stage=\"tls\""));
    assert!(events[1].contains("io_kind=PermissionDenied"));
}

#[test]
fn dns_compile_diagnostics_remain_safe_through_anyhow_startup_context() {
    for (filter, code) in [
        (
            "DOMAIN-REGEX,^私密-private-dns-sentinel$,real-ip",
            "unsupported-regex",
        ),
        (
            "DOMAIN-REGEX,[private-dns-sentinel,real-ip",
            "invalid-regex",
        ),
        (
            "RULE-SET,private-dns-sentinel,real-ip",
            "rule-set-validation-failed",
        ),
    ] {
        let mut config = mihomo_config::parse_config_str("rules: ['MATCH,DIRECT']").unwrap();
        config.dns = mihomo_config::Dns {
            enable: true,
            enhanced_mode: Some("fake-ip".into()),
            fake_ip_filter_mode: "rule".into(),
            fake_ip_filter: vec![filter.into()],
            nameserver: vec!["127.0.0.1:9".into()],
            ..Default::default()
        };
        let error = mihomo_core::RuntimeSnapshot::from_config(&config).unwrap_err();
        let failure = PrepareFailure::from_compile(&error);
        let diagnostic = failure.diagnostic.unwrap();
        assert_eq!(diagnostic.field, Some("dns.fake-ip-filter"));
        assert_eq!(diagnostic.code, Some(code));
        let startup = anyhow::Error::new(error).context("preparing runtime generation");
        assert_eq!(startup.chain().count(), 2);
        for rendered in [format!("{startup:?}"), format!("{startup:#}")] {
            assert!(rendered.contains("dns.fake-ip-filter"), "{rendered}");
            assert!(rendered.contains(code), "{rendered}");
            assert!(!rendered.contains("private-dns-sentinel") && !rendered.contains("私密"));
        }
    }
}

#[test]
fn dns_binding_diagnostic_survives_typed_resource_context_without_source_text() {
    let config = mihomo_config::Dns {
        enable: true,
        nameserver: vec!["127.0.0.1:9".into()],
        fallback: vec!["127.0.0.2:9".into()],
        use_hosts: false,
        use_system_hosts: false,
        ..Default::default()
    };
    let compiled = mihomo_dns::CompiledDns::compile(&config).unwrap();
    let error = mihomo_dns::DnsRuntime::from_compiled_with_resources(
        &compiled,
        &mihomo_config::Profile::default(),
        std::path::Path::new("."),
        mihomo_dns::DnsRuntimeResources::default(),
    )
    .err()
    .unwrap();
    let failure = PrepareFailure::from_resources(anyhow::Error::new(error).context(Stage::Dns));
    assert_eq!(failure.public, ReloadError::PreparationFailed);
    assert_eq!(
        failure.diagnostic,
        Some(SafeDiagnostic {
            stage: Stage::Dns,
            field: Some("dns.fallback-filter.geoip"),
            code: Some("resource-binding-failed"),
            io_kind: Some(io::ErrorKind::NotFound),
        })
    );
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || failure.emit());
    let events = capture.events();
    assert_eq!(events.len(), 1);
    assert!(events[0].contains("field=\"dns.fallback-filter.geoip\""));
    assert!(events[0].contains("code=\"resource-binding-failed\""));
}
