use std::fmt;
use std::io;
use std::sync::Arc;

use mihomo_config::{ConfigError, Dns, NameserverPolicy, Profile};

use crate::diagnostics::{context, from_config_error};
use crate::policy::{CompiledPolicy, PinnedPolicyRuleSets, PolicyRuleSets};
use crate::{compile_diagnostic, CompileReason, CompiledDns, DnsRuntime, DnsRuntimeResources};

fn options() -> Dns {
    Dns {
        enable: true,
        nameserver: vec!["192.0.2.1".into()],
        enhanced_mode: Some("fake-ip".into()),
        use_hosts: false,
        use_system_hosts: false,
        ..Dns::default()
    }
}

fn assert_diagnostic(error: &io::Error, field: &str, reason: CompileReason) {
    let diagnostic = compile_diagnostic(error).expect("typed DNS compile diagnostic");
    assert_eq!(diagnostic.field(), field);
    assert_eq!(diagnostic.reason(), reason);
    assert_eq!(diagnostic.code(), reason.code());
    assert!(error.get_ref().unwrap().source().is_none());
    for rendered in [
        error.to_string(),
        format!("{error:?}"),
        format!("{diagnostic:?}"),
    ] {
        assert!(!rendered.contains("sensitive"));
    }
}

#[derive(Debug)]
struct Unformattable;
impl fmt::Display for Unformattable {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        panic!("untrusted error formatter must never be called")
    }
}
impl std::error::Error for Unformattable {}

struct FailingBackend;
impl PolicyRuleSets for FailingBackend {
    fn validate(&self, _: &[String]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            Unformattable,
        ))
    }
    fn pin(&self, _: &str, _: bool) -> io::Result<Box<dyn PinnedPolicyRuleSets>> {
        panic!("compilation must never pin serving state")
    }
}

#[test]
fn errors_discard_untrusted_sources_and_retain_safe_subfields() {
    let error = context(
        io::Error::new(io::ErrorKind::PermissionDenied, Unformattable),
        "dns.nameserver-policy",
        CompileReason::InvalidRuleSetReference,
    );
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_diagnostic(
        &error,
        "dns.nameserver-policy",
        CompileReason::InvalidRuleSetReference,
    );
    let error = from_config_error(
        ConfigError::validation("dns.fallback-filter.ipcidr", "sensitive"),
        "dns",
        io::ErrorKind::InvalidInput,
    );
    let error = context(error, "dns", CompileReason::InvalidOptions);
    assert_diagnostic(
        &error,
        "dns.fallback-filter.ipcidr",
        CompileReason::InvalidOptions,
    );
    let error = from_config_error(
        ConfigError::validation("dns.sensitive", "sensitive"),
        "dns",
        io::ErrorKind::InvalidInput,
    );
    assert_diagnostic(&error, "dns", CompileReason::InvalidOptions);
    for (source, reason) in [
        (
            mihomo_regexp::Error::Unsupported,
            CompileReason::UnsupportedRegex,
        ),
        (
            mihomo_regexp::Error::InvalidPattern,
            CompileReason::InvalidRegex,
        ),
        (
            mihomo_regexp::Error::CompileLimit,
            CompileReason::RegexCompileLimit,
        ),
        (
            mihomo_regexp::Error::BindLimit,
            CompileReason::RegexBindLimit,
        ),
    ] {
        let error = crate::diagnostics::regex(source, io::ErrorKind::Other);
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_diagnostic(&error, "dns.fake-ip-filter", reason);
    }
}

#[test]
fn config_validation_preserves_precise_static_fields() {
    for (config, field) in [
        (
            Dns {
                nameserver: vec![],
                ..options()
            },
            "dns.nameserver",
        ),
        (
            Dns {
                cache_max_size: usize::MAX,
                ..options()
            },
            "dns.cache-max-size",
        ),
        (
            Dns {
                respect_rules: true,
                ..options()
            },
            "dns.proxy-server-nameserver",
        ),
    ] {
        for error in [
            CompiledDns::compile(&config).err().unwrap(),
            DnsRuntime::validate(&config).unwrap_err(),
        ] {
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_diagnostic(&error, field, CompileReason::InvalidOptions);
        }
    }
}

#[test]
fn disabled_standalone_capacity_diagnostics_keep_the_constructed_client_role() {
    let config = Dns {
        enable: false,
        nameserver: vec![],
        ..options()
    };
    assert!(DnsRuntime::validate(&config).is_ok());
    let error = CompiledDns::compile(&config).err().unwrap();
    assert_diagnostic(&error, "dns.nameserver", CompileReason::InvalidOptions);
    for field in [
        "dns.nameserver",
        "dns.proxy-server-nameserver",
        "dns.direct-nameserver",
    ] {
        let mut config = Dns {
            enable: false,
            ..options()
        };
        let oversized = vec!["192.0.2.1".into(); 9];
        match field {
            "dns.nameserver" => config.nameserver = oversized,
            "dns.proxy-server-nameserver" => config.proxy_server_nameserver = oversized,
            _ => config.direct_nameserver = oversized,
        }
        assert!(DnsRuntime::validate(&config).is_ok());
        let error = CompiledDns::compile(&config).err().unwrap();
        assert_diagnostic(&error, field, CompileReason::ResourceLimit);
    }
}

#[test]
fn regex_compile_reasons_survive_full_and_lightweight_validation() {
    for (patterns, reason) in [
        (vec!["(".to_owned()], CompileReason::InvalidRegex),
        (vec![r"\p{L}".to_owned()], CompileReason::UnsupportedRegex),
        (
            (0..65).map(|index| format!("^sensitive{index}$")).collect(),
            CompileReason::RegexCompileLimit,
        ),
    ] {
        for mode in ["fake-ip", "redir-host", "normal"] {
            let config = Dns {
                enhanced_mode: Some(mode.into()),
                fake_ip_filter_mode: "rule".into(),
                fake_ip_filter: patterns
                    .iter()
                    .map(|pattern| format!("DOMAIN-REGEX,{pattern},real-ip"))
                    .collect(),
                ..options()
            };
            for error in [
                CompiledDns::compile(&config).err().unwrap(),
                DnsRuntime::validate(&config).unwrap_err(),
            ] {
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                assert_diagnostic(&error, "dns.fake-ip-filter", reason);
            }
            let disabled = Dns {
                enable: false,
                ..config
            };
            assert!(DnsRuntime::validate(&disabled).is_ok());
            assert!(CompiledDns::compile(&disabled).is_ok());
        }
    }
}

#[test]
fn self_listener_diagnostics_identify_each_upstream_role() {
    let endpoint = "127.0.0.1:5533".to_owned();
    for field in [
        "dns.nameserver",
        "dns.proxy-server-nameserver",
        "dns.direct-nameserver",
        "dns.fallback",
        "dns.default-nameserver",
        "dns.nameserver-policy",
        "dns.proxy-server-nameserver-policy",
    ] {
        let mut config = Dns {
            listen: endpoint.clone(),
            ..options()
        };
        match field {
            "dns.nameserver" => config.nameserver = vec![endpoint.clone()],
            "dns.proxy-server-nameserver" => {
                config.proxy_server_nameserver = vec![endpoint.clone()]
            }
            "dns.direct-nameserver" => config.direct_nameserver = vec![endpoint.clone()],
            "dns.fallback" => config.fallback = vec![endpoint.clone()],
            "dns.default-nameserver" => config.default_nameserver = vec![endpoint.clone()],
            "dns.nameserver-policy" => {
                config.nameserver_policy =
                    NameserverPolicy(vec![("sensitive.test".into(), vec![endpoint.clone()])])
            }
            _ => {
                config.proxy_server_nameserver = vec!["192.0.2.2".into()];
                config.proxy_server_nameserver_policy =
                    NameserverPolicy(vec![("sensitive.test".into(), vec![endpoint.clone()])]);
            }
        }
        for error in [
            CompiledDns::compile(&config).err().unwrap(),
            DnsRuntime::validate(&config).unwrap_err(),
        ] {
            assert_diagnostic(&error, field, CompileReason::ListenerLoop);
        }
    }
}

#[test]
fn provider_validation_retains_role_and_kind_without_formatting_backend_errors() {
    for field in [
        "dns.nameserver-policy",
        "dns.proxy-server-nameserver-policy",
        "dns.fake-ip-filter",
    ] {
        let mut config = options();
        match field {
            "dns.nameserver-policy" => {
                config.nameserver_policy = NameserverPolicy(vec![(
                    "rule-set:sensitive".into(),
                    vec!["192.0.2.2".into()],
                )])
            }
            "dns.proxy-server-nameserver-policy" => {
                config.proxy_server_nameserver = vec!["192.0.2.2".into()];
                config.proxy_server_nameserver_policy = NameserverPolicy(vec![(
                    "rule-set:sensitive".into(),
                    vec!["192.0.2.3".into()],
                )]);
            }
            _ => config.fake_ip_filter = vec!["rule-set:sensitive".into()],
        }
        let compiled = CompiledDns::compile(&config).unwrap();
        let error = compiled.validate_rule_sets(&FailingBackend).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_diagnostic(&error, field, CompileReason::InvalidRuleSetReference);
        let missing = std::env::temp_dir().join(format!(
            "mihomo-dns-diagnostic-missing-{}",
            std::process::id()
        ));
        assert!(!missing.exists());
        let error = DnsRuntime::from_compiled_with_resources(
            &compiled,
            &Profile {
                store_fake_ip: true,
                ..Profile::default()
            },
            &missing,
            DnsRuntimeResources {
                rule_sets: Some(Arc::new(FailingBackend)),
                ..Default::default()
            },
        )
        .err()
        .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_diagnostic(&error, field, CompileReason::InvalidRuleSetReference);
        assert!(!missing.exists(), "binding failure precedes persistence IO");
    }
    let policy = NameserverPolicy(vec![(
        "rule-set:sensitive".into(),
        vec!["192.0.2.1".into()],
    )]);
    let error = CompiledPolicy::new(&policy, Some(Arc::new(FailingBackend)))
        .err()
        .unwrap();
    assert_diagnostic(
        &error,
        "dns.nameserver-policy",
        CompileReason::InvalidRuleSetReference,
    );
}

#[test]
fn policy_and_fallback_binding_diagnostics_keep_resource_fields() {
    let policy = NameserverPolicy(vec![("geosite:sensitive".into(), vec!["192.0.2.1".into()])]);
    assert!(CompiledPolicy::new(&policy, None).is_ok());
    let error = CompiledPolicy::new_with_geosite(&policy, None, None)
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert_diagnostic(
        &error,
        "dns.nameserver-policy",
        CompileReason::ResourceBinding,
    );
    for (options, field) in [
        (
            mihomo_config::DnsFallbackFilter::default(),
            "dns.fallback-filter.geoip",
        ),
        (
            mihomo_config::DnsFallbackFilter {
                geosite: vec!["sensitive".into()],
                ..Default::default()
            },
            "dns.fallback-filter.geosite",
        ),
    ] {
        let error = crate::fallback::FallbackPlan::compile(&options)
            .unwrap()
            .bind(None, None)
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_diagnostic(&error, field, CompileReason::ResourceBinding);
    }
}
