//! Compatibility for reloads that keep the process's already-bound resources.

use std::path::Path;

use mihomo_config::Config;

use crate::reload::ReloadError;

/// The supervisor reuses listeners, admission budgets, TUN and the logger.
/// Configuration compilation remains responsible for semantic validation.
/// This guard never reads files or includes configuration values in errors.
pub(crate) fn validate(
    current: &Config,
    candidate: &Config,
    directory: &Path,
) -> Result<(), ReloadError> {
    validate_bindings(current, candidate, directory, false, false, None, false)
}

pub(crate) fn dns_address(config: &Config) -> Result<Option<std::net::SocketAddr>, ReloadError> {
    if config.dns.enable {
        config
            .dns
            .listen_address()
            .map_err(|_| ReloadError::RequiresRestart)
    } else {
        Ok(None)
    }
}

/// Permit only the listener plans whose process-owned managers are available.
/// Compare TUN derivations against the original DNS configurations, never a
/// clone with the candidate's DNS policy copied over the live policy.
pub(crate) fn validate_bindings(
    current: &Config,
    candidate: &Config,
    directory: &Path,
    tcp_rebind: bool,
    dns_rebind: bool,
    logging: Option<&crate::logging::Control>,
    capacity: bool,
) -> Result<(), ReloadError> {
    if current.controller != candidate.controller {
        return Err(ReloadError::RequiresRestart);
    }
    let mut old_general = current.general.clone();
    let mut new_general = candidate.general.clone();
    for general in [&mut old_general, &mut new_general] {
        general.mode.clear();
        // General IPv6 only controls TUN addresses, checked below. DNS IPv6
        // policy belongs to the newly prepared snapshot's resolver instead.
        general.ipv6 = false;
        for port in [
            &mut general.port,
            &mut general.socks_port,
            &mut general.mixed_port,
            &mut general.redir_port,
            &mut general.tproxy_port,
        ] {
            *port = port.filter(|port| *port != 0);
        }
    }
    let transparent = |config: &Config| {
        [config.general.redir_port, config.general.tproxy_port]
            .into_iter()
            .any(|port| port.is_some_and(|port| port != 0))
    };
    let guarded = transparent(current) || transparent(candidate);
    if tcp_rebind {
        let mut adjusted = old_general.clone();
        adjusted.port = new_general.port;
        adjusted.socks_port = new_general.socks_port;
        adjusted.mixed_port = new_general.mixed_port;
        adjusted.allow_lan = new_general.allow_lan;
        adjusted.bind_address.clone_from(&new_general.bind_address);
        // Transparent self-loop targets still describe the startup bindings.
        if guarded && old_general != adjusted {
            return Err(ReloadError::RequiresRestart);
        }
        old_general = adjusted;
    }
    let mut old_runtime = current.runtime.clone();
    let mut new_runtime = candidate.runtime.clone();
    old_runtime.health_check_interval = None;
    new_runtime.health_check_interval = None;
    // Every generation store owns one shared, resizable probe budget.
    old_runtime.health_check_concurrency = 0;
    new_runtime.health_check_concurrency = 0;
    if capacity {
        old_runtime.tcp_max_connections = 0;
        new_runtime.tcp_max_connections = 0;
        old_runtime.udp_max_connections = 0;
        new_runtime.udp_max_connections = 0;
    }
    let dns_changed = dns_address(current)? != dns_address(candidate)?;
    if old_general != new_general
        || old_runtime != new_runtime
        || (dns_changed && (!dns_rebind || guarded))
        || (!logging.is_some_and(crate::logging::Control::has_sink)
            && (current.resolved_log_file(directory) != candidate.resolved_log_file(directory)
                || current.log.log_max_size() != candidate.log.log_max_size()
                || current.log.log_max_backups() != candidate.log.log_max_backups()))
        || (logging.is_none()
            && current.log.log_level.as_deref().unwrap_or("info")
                != candidate.log.log_level.as_deref().unwrap_or("info"))
    {
        return Err(ReloadError::RequiresRestart);
    }
    if !current.tun.enable && !candidate.tun.enable {
        return Ok(());
    }
    if current.tun != candidate.tun
        || current
            .tun
            .resolved_addresses(&current.dns, current.general.ipv6)
            .map_err(|_| ReloadError::RequiresRestart)?
            != candidate
                .tun
                .resolved_addresses(&candidate.dns, candidate.general.ipv6)
                .map_err(|_| ReloadError::RequiresRestart)?
        || current
            .tun
            .resolved_dns_hijack(&current.dns, current.general.ipv6)
            .map_err(|_| ReloadError::RequiresRestart)?
            != candidate
                .tun
                .resolved_dns_hijack(&candidate.dns, candidate.general.ipv6)
                .map_err(|_| ReloadError::RequiresRestart)?
    {
        return Err(ReloadError::RequiresRestart);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mihomo_config::{parse_config_str, General};

    const DIRECTORY: &str = "/synthetic/reload-runtime";

    fn config(yaml: &str) -> Config {
        parse_config_str(yaml).unwrap()
    }

    fn accepts(current: &Config, candidate: &Config) {
        assert!(validate(current, candidate, Path::new(DIRECTORY)).is_ok());
    }

    fn rejects(current: &Config, candidate: &Config) {
        let error = validate(current, candidate, Path::new(DIRECTORY)).unwrap_err();
        assert!(matches!(error, ReloadError::RequiresRestart));
        assert_eq!(error.to_string(), ReloadError::RequiresRestart.to_string());
        for private in ["private-secret", "private-path", "synthetic/reload-runtime"] {
            assert!(!format!("{error:?} {error}").contains(private));
        }
    }

    #[test]
    fn only_a_live_logger_capability_permits_level_changes_not_file_replacement() {
        let current = config("log: {log-level: info}");
        let (control, _subscriber) = crate::logging::test_control(Some("info"));
        for level in ["debug", "warning", "error", "silent"] {
            let mut candidate = current.clone();
            candidate.log.log_level = Some(level.into());
            rejects(&current, &candidate);
            assert!(validate_bindings(
                &current,
                &candidate,
                Path::new(DIRECTORY),
                false,
                false,
                Some(&control),
                false
            )
            .is_ok());
            for field in 0..3 {
                let mut candidate = candidate.clone();
                match field {
                    0 => candidate.log.log_file = Some("other.log".into()),
                    1 => candidate.log.log_max_size = Some(65_536),
                    _ => candidate.log.log_max_backups = Some(0),
                }
                assert_eq!(
                    validate_bindings(
                        &current,
                        &candidate,
                        Path::new(DIRECTORY),
                        true,
                        true,
                        Some(&control),
                        false
                    ),
                    Err(ReloadError::RequiresRestart)
                );
            }
        }
    }

    #[test]
    fn dns_binding_changes_are_independent_of_conventional_tcp_force() {
        let current = config("mixed-port: 17890\ndns: {enable: true, enhanced-mode: normal, nameserver: ['127.0.0.1:9']}");
        let mut changed = current.clone();
        changed.dns.listen = "127.0.0.1:1053".into();
        let check = |candidate: &Config, tcp, dns| {
            validate_bindings(
                &current,
                candidate,
                Path::new(DIRECTORY),
                tcp,
                dns,
                None,
                false,
            )
        };
        assert_eq!(
            check(&changed, true, false),
            Err(ReloadError::RequiresRestart)
        );
        assert!(check(&changed, false, true).is_ok());
        changed.general.mixed_port = Some(17891);
        assert_eq!(
            check(&changed, false, true),
            Err(ReloadError::RequiresRestart)
        );
        assert!(check(&changed, true, true).is_ok());
        for redir in [true, false] {
            let mut guarded = current.clone();
            if redir {
                guarded.general.redir_port = Some(17892);
            } else {
                guarded.general.tproxy_port = Some(17892);
            }
            let mut candidate = guarded.clone();
            candidate.dns.listen = "127.0.0.1:1053".into();
            assert_eq!(
                validate_bindings(
                    &guarded,
                    &candidate,
                    Path::new(DIRECTORY),
                    true,
                    true,
                    None,
                    false
                ),
                Err(ReloadError::RequiresRestart)
            );
            candidate.dns.listen.clone_from(&guarded.dns.listen);
            assert!(validate_bindings(
                &guarded,
                &candidate,
                Path::new(DIRECTORY),
                true,
                true,
                None,
                false
            )
            .is_ok());
        }
    }

    #[test]
    fn dns_rebinding_keeps_original_active_tun_derivation_and_other_resource_guards() {
        let mut current = config("dns: {enable: true, listen: '127.0.0.1:1053', enhanced-mode: fake-ip, fake-ip-range: 198.18.0.1/24, nameserver: ['127.0.0.1:9']}");
        current.tun.enable = true;
        let mut candidate = current.clone();
        candidate.dns.listen = "127.0.0.1:1054".into();
        assert!(validate_bindings(
            &current,
            &candidate,
            Path::new(DIRECTORY),
            false,
            true,
            None,
            false
        )
        .is_ok());
        candidate.dns.fake_ip_range = Some("198.19.0.1/24".into());
        assert_eq!(
            validate_bindings(
                &current,
                &candidate,
                Path::new(DIRECTORY),
                true,
                true,
                None,
                false
            ),
            Err(ReloadError::RequiresRestart)
        );
        for mutation in 0..4 {
            let mut candidate = current.clone();
            candidate.dns.listen = "127.0.0.1:1054".into();
            match mutation {
                0 => candidate.runtime.tcp_max_connections = 128,
                1 => candidate.log.log_file = Some("other.log".into()),
                2 => {
                    candidate.controller.secret =
                        config("secret: synthetic-change").controller.secret
                }
                _ => candidate.tun.enable = false,
            }
            assert_eq!(
                validate_bindings(
                    &current,
                    &candidate,
                    Path::new(DIRECTORY),
                    true,
                    true,
                    None,
                    false
                ),
                Err(ReloadError::RequiresRestart)
            );
        }
    }

    #[test]
    fn every_conventional_listener_port_change_requires_restart_but_zero_is_disabled() {
        let ports: [fn(&mut General) -> &mut Option<u16>; 5] = [
            |general| &mut general.port,
            |general| &mut general.socks_port,
            |general| &mut general.mixed_port,
            |general| &mut general.redir_port,
            |general| &mut general.tproxy_port,
        ];
        for port in ports {
            let disabled = config("{}");
            let mut zero = disabled.clone();
            *port(&mut zero.general) = Some(0);
            accepts(&disabled, &zero);
            accepts(&zero, &disabled);
            let mut bound = disabled.clone();
            *port(&mut bound.general) = Some(17890);
            rejects(&disabled, &bound);
            rejects(&bound, &disabled);
            rejects(&bound, &zero);
            let mut changed = bound.clone();
            *port(&mut changed.general) = Some(17891);
            rejects(&bound, &changed);
            accepts(&bound, &bound);
        }
    }

    #[test]
    fn lan_and_bind_policy_changes_require_restart_while_mode_can_change() {
        let current = config("mixed-port: 17890");
        let mut candidate = current.clone();
        candidate.general.allow_lan = true;
        rejects(&current, &candidate);
        candidate = current.clone();
        candidate.general.bind_address = "127.0.0.2".into();
        rejects(&current, &candidate);
        candidate = current.clone();
        candidate.general.mode = "global".into();
        accepts(&current, &candidate);
        candidate.general.mode = "direct".into();
        accepts(&current, &candidate);
    }

    #[test]
    fn controller_address_secret_cors_and_every_ui_option_require_restart() {
        let current = config("{}");
        for candidate in [
            config("external-controller: 127.0.0.1:0"),
            config("secret: private-secret"),
            config("external-controller-cors: {allow-origins: ['https://synthetic.test']}"),
            config("external-controller-cors: {allow-private-network: false}"),
            config("external-ui: private-path"),
            config("external-ui-name: private-path"),
            config("external-ui-url: 'https://synthetic.test/ui?token=private-secret'"),
        ] {
            rejects(&current, &candidate);
            rejects(&candidate, &current);
        }
        let bound = config("external-controller: 127.0.0.1:17890");
        rejects(&bound, &config("external-controller: 127.0.0.1:17891"));
        accepts(&current, &config("external-controller: ''\nsecret: ''\nexternal-controller-cors: {allow-origins: ['*'], allow-private-network: true}"));
    }

    #[test]
    fn data_capacities_need_process_control_while_shared_health_and_schedule_can_change() {
        let current = config("{}");
        for candidate in [
            config("runtime: {tcp-max-connections: 128}"),
            config("runtime: {udp-max-connections: 32}"),
        ] {
            rejects(&current, &candidate);
            rejects(&candidate, &current);
        }
        accepts(&current, &config("runtime: {health-check-concurrency: 4}"));
        let resized = config("runtime: {tcp-max-connections: 128, udp-max-connections: 32, health-check-concurrency: 4}");
        assert!(validate_bindings(
            &current,
            &resized,
            Path::new(DIRECTORY),
            false,
            false,
            None,
            true
        )
        .is_ok());
        let scheduled = config("runtime: {health-check-interval: 300}");
        accepts(&current, &scheduled);
        accepts(&scheduled, &config("runtime: {health-check-interval: 600}"));
        accepts(&scheduled, &current);
    }

    #[test]
    fn effective_logging_path_level_size_and_backups_stay_bound() {
        let current = config("{}");
        for candidate in [
            config("log: {log-file: private-path.log}"),
            config("log: {log-level: debug}"),
            config("log: {log-max-size: 65536}"),
            config("log: {log-max-backups: 0}"),
        ] {
            rejects(&current, &candidate);
            rejects(&candidate, &current);
        }
        for candidate in [
            config(
                "log: {log-file: '', log-level: info, log-max-size: 1048576, log-max-backups: 2}",
            ),
            config("log: {log-file: ./mihomo.log}"),
            config("log: {log-file: /synthetic/reload-runtime/mihomo.log}"),
            config(
                "log-file: mihomo.log\nlog-level: info\nlog-max-size: 1048576\nlog-max-backups: 2",
            ),
        ] {
            accepts(&current, &candidate);
            accepts(&candidate, &current);
        }
    }

    #[test]
    fn dns_binding_compares_effective_enabled_socket_and_parsed_address() {
        let current = config("{}");
        accepts(
            &current,
            &config("dns: {enable: false, listen: '127.0.0.1:1053'}"),
        );
        let mut internal = current.clone();
        internal.dns.enable = true;
        accepts(&current, &internal);
        internal.dns.listen = "127.0.0.1:0".into();
        accepts(&current, &internal);
        let mut bound = internal.clone();
        bound.dns.listen = "[::]:1053".into();
        rejects(&internal, &bound);
        rejects(&bound, &internal);
        let mut equivalent = bound.clone();
        equivalent.dns.listen = ":1053".into();
        accepts(&bound, &equivalent);
        let mut changed = bound.clone();
        changed.dns.listen = "0.0.0.0:1053".into();
        rejects(&bound, &changed);
        changed = bound.clone();
        changed.dns.listen = "[::]:1054".into();
        rejects(&bound, &changed);
        changed = bound.clone();
        changed.dns.enable = false;
        rejects(&bound, &changed);
        changed = bound.clone();
        changed.dns.listen = "private-secret-invalid-address".into();
        rejects(&bound, &changed);
    }

    #[test]
    fn rules_nodes_authentication_groups_providers_mode_profiles_and_dns_policy_can_reload() {
        let current = config("{}");
        let candidate = config("mode: global\nauthentication: ['fixture:private-secret']\nproxies: [{name: node, type: socks5, server: 127.0.0.1, port: 9, username: fixture, password: private-secret}]\nproxy-groups: [{name: chosen, type: select, proxies: [DIRECT, node]}]\nrule-providers: {p: {type: inline, behavior: domain, payload: [synthetic.test]}}\nrules: ['RULE-SET,p,chosen', 'MATCH,REJECT']\nprofile: {store-selected: false, store-fake-ip: true}\nruntime: {health-check-interval: 300}\ndns: {enable: true, enhanced-mode: redir-host, ipv6: true, use-hosts: false, use-system-hosts: false, nameserver: ['127.0.0.1:9'], default-nameserver: ['127.0.0.1:19'], proxy-server-nameserver: ['127.0.0.1:29'], direct-nameserver: ['127.0.0.1:39'], direct-nameserver-follow-policy: true, nameserver-policy: {'+.synthetic.test': ['127.0.0.1:49']}, fallback: ['127.0.0.1:59'], fallback-filter: {geoip: false, ipcidr: [198.18.0.0/16], domain: ['+.fallback.synthetic.test']}}");
        accepts(&current, &candidate);
        accepts(&candidate, &current);
        let mut changed_upstream = candidate.clone();
        changed_upstream.dns.nameserver = vec!["127.0.0.1:69".into()];
        changed_upstream.dns.respect_rules = true;
        changed_upstream.dns.cache_algorithm = "arc".into();
        changed_upstream.dns.cache_max_size = 128;
        accepts(&candidate, &changed_upstream);
    }

    #[test]
    fn every_active_tun_option_change_requires_restart() {
        let mut current = config("{}");
        current.tun.enable = true;
        accepts(&current, &current);
        for change in 0..12 {
            let mut candidate = current.clone();
            match change {
                0 => candidate.tun.enable = false,
                1 => candidate.tun.device = "other-tun".into(),
                2 => candidate.tun.stack = "system".into(),
                3 => candidate.tun.mtu = 1500,
                4 => candidate.tun.dns_hijack = vec!["127.0.0.1:53".into()],
                5 => candidate.tun.disable_icmp_forwarding = false,
                6 => candidate.tun.auto_route = true,
                7 => candidate.tun.auto_redirect = true,
                8 => candidate.tun.auto_detect_interface = true,
                9 => candidate.tun.strict_route = true,
                10 => candidate.tun.gso = true,
                11 => {
                    candidate
                        .tun
                        .extra
                        .insert("private-secret".into(), serde_yaml::Value::Bool(false));
                }
                _ => unreachable!(),
            }
            rejects(&current, &candidate);
            rejects(&candidate, &current);
        }
    }

    #[test]
    fn tun_checks_derived_addresses_and_hijack_not_only_the_tun_section() {
        let mut current = config("{}");
        current.tun.enable = true;
        let mut changed = current.clone();
        changed.dns.fake_ip_range = Some("198.19.0.1/16".into());
        rejects(&current, &changed);
        changed = current.clone();
        changed.general.ipv6 = true;
        rejects(&current, &changed);
        changed = current.clone();
        changed.dns.fake_ip_range = Some("198.18.0.1/24".into());
        accepts(&current, &changed);
        changed.dns.fake_ip_range = None;
        accepts(&current, &changed);
        changed.dns.ipv6 = true;
        accepts(&current, &changed);
        let mut invalid = current.clone();
        invalid.tun.dns_hijack = vec!["private-secret-invalid-target".into()];
        rejects(&invalid, &invalid);
        invalid = current;
        invalid.dns.fake_ip_range = Some("private-secret-invalid-prefix".into());
        rejects(&invalid, &invalid);
    }

    #[test]
    fn disabled_tun_options_and_non_tun_ipv6_are_inert_for_bound_resources() {
        let current = config("{}");
        let mut candidate = config("tun: {enable: false, stack: system, device: private-path, mtu: 1500, auto-route: true, dns-hijack: ['private-secret-invalid-target']}");
        candidate.general.ipv6 = true;
        candidate.dns.fake_ip_range = Some("198.19.0.1/16".into());
        accepts(&current, &candidate);
        accepts(&candidate, &current);
    }
}
