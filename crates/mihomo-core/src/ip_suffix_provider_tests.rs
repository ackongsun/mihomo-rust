use super::*;

fn suffix_state(rule: &str, child: Option<&str>) -> RuntimeSnapshot {
    let providers = child.map_or_else(
        || "{}".to_owned(),
        |child| format!("p: {{type: inline, behavior: classical, payload: ['{child}']}}"),
    );
    snapshot(
        &format!("rules: ['{rule}', 'MATCH,REJECT-DROP']"),
        &providers,
    )
}

#[tokio::test]
async fn suffix_source_and_no_resolve_paths_never_disclose_a_domain() {
    timeout(DEADLINE, async {
        for (rule, child, expected) in [
            ("SRC-IP-SUFFIX,203.0.112.7/9,REJECT", None, REJECT_ROUTE),
            ("IP-SUFFIX,203.0.112.7/9,REJECT,src", None, REJECT_ROUTE),
            (
                "IP-SUFFIX,203.0.112.7/9,REJECT,no-resolve",
                None,
                REJECT_DROP_ROUTE,
            ),
            (
                "RULE-SET,p,REJECT",
                Some("SRC-IP-SUFFIX,203.0.112.7/9"),
                REJECT_ROUTE,
            ),
            (
                "RULE-SET,p,REJECT",
                Some("IP-SUFFIX,203.0.112.7/9,src"),
                REJECT_ROUTE,
            ),
            (
                "RULE-SET,p,REJECT,no-resolve",
                Some("IP-SUFFIX,203.0.112.7/9"),
                REJECT_DROP_ROUTE,
            ),
            (
                "RULE-SET,p,REJECT",
                Some("IP-SUFFIX,203.0.112.7/9,no-resolve"),
                REJECT_DROP_ROUTE,
            ),
        ] {
            let state = suffix_state(rule, child);
            let mut dns = ControlledDns::start().await;
            dns.install(&state);
            let flow = domain(Network::Tcp, "suffix-no-disclosure.test")
                .with_source_addr("192.0.2.7:12345".parse().unwrap());
            assert_eq!(
                state.tcp_route(&flow).await.unwrap(),
                expected,
                "{rule} / {child:?}"
            );
            assert_eq!(
                state.resolve_route(&flow, None, None).unwrap(),
                Some(if expected == REJECT_ROUTE {
                    "REJECT"
                } else {
                    "REJECT-DROP"
                })
            );
            let mut udp = flow;
            udp.network = Network::Udp;
            assert_eq!(state.udp_route(&udp).await.unwrap(), UdpRoute::Drop);
            dns.assert_no_query();
            state.shutdown_resolver().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn zero_suffix_does_not_invent_a_missing_source_or_destination() {
    timeout(DEADLINE, async {
        for (rule, child) in [
            ("SRC-IP-SUFFIX,0.0.0.0/0,REJECT", None),
            ("SRC-IP-SUFFIX,::/0,REJECT", None),
            ("RULE-SET,p,REJECT", Some("SRC-IP-SUFFIX,0.0.0.0/0")),
            ("RULE-SET,p,REJECT", Some("IP-SUFFIX,::/0,no-resolve")),
        ] {
            let state = suffix_state(rule, child);
            let mut dns = ControlledDns::start().await;
            dns.install(&state);
            assert_eq!(
                state
                    .tcp_route(&domain(Network::Tcp, "missing-suffix-ip.test"))
                    .await
                    .unwrap(),
                REJECT_DROP_ROUTE
            );
            dns.assert_no_query();
            state.shutdown_resolver().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reached_suffix_resolves_once_and_later_no_resolve_uses_that_ip() {
    timeout(DEADLINE, async {
        for (rules, providers) in [
            ("rules: ['DOMAIN,earlier-suffix.test,REJECT', 'IP-SUFFIX,203.0.112.8/9,REJECT', 'IP-SUFFIX,203.0.112.7/9,REJECT,no-resolve', 'MATCH,DIRECT']", "{}"),
            ("rules: ['RULE-SET,p,REJECT', 'MATCH,DIRECT']", "p: {type: inline, behavior: classical, payload: ['DOMAIN,earlier-suffix.test', 'IP-SUFFIX,203.0.112.8/9', 'IP-SUFFIX,203.0.112.7/9,no-resolve']}"),
        ] {
            for network in [Network::Tcp, Network::Udp] {
                let state = Arc::new(snapshot(rules, providers));
                let mut dns = ControlledDns::start().await;
                dns.install(&state);
                assert_eq!(state.tcp_route(&domain(Network::Tcp, "earlier-suffix.test")).await.unwrap(), REJECT_ROUTE);
                dns.assert_no_query();
                let mut jobs = JoinSet::new();
                let owned = state.clone();
                jobs.spawn(async move {
                    let flow = domain(network, "resolved-suffix.test");
                    match network {
                        Network::Tcp => owned.tcp_route(&flow).await.map(|route| route == REJECT_ROUTE),
                        Network::Udp => owned.udp_route(&flow).await.map(|route| route == UdpRoute::Drop),
                    }
                });
                let query = dns.next().await;
                assert_eq!(query.name, "resolved-suffix.test.");
                query.respond.send(Ipv4Addr::new(192, 0, 2, 7)).unwrap();
                assert!(jobs.join_next().await.unwrap().unwrap().unwrap());
                dns.assert_no_query();
                state.shutdown_resolver().await;
            }
        }
    }).await.unwrap();
}

#[tokio::test]
async fn source_rule_set_suffix_children_observe_the_swapped_addresses() {
    timeout(DEADLINE, async {
        for child in ["IP-SUFFIX,192.0.2.7/32", "SRC-IP-SUFFIX,198.51.100.9/32"] {
            let state = suffix_state("RULE-SET,p,REJECT,src", Some(child));
            let mut dns = ControlledDns::start().await;
            dns.install(&state);
            let flow = ip(Network::Tcp, "198.51.100.9")
                .with_source_addr("192.0.2.7:12345".parse().unwrap());
            assert_eq!(
                state.resolve_route(&flow, None, None).unwrap(),
                Some("REJECT")
            );
            assert_eq!(state.tcp_route(&flow).await.unwrap(), REJECT_ROUTE);
            let mut udp = flow;
            udp.network = Network::Udp;
            assert_eq!(state.udp_route(&udp).await.unwrap(), UdpRoute::Drop);
            dns.assert_no_query();
            state.shutdown_resolver().await;
        }
    })
    .await
    .unwrap();
}

#[test]
fn dns_host_only_provider_context_never_matches_zero_bit_ip_suffixes() {
    use mihomo_dns::policy::PolicyRuleSets;
    let state = snapshot("rules: ['MATCH,REJECT']", "p: {type: inline, behavior: classical, payload: ['IP-SUFFIX,0.0.0.0/0', 'IP-SUFFIX,::/0', 'SRC-IP-SUFFIX,0.0.0.0/0', 'SRC-IP-SUFFIX,::/0']}");
    let backend = crate::dns_policy::DnsRuleSetBackend::new(
        &state.providers.plans,
        state.providers.reader.clone(),
    );
    let names = vec!["p".to_owned()];
    backend.validate(&names).unwrap();
    assert!(!backend
        .pin("host-only-suffix.test", false)
        .unwrap()
        .matches(&names));
    assert!(!backend
        .pin_rule_filter("host-only-suffix.test")
        .unwrap()
        .matches(&names));
    assert!(state.resolver.get().is_none());
    assert!(state.geoip.get().is_none());
}

#[test]
fn suffix_connection_identity_keeps_the_original_payload_and_effective_source_type() {
    for (source, kind, payload) in [
        (
            "IP-SUFFIX,2001:0DB8:0:0:0:0:0:ABCD/65,REJECT",
            "IPSuffix",
            "2001:0DB8:0:0:0:0:0:ABCD/65",
        ),
        (
            "IP-SUFFIX,192.0.2.7/9,REJECT,src",
            "SrcIPSuffix",
            "192.0.2.7/9",
        ),
        (
            "SRC-IP-SUFFIX,::FFFF:192.0.2.7/128,REJECT",
            "SrcIPSuffix",
            "::FFFF:192.0.2.7/128",
        ),
    ] {
        let rule = mihomo_rules::parse_rule(source).unwrap();
        assert_eq!(
            crate::connection::rule_identity(&rule),
            (kind.to_owned(), payload.to_owned())
        );
    }
}
