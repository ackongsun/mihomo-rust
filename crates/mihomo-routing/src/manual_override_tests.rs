use super::*;

fn group(name: &str, kind: GroupKind, members: &[&str]) -> GroupSpec {
    GroupSpec {
        name: name.into(),
        kind,
        members: members.iter().map(|name| (*name).into()).collect(),
        route_members: Vec::new(),
    }
}

fn table(groups: Vec<GroupSpec>) -> RouteTable {
    RouteTable::new(
        groups,
        vec!["p1".into(), "p2".into()],
        RouteNameLayout::AdapterNames,
    )
    .unwrap()
}

#[test]
fn selecting_the_current_member_establishes_a_fixed_override() {
    for kind in [GroupKind::UrlTest, GroupKind::Fallback] {
        let routes = table(vec![group("auto", kind, &["p1", "p2"])]);
        assert_eq!(routes.fixed("auto"), Some(""));
        assert_eq!(routes.selected("auto"), Some("p1"));
        assert!(routes.select("auto", "p1"));
        assert_eq!(routes.fixed("auto"), Some("p1"));
        routes.record_probe("auto", "p2", Some(1));
        assert_eq!(routes.selected("auto"), Some("p1"));
    }
}

#[test]
fn manual_override_outweighs_latency_and_can_be_cleared() {
    let routes = table(vec![group("auto", GroupKind::UrlTest, &["p1", "p2"])]);
    routes.record_probe("auto", "p1", Some(1));
    routes.record_probe("auto", "p2", Some(200));
    assert!(routes.select("auto", "p2"));
    assert_eq!(routes.selected("auto"), Some("p2"));
    assert_eq!(
        routes.resolve(routes.lookup("auto").unwrap()),
        routes.lookup("p2").unwrap()
    );
    assert!(routes.select("auto", ""));
    assert_eq!(routes.fixed("auto"), Some(""));
    assert_eq!(routes.selected("auto"), Some("p1"));
}

#[test]
fn override_survives_url_test_failure_but_fallback_failure_releases_it() {
    for kind in [GroupKind::UrlTest, GroupKind::Fallback] {
        let routes = table(vec![group("auto", kind, &["p1", "p2"])]);
        routes.record_probe("auto", "p1", Some(1));
        routes.record_probe("auto", "p2", Some(200));
        assert!(routes.select("auto", "p2"));
        routes.record_probe("auto", "p2", None);
        assert_eq!(routes.selected("auto"), Some("p1"));
        assert_eq!(
            routes.fixed("auto"),
            Some(if kind == GroupKind::UrlTest { "p2" } else { "" })
        );
        routes.record_probe("auto", "p2", Some(200));
        assert_eq!(
            routes.selected("auto"),
            Some(if kind == GroupKind::UrlTest {
                "p2"
            } else {
                "p1"
            })
        );
    }
}

#[test]
fn selection_validation_rejects_invalid_edges_and_load_balancers() {
    let routes = table(vec![
        group("manual", GroupKind::Select, &["p1", "p2"]),
        group("auto", GroupKind::UrlTest, &["p1"]),
        group("lb", GroupKind::LoadBalance, &["p1", "p2"]),
    ]);
    assert!(!routes.select("missing", "p1"));
    assert!(!routes.select("p1", "p1"));
    assert!(!routes.select("auto", "p2"));
    assert!(!routes.select("auto", "missing"));
    assert!(!routes.select("manual", ""));
    assert!(!routes.select("lb", "p2"));
    assert!(!routes.select("lb", ""));
    assert_eq!(routes.fixed("manual"), None);
    assert_eq!(routes.fixed("lb"), None);
    assert_eq!(routes.fixed("missing"), None);
    assert_eq!(routes.fixed("p1"), None);
    assert_eq!(routes.fixed("auto"), Some(""));
    assert!(routes.select("manual", "p2"));
    assert_eq!(routes.selected("manual"), Some("p2"));
}

#[test]
fn fixed_nested_member_uses_capability_fallback_without_losing_the_override() {
    for kind in [GroupKind::UrlTest, GroupKind::Fallback] {
        let routes = table(vec![
            group("inner", GroupKind::Select, &["p1"]),
            group("auto", kind, &["p2", "inner"]),
            group("outer", GroupKind::Select, &["auto"]),
        ]);
        assert!(routes.select("auto", "inner"));
        let auto = routes.lookup("auto").unwrap();
        let outer = routes.lookup("outer").unwrap();
        let inner = routes.lookup("inner").unwrap();
        let p1 = routes.lookup("p1").unwrap();
        let p2 = routes.lookup("p2").unwrap();
        assert_eq!(routes.peek_data_path(auto, None), Some((p1, Some(inner))));
        assert_eq!(
            routes.resolve_data_path(outer, Some(&|leaf| leaf == p2)),
            Some(p2)
        );
        assert_eq!(routes.fixed("auto"), Some("inner"));
        assert_eq!(routes.resolve_data_path(outer, None), Some(p1));
    }
}

#[test]
fn peeking_a_fixed_nested_load_balancer_does_not_advance_its_policy() {
    for strategy in [
        LoadBalanceStrategy::RoundRobin,
        LoadBalanceStrategy::StickySessions,
    ] {
        let routes = table(vec![
            group("lb", GroupKind::LoadBalance, &["p1", "p2"]),
            group("auto", GroupKind::UrlTest, &["p2", "lb"]),
        ]);
        routes.configure_automatic("lb", 0, strategy);
        assert!(routes.select("auto", "lb"));
        let auto = routes.lookup("auto").unwrap();
        let p1 = routes.lookup("p1").unwrap();
        let p2 = routes.lookup("p2").unwrap();
        for _ in 0..3 {
            assert_eq!(routes.peek_data_path(auto, None).unwrap().0, p1);
        }
        let key = RouteFlowKey::default();
        assert_eq!(routes.resolve_data_path_with_key(auto, None, key), Some(p1));
        let next = if strategy == LoadBalanceStrategy::RoundRobin {
            p2
        } else {
            p1
        };
        assert_eq!(routes.peek_data_path(auto, None).unwrap().0, next);
        assert_eq!(routes.fixed("auto"), Some("lb"));
    }
}

#[test]
fn stale_or_unmeasured_fixed_member_keeps_priority_over_a_fresh_success() {
    for kind in [GroupKind::UrlTest, GroupKind::Fallback] {
        let routes = table(vec![group("auto", kind, &["p1", "p2"])]);
        let id = routes.lookup("auto").unwrap();
        let now = Instant::now();
        {
            let mut state = routes.automatic[id as usize]
                .as_ref()
                .unwrap()
                .lock()
                .unwrap();
            state.max_age = Duration::from_secs(30);
            state.record_at(0, Some(1), now);
            state.record_at(1, Some(200), now - Duration::from_secs(31));
        }
        assert!(routes.select("auto", "p2"));
        assert_eq!(routes.selected("auto"), Some("p2"));
    }
}

#[test]
fn selecting_a_known_dead_fallback_requests_refresh_and_ordinary_failures_keep_pins() {
    let routes = table(vec![
        group("fallback", GroupKind::Fallback, &["p1", "p2"]),
        group("url", GroupKind::UrlTest, &["p1", "p2"]),
    ]);
    routes.record_probe("fallback", "p2", None);
    assert!(routes.select("fallback", "p2"));
    assert_eq!(routes.fixed("fallback"), Some("p2"));
    assert_eq!(routes.take_group_probe_requests(), ["fallback"]);
    assert!(routes.take_group_probe_requests().is_empty());
    assert!(routes.select("url", "p2"));
    assert!(routes.report_outbound_failure(
        routes.lookup("p2").unwrap(),
        io::ErrorKind::ConnectionRefused
    ));
    assert_eq!(routes.fixed("url"), Some("p2"));
    assert_eq!(routes.fixed("fallback"), Some("p2"));
    assert_eq!(routes.selected("url"), Some("p2"));
}
