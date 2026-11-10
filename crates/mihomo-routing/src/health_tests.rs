use super::*;
use std::io;
use std::time::{Duration, Instant};

fn table() -> RouteTable {
    RouteTable::new(
        vec![
            GroupSpec {
                name: "child".into(),
                kind: GroupKind::UrlTest,
                members: vec!["a".into(), "b".into()],
                ..Default::default()
            },
            GroupSpec {
                name: "manual".into(),
                members: vec!["child".into()],
                ..Default::default()
            },
            GroupSpec {
                name: "parent".into(),
                kind: GroupKind::Fallback,
                members: vec!["manual".into()],
                ..Default::default()
            },
        ],
        vec!["a".into(), "b".into()],
        RouteNameLayout::AdapterNames,
    )
    .unwrap()
}

#[test]
fn failures_request_bounded_ancestor_refresh_without_killing_the_leaf() {
    let routes = table();
    let a = routes.find("a").unwrap();
    for _ in 0..4 {
        assert!(!routes.report_outbound_failure(a, io::ErrorKind::TimedOut));
    }
    assert!(routes.report_outbound_failure(a, io::ErrorKind::TimedOut));
    assert_eq!(routes.take_group_probe_requests(), ["child", "parent"]);
    assert!(routes.report_outbound_failure(a, io::ErrorKind::ConnectionRefused));
    assert!(!routes.report_outbound_failure(a, io::ErrorKind::ConnectionRefused));
    assert!(routes.take_group_probe_requests().is_empty());
    assert_eq!(routes.resolve(routes.find("parent").unwrap()), a);
}

#[test]
fn refusal_requests_immediately_and_recovery_rechecks_dead_parent() {
    let routes = table();
    let a = routes.find("a").unwrap();
    routes.record_probe("child", "a", None);
    routes.record_probe("child", "b", None);
    routes.record_probe("parent", "manual", None);
    assert_eq!(routes.resolve(routes.find("parent").unwrap()), REJECT_ROUTE);
    routes.record_probe("child", "a", Some(20));
    assert_eq!(routes.take_group_probe_requests(), ["parent"]);
    assert!(routes.report_outbound_failure(a, io::ErrorKind::ConnectionRefused));
    assert_eq!(routes.take_group_probe_requests(), ["child"]);
    // A failed parent edge remains closed until its own successful probe.
    assert_eq!(routes.resolve(routes.find("parent").unwrap()), REJECT_ROUTE);
    routes.record_probe("parent", "manual", Some(25));
    assert_eq!(routes.resolve(routes.find("parent").unwrap()), a);
}

#[test]
fn unprobed_and_expired_groups_need_refresh() {
    let routes = table();
    assert!(routes.group_probe_stale("child"));
    assert_eq!(routes.group_last_probe_age("child"), None);
    routes.configure_automatic_health("child", Duration::from_secs(30));
    routes.record_probe("child", "a", Some(1));
    routes.record_probe("child", "b", None);
    assert!(!routes.group_probe_stale("child"));
    assert!(routes.group_last_probe_age("child").unwrap() < Duration::from_secs(1));
    let id = routes.find("child").unwrap() as usize;
    let mut state = routes.automatic[id].as_ref().unwrap().lock().unwrap();
    state.record_at(0, Some(1), Instant::now() - Duration::from_secs(31));
    drop(state);
    assert!(routes.group_probe_stale("child"));
    assert_eq!(routes.resolve(id as RouteId), routes.find("a").unwrap());
}

#[test]
fn invalid_and_non_transport_failures_do_not_schedule_probes() {
    let routes = table();
    for _ in 0..8 {
        assert!(
            !routes.report_outbound_failure(routes.find("a").unwrap(), io::ErrorKind::InvalidInput)
        );
    }
    assert!(!routes.report_outbound_failure(RouteId::MAX, io::ErrorKind::ConnectionRefused));
    assert!(routes.take_group_probe_requests().is_empty());
}

#[test]
fn child_recovery_during_parent_cooldown_is_retained_until_delivery() {
    let routes = table();
    routes.record_probe("child", "a", None);
    routes.record_probe("child", "b", None);
    routes.record_probe("parent", "manual", None);
    let now = Instant::now();
    assert!(
        routes.report_outbound_failure(routes.find("a").unwrap(), io::ErrorKind::ConnectionRefused)
    );
    assert_eq!(routes.take_group_probe_requests(), ["child", "parent"]);
    routes.record_probe("child", "a", Some(10));
    assert!(routes.take_group_probe_requests().is_empty());
    let parent = routes.find("parent").unwrap() as usize;
    let mut state = routes.automatic[parent].as_ref().unwrap().lock().unwrap();
    assert!(!state.take_refresh_at(now + Duration::from_secs(29)));
    assert!(state.take_refresh_at(now + Duration::from_secs(31)));
    assert!(!state.take_refresh_at(now + Duration::from_secs(32)));
    // Delivery alone never converts a failed measurement into a success.
    drop(state);
    assert_eq!(routes.resolve(parent as RouteId), REJECT_ROUTE);
}
