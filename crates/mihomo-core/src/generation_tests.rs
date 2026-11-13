use super::*;
use crate::RoutingMode;
use mihomo_config::parse_config_str;
use std::sync::Arc;

fn config(mode: &str, password: &str) -> Config {
    parse_config_str(&format!(
        "mode: {mode}\nauthentication: ['fixture:{password}']\nrules: ['MATCH,DIRECT']"
    ))
    .unwrap()
}

#[test]
fn replacement_publishes_authentication_and_routing_as_one_pinned_value() {
    let runtime = RuntimeGenerations::from_config(&config("rule", "old-secret")).unwrap();
    let old = runtime.pin().unwrap();
    let candidate = runtime
        .compile_candidate(&config("direct", "new-secret"))
        .unwrap();
    assert!(Arc::ptr_eq(
        old.snapshot().connections(),
        candidate.snapshot().connections()
    ));
    let retired = runtime.try_commit(&old, candidate.clone()).unwrap();
    assert!(Arc::ptr_eq(&old, &retired));
    assert!(Arc::ptr_eq(&runtime.pin().unwrap(), &candidate));
    assert_eq!(old.snapshot().mode(), RoutingMode::Rule);
    assert!(old.authenticator().authenticate("fixture", "old-secret"));
    assert!(!old.authenticator().authenticate("fixture", "new-secret"));
    let current = runtime.pin().unwrap();
    assert_eq!(current.snapshot().mode(), RoutingMode::Direct);
    assert!(current
        .authenticator()
        .authenticate("fixture", "new-secret"));
    assert!(!current
        .authenticator()
        .authenticate("fixture", "old-secret"));
}

#[test]
fn stale_or_foreign_candidates_cannot_replace_the_current_runtime() {
    let runtime = RuntimeGenerations::from_config(&config("rule", "original")).unwrap();
    let expected = runtime.pin().unwrap();
    let first = runtime
        .compile_candidate(&config("direct", "first"))
        .unwrap();
    let late = runtime
        .compile_candidate(&config("global", "late"))
        .unwrap();
    drop(runtime.try_commit(&expected, first.clone()).unwrap());
    assert!(matches!(
        runtime.try_commit(&expected, late),
        Err(GenerationCommitError::Stale)
    ));
    let foreign = RuntimeGenerations::from_config(&config("global", "foreign")).unwrap();
    assert!(matches!(
        runtime.try_commit(&first, foreign.pin().unwrap()),
        Err(GenerationCommitError::ForeignConnections)
    ));
    assert!(matches!(
        runtime.try_commit(&first, first.clone()),
        Err(GenerationCommitError::SameGeneration)
    ));
    assert!(Arc::ptr_eq(&runtime.pin().unwrap(), &first));
}

#[test]
fn retired_generation_limit_rejects_without_disrupting_pins_and_reaps_released_values() {
    let runtime = RuntimeGenerations::from_config(&config("rule", "original")).unwrap();
    let mut pinned = Vec::new();
    for _ in 0..MAX_RETIRED_GENERATIONS {
        let old = runtime.pin().unwrap();
        let candidate = runtime
            .compile_candidate(&config("rule", "replacement"))
            .unwrap();
        drop(runtime.try_commit(&old, candidate).unwrap());
        pinned.push(old);
    }
    let current = runtime.pin().unwrap();
    let candidate = runtime
        .compile_candidate(&config("direct", "next"))
        .unwrap();
    assert!(matches!(
        runtime.try_commit(&current, candidate.clone()),
        Err(GenerationCommitError::RetainedLimit)
    ));
    assert!(Arc::ptr_eq(&runtime.pin().unwrap(), &current));
    for old in &pinned {
        assert_eq!(old.snapshot().mode(), RoutingMode::Rule);
    }
    drop(pinned.remove(0));
    drop(runtime.try_commit(&current, candidate.clone()).unwrap());
    assert!(Arc::ptr_eq(&runtime.pin().unwrap(), &candidate));
}

#[test]
fn cloned_snapshot_or_authentication_cannot_bypass_the_retired_generation_limit() {
    for retain_authentication in [false, true] {
        let runtime = RuntimeGenerations::from_config(&config("rule", "initial")).unwrap();
        let mut snapshots = Vec::new();
        let mut authenticators = Vec::new();
        for _ in 0..MAX_RETIRED_GENERATIONS {
            let old = runtime.pin().unwrap();
            if retain_authentication {
                authenticators.push(old.authenticator().clone());
            } else {
                snapshots.push(old.snapshot().clone());
            }
            let candidate = runtime
                .compile_candidate(&config("rule", "candidate"))
                .unwrap();
            drop(runtime.try_commit(&old, candidate).unwrap());
        }
        let current = runtime.pin().unwrap();
        let candidate = runtime
            .compile_candidate(&config("direct", "after-release"))
            .unwrap();
        assert!(matches!(
            runtime.try_commit(&current, candidate.clone()),
            Err(GenerationCommitError::RetainedLimit)
        ));
        if retain_authentication {
            authenticators.pop();
        } else {
            snapshots.pop();
        }
        drop(runtime.try_commit(&current, candidate.clone()).unwrap());
        assert!(Arc::ptr_eq(&runtime.pin().unwrap(), &candidate));
    }
}

#[test]
fn a_retired_value_cannot_be_republished_to_make_an_old_expected_value_current_again() {
    let runtime = RuntimeGenerations::from_config(&config("rule", "initial")).unwrap();
    let original = runtime.pin().unwrap();
    let late = runtime
        .compile_candidate(&config("global", "stale"))
        .unwrap();
    let replacement = runtime
        .compile_candidate(&config("direct", "replacement"))
        .unwrap();
    drop(runtime.try_commit(&original, replacement.clone()).unwrap());
    assert!(matches!(
        runtime.try_commit(&replacement, original.clone()),
        Err(GenerationCommitError::AlreadyPublished)
    ));
    assert!(matches!(
        runtime.try_commit(&original, late),
        Err(GenerationCommitError::Stale)
    ));
    assert!(Arc::ptr_eq(&runtime.pin().unwrap(), &replacement));
}

#[test]
fn concurrent_publishers_with_one_expected_value_have_exactly_one_commit() {
    let runtime = RuntimeGenerations::from_config(&config("rule", "initial")).unwrap();
    let expected = runtime.pin().unwrap();
    let first = runtime
        .compile_candidate(&config("direct", "first"))
        .unwrap();
    let second = runtime
        .compile_candidate(&config("global", "second"))
        .unwrap();
    let start = std::sync::Barrier::new(3);
    let activations = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let one = scope.spawn(|| {
            start.wait();
            runtime.try_commit_with(&expected, first, |_| {
                activations.fetch_add(1, Ordering::Relaxed);
                Ok(())
            })
        });
        let two = scope.spawn(|| {
            start.wait();
            runtime.try_commit_with(&expected, second, |_| {
                activations.fetch_add(1, Ordering::Relaxed);
                Ok(())
            })
        });
        start.wait();
        let results = [one.join().unwrap(), two.join().unwrap()];
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(activations.load(Ordering::Relaxed), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(GenerationCommitError::Stale)))
                .count(),
            1
        );
    });
}

#[test]
fn failed_preparation_and_debug_output_do_not_expose_credentials_or_change_current_state() {
    let runtime =
        RuntimeGenerations::from_config(&config("rule", "sensitive-fixture-secret")).unwrap();
    let before = runtime.pin().unwrap();
    let mut bad = config("direct", "not-published");
    bad.authentication = vec!["sensitive-malformed-auth".into()];
    let error = runtime.compile_candidate(&bad).unwrap_err();
    let diagnostic = format!("{before:?} {error:?} {error}");
    assert!(!diagnostic.contains("sensitive-fixture-secret"));
    assert!(!diagnostic.contains("sensitive-malformed-auth"));
    assert!(Arc::ptr_eq(&runtime.pin().unwrap(), &before));
    assert!(before
        .authenticator()
        .authenticate("fixture", "sensitive-fixture-secret"));
}

#[test]
fn concurrent_readers_never_pair_authentication_with_another_published_configuration() {
    let runtime = RuntimeGenerations::from_config(&config("rule", "rule-password")).unwrap();
    std::thread::scope(|scope| {
        for _ in 0..2 {
            let runtime = runtime.clone();
            scope.spawn(move || {
                for _ in 0..2000 {
                    let current = runtime.pin().unwrap();
                    match current.snapshot().mode() {
                        RoutingMode::Rule => assert!(current
                            .authenticator()
                            .authenticate("fixture", "rule-password")),
                        RoutingMode::Direct => assert!(current
                            .authenticator()
                            .authenticate("fixture", "direct-password")),
                        _ => panic!("unexpected mode"),
                    }
                }
            });
        }
        for index in 0..100 {
            let old = runtime.pin().unwrap();
            let (mode, password) = if index % 2 == 0 {
                ("direct", "direct-password")
            } else {
                ("rule", "rule-password")
            };
            let candidate = runtime.compile_candidate(&config(mode, password)).unwrap();
            drop(runtime.try_commit(&old, candidate).unwrap());
        }
    });
}

#[test]
fn pinned_views_survive_candidate_listener_and_budget_changes() {
    let mut first = config("rule", "old");
    first.general.mixed_port = Some(12345);
    first.runtime.tcp_max_connections = 2;
    first.log.log_level = Some("silent".into());
    let runtime = RuntimeGenerations::from_config(&first).unwrap();
    let old = runtime.pin().unwrap();
    first.general.mixed_port = Some(12346);
    first.runtime.tcp_max_connections = 3;
    first.log.log_level = Some("debug".into());
    let candidate = runtime.compile_candidate(&first).unwrap();
    drop(runtime.try_commit(&old, candidate.clone()).unwrap());
    assert_eq!(old.general().mixed_port, Some(12345));
    assert_eq!(old.runtime_options().tcp_max_connections, 2);
    assert_eq!(old.log_config().log_level.as_deref(), Some("silent"));
    assert_eq!(candidate.general().mixed_port, Some(12346));
    assert_eq!(candidate.runtime_options().tcp_max_connections, 3);
    assert_eq!(candidate.log_config().log_level.as_deref(), Some("debug"));
}

#[test]
fn publication_moves_the_write_epoch_only_after_a_successful_generation_commit() {
    let runtime = RuntimeGenerations::from_config(&config("rule", "old")).unwrap();
    let old = runtime.pin().unwrap();
    let first = runtime
        .compile_candidate(&config("direct", "first"))
        .unwrap();
    let stale = runtime
        .compile_candidate(&config("global", "stale"))
        .unwrap();
    assert!(old.snapshot().resource_epoch().is_current().unwrap());
    assert!(!first.snapshot().resource_epoch().is_current().unwrap());
    drop(runtime.try_commit(&old, first.clone()).unwrap());
    assert!(!old.snapshot().resource_epoch().is_current().unwrap());
    assert!(first.snapshot().resource_epoch().is_current().unwrap());
    assert!(matches!(
        runtime.try_commit(&old, stale.clone()),
        Err(GenerationCommitError::Stale)
    ));
    assert!(!stale.snapshot().resource_epoch().is_current().unwrap());
    assert_eq!(
        old.snapshot()
            .resource_epoch()
            .with_current(|| Ok(()))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::Interrupted
    );
    assert!(first
        .snapshot()
        .resource_epoch()
        .with_current(|| Ok(()))
        .is_ok());
}

#[test]
fn a_blocked_persistent_writer_does_not_block_generation_readers() {
    use std::sync::mpsc;
    use std::time::Duration;
    let runtime = RuntimeGenerations::from_config(&config("rule", "old")).unwrap();
    let expected = runtime.pin().unwrap();
    let candidate = runtime.compile_candidate(&config("direct", "new")).unwrap();
    let (entered, inside) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let (pinned, observed_pin) = mpsc::channel();
    let (published, observed_commit) = mpsc::channel();
    std::thread::scope(|scope| {
        let epoch = expected.snapshot().resource_epoch().clone();
        scope.spawn(move || {
            epoch
                .with_current(|| {
                    entered.send(()).unwrap();
                    released.recv_timeout(Duration::from_secs(3)).unwrap();
                    Ok(())
                })
                .unwrap()
        });
        inside.recv_timeout(Duration::from_secs(3)).unwrap();
        let reader = runtime.clone();
        scope.spawn(move || pinned.send(reader.pin().unwrap()).unwrap());
        let current = observed_pin.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(Arc::ptr_eq(&current, &expected));
        let writer = runtime.clone();
        let old = expected.clone();
        let next = candidate.clone();
        scope.spawn(move || {
            let result = writer.try_commit(&old, next);
            published.send(result.is_ok()).unwrap();
        });
        assert!(observed_commit
            .recv_timeout(Duration::from_millis(30))
            .is_err());
        release.send(()).unwrap();
        assert!(observed_commit
            .recv_timeout(Duration::from_secs(3))
            .unwrap());
    });
    assert!(Arc::ptr_eq(&runtime.pin().unwrap(), &candidate));
}

#[tokio::test]
async fn dns_initialization_automatically_defers_candidate_cache_writes() {
    struct Directory(std::path::PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "mihomo-generation-dns-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir(&path).unwrap();
    let directory = Directory(path);
    let config = parse_config_str("profile: {store-fake-ip: true}\ndns: {enable: true, use-hosts: false, use-system-hosts: false, enhanced-mode: fake-ip, fake-ip-range: 198.18.0.0/24, nameserver: [127.0.0.1:9]}\nrules: ['MATCH,DIRECT']").unwrap();
    let runtime = RuntimeGenerations::from_config(&config).unwrap();
    let old = runtime.pin().unwrap();
    old.snapshot()
        .initialize_dns_with_router(&directory.0)
        .unwrap();
    let old_dns = old.snapshot().dns_runtime().unwrap().unwrap();
    let retained = old_dns.pool().unwrap().allocate("retained.test").unwrap();
    old_dns.flush_final().await.unwrap();
    let cache = directory.0.join("fake-ip-cache");
    let bytes = std::fs::read(&cache).unwrap();
    let candidate = runtime.compile_candidate(&config).unwrap();
    candidate
        .snapshot()
        .initialize_dns_with_router(&directory.0)
        .unwrap();
    let next_dns = candidate.snapshot().dns_runtime().unwrap().unwrap();
    assert_eq!(
        next_dns.pool().unwrap().reverse(retained.into()).as_deref(),
        Some("retained.test")
    );
    let new_address = next_dns.pool().unwrap().allocate("candidate.test").unwrap();
    assert_eq!(
        next_dns.flush_final().await.unwrap_err().kind(),
        std::io::ErrorKind::Interrupted
    );
    assert_eq!(std::fs::read(&cache).unwrap(), bytes);
    drop(runtime.try_commit(&old, candidate.clone()).unwrap());
    next_dns.flush_final().await.unwrap();
    let current = std::fs::read(&cache).unwrap();
    old_dns.pool().unwrap().allocate("late-old.test").unwrap();
    assert_eq!(
        old_dns.flush_final().await.unwrap_err().kind(),
        std::io::ErrorKind::Interrupted
    );
    assert_eq!(std::fs::read(&cache).unwrap(), current);
    let persisted =
        mihomo_dns::FakeIpPool::load(config.dns.fake_ip_network().unwrap(), &cache).unwrap();
    assert_eq!(
        persisted.reverse(new_address.into()).as_deref(),
        Some("candidate.test")
    );
    old.snapshot().shutdown_resolver().await;
    candidate.snapshot().shutdown_resolver().await;
}

struct SelectedDirectory(std::path::PathBuf);
impl SelectedDirectory {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-generation-selected-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn cache(&self) -> std::path::PathBuf {
        self.0.join("selected-cache")
    }
}
impl Drop for SelectedDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn selected_config(mode: &str, password: &str) -> Config {
    parse_config_str(&format!(
        "mode: {mode}\nauthentication: ['fixture:{password}']\nprofile: {{store-selected: true}}\nproxy-groups: [{{name: chosen, type: select, proxies: [DIRECT, REJECT]}}]"
    )).unwrap()
}

#[test]
fn activation_failure_keeps_current_files_authentication_and_reopens_live_choices() {
    use crate::SelectionError;
    use std::sync::mpsc;
    use std::time::Duration;
    let directory = SelectedDirectory::new();
    let runtime = RuntimeGenerations::from_config(&selected_config("rule", "original")).unwrap();
    let old = runtime.pin().unwrap();
    old.snapshot().initialize_selected(&directory.0).unwrap();
    old.snapshot().try_select_group("chosen", "REJECT").unwrap();
    let before = std::fs::read(directory.cache()).unwrap();
    let candidate = runtime
        .compile_candidate(&selected_config("direct", "replacement"))
        .unwrap();
    candidate
        .snapshot()
        .initialize_selected_from(old.snapshot(), &directory.0)
        .unwrap();
    let (entered, inside) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let (observed, observations) = mpsc::channel();
    std::thread::scope(|scope| {
        let publisher = runtime.clone();
        let expected = old.clone();
        let next = candidate.clone();
        let commit = scope.spawn(move || {
            publisher.try_commit_with(&expected, next, |selected| {
                assert!(selected.is_some());
                entered.send(()).unwrap();
                released.recv_timeout(Duration::from_secs(3)).unwrap();
                Err(GenerationCommitError::ActivationFailed)
            })
        });
        inside.recv_timeout(Duration::from_secs(3)).unwrap();
        scope.spawn(|| {
            let pinned = runtime.pin().unwrap();
            let selection = pinned.snapshot().try_select_group("chosen", "DIRECT");
            observed
                .send((Arc::ptr_eq(&pinned, &old), selection))
                .unwrap();
        });
        assert_eq!(
            observations.recv_timeout(Duration::from_secs(1)).unwrap(),
            (true, Err(SelectionError::Unavailable))
        );
        release.send(()).unwrap();
        assert!(matches!(
            commit.join().unwrap(),
            Err(GenerationCommitError::ActivationFailed)
        ));
    });
    assert!(Arc::ptr_eq(&runtime.pin().unwrap(), &old));
    assert!(old.snapshot().resource_epoch().is_current().unwrap());
    assert!(!candidate.snapshot().resource_epoch().is_current().unwrap());
    assert!(candidate.snapshot().resource_epoch().is_unpublished());
    assert_eq!(std::fs::read(directory.cache()).unwrap(), before);
    assert_eq!(
        old.snapshot().proxy_info("chosen").unwrap().now,
        Some("REJECT")
    );
    assert_eq!(old.snapshot().mode(), RoutingMode::Rule);
    assert!(old.authenticator().authenticate("fixture", "original"));
    assert!(!old.authenticator().authenticate("fixture", "replacement"));
    old.snapshot().try_select_group("chosen", "DIRECT").unwrap();
    old.snapshot().try_select_group("chosen", "REJECT").unwrap();
    drop(runtime.try_commit(&old, candidate.clone()).unwrap());
    assert!(Arc::ptr_eq(&runtime.pin().unwrap(), &candidate));
    let restored = RuntimeSnapshot::from_config(&selected_config("direct", "replacement")).unwrap();
    restored.initialize_selected(&directory.0).unwrap();
    assert_eq!(restored.proxy_info("chosen").unwrap().now, Some("REJECT"));
}

#[test]
fn successful_activation_publishes_the_final_live_choice_and_exact_selected_image() {
    use crate::SelectionError;
    let directory = SelectedDirectory::new();
    let runtime = RuntimeGenerations::from_config(&selected_config("rule", "old")).unwrap();
    let old = runtime.pin().unwrap();
    old.snapshot().initialize_selected(&directory.0).unwrap();
    let candidate = runtime
        .compile_candidate(&selected_config("direct", "new"))
        .unwrap();
    candidate
        .snapshot()
        .initialize_selected_from(old.snapshot(), &directory.0)
        .unwrap();
    old.snapshot().try_select_group("chosen", "REJECT").unwrap();
    let mut image = Vec::new();
    let retired = runtime
        .try_commit_with(&old, candidate.clone(), |selected| {
            let selected = selected.unwrap();
            assert_eq!(selected.path(), directory.cache());
            assert!(selected.bytes().len() <= 512 * 1024);
            assert!(Arc::ptr_eq(&runtime.pin().unwrap(), &old));
            assert!(old.snapshot().resource_epoch().is_current().unwrap());
            assert!(!candidate.snapshot().resource_epoch().is_current().unwrap());
            assert_eq!(
                candidate.snapshot().proxy_info("chosen").unwrap().now,
                Some("REJECT")
            );
            image = selected.bytes().to_vec();
            selected
                .persist()
                .map_err(|_| GenerationCommitError::ActivationFailed)
        })
        .unwrap();
    assert!(Arc::ptr_eq(&retired, &old));
    assert!(Arc::ptr_eq(&runtime.pin().unwrap(), &candidate));
    assert_eq!(std::fs::read(directory.cache()).unwrap(), image);
    assert_eq!(
        candidate.snapshot().proxy_info("chosen").unwrap().now,
        Some("REJECT")
    );
    assert!(!candidate.snapshot().selected_dirty());
    assert_eq!(
        old.snapshot().try_select_group("chosen", "DIRECT"),
        Err(SelectionError::Unavailable)
    );
    let restored = RuntimeSnapshot::from_config(&selected_config("direct", "new")).unwrap();
    restored.initialize_selected(&directory.0).unwrap();
    assert_eq!(restored.proxy_info("chosen").unwrap().now, Some("REJECT"));
    assert_eq!(candidate.snapshot().mode(), RoutingMode::Direct);
    assert!(candidate.authenticator().authenticate("fixture", "new"));
    assert!(!candidate.authenticator().authenticate("fixture", "old"));
}

#[test]
fn failed_cache_recovery_keeps_old_reads_but_blocks_choices_writers_and_further_publication() {
    use crate::SelectionError;
    let directory = SelectedDirectory::new();
    let runtime = RuntimeGenerations::from_config(&selected_config("rule", "old")).unwrap();
    let old = runtime.pin().unwrap();
    old.snapshot().initialize_selected(&directory.0).unwrap();
    old.snapshot().try_select_group("chosen", "REJECT").unwrap();
    let before = std::fs::read(directory.cache()).unwrap();
    let candidate = runtime
        .compile_candidate(&selected_config("direct", "new"))
        .unwrap();
    candidate
        .snapshot()
        .initialize_selected_from(old.snapshot(), &directory.0)
        .unwrap();
    assert!(matches!(
        runtime.try_commit_with(&old, candidate.clone(), |selected| {
            assert!(selected.is_some());
            Err(GenerationCommitError::RecoveryRequired)
        }),
        Err(GenerationCommitError::RecoveryRequired)
    ));
    assert!(Arc::ptr_eq(&runtime.pin().unwrap(), &old));
    assert_eq!(old.snapshot().mode(), RoutingMode::Rule);
    assert!(old.authenticator().authenticate("fixture", "old"));
    assert_eq!(
        old.snapshot().proxy_info("chosen").unwrap().now,
        Some("REJECT")
    );
    assert!(old.snapshot().resource_epoch().is_current().is_err());
    assert!(candidate.snapshot().resource_epoch().is_current().is_err());
    assert!(candidate.snapshot().resource_epoch().is_unpublished());
    assert_eq!(
        old.snapshot().try_select_group("chosen", "DIRECT"),
        Err(SelectionError::Unavailable)
    );
    assert!(old.snapshot().flush_selected().is_err());
    assert!(candidate.snapshot().flush_selected().is_err());
    assert!(old.snapshot().initialize_selected(&directory.0).is_err());
    assert!(old
        .snapshot()
        .resource_epoch()
        .with_current(|| -> io::Result<()> { panic!("blocked writer ran") })
        .is_err());
    assert!(matches!(
        runtime.try_commit_with(&old, candidate.clone(), |_| panic!(
            "blocked activation ran"
        )),
        Err(GenerationCommitError::Unavailable)
    ));
    let later = runtime
        .compile_candidate(&selected_config("global", "later"))
        .unwrap();
    assert!(matches!(
        runtime.try_commit_with(&old, later, |_| panic!("later activation ran")),
        Err(GenerationCommitError::Unavailable)
    ));
    assert!(Arc::ptr_eq(&runtime.pin().unwrap(), &old));
    assert_eq!(std::fs::read(directory.cache()).unwrap(), before);
    assert!(old.snapshot().selected_dirty());
}
