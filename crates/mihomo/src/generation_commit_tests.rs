use super::*;

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use hickory_resolver::proto::op::{Message, Query};
use hickory_resolver::proto::rr::{Name, RecordType};
use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::parse_config_str;
use mihomo_core::{RuntimeGeneration, RuntimeGenerations, SelectionError};
use mihomo_rule_provider::Catalog;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(8);
const INVALID: &[u8] = &[0xff, 0xfe];

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        Self(
            nix::unistd::mkdtemp(&std::env::temp_dir().join("mihomo-generation-commit-XXXXXX"))
                .unwrap(),
        )
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn config(providers: &str) -> Config {
    parse_config_str(&format!(
        "external-controller: '127.0.0.1:0'\nprofile: {{store-selected: true}}\ndns: {{enable: true, enhanced-mode: fake-ip, nameserver: ['127.0.0.1:9'], use-hosts: false, use-system-hosts: false}}\nproxy-groups: [{{name: chosen, type: select, proxies: [DIRECT, REJECT]}}]\n{providers}"
    ))
    .unwrap()
}

fn inline_config() -> Config {
    config(
        "rule-providers:\n  one: {type: inline, behavior: domain, payload: [old-one.test]}\n  two: {type: inline, behavior: domain, payload: [old-two.test]}\nrules: ['RULE-SET,one,REJECT', 'RULE-SET,two,REJECT', 'MATCH,DIRECT']",
    )
}

fn downloaded_config(address: SocketAddr) -> Config {
    let mut config = config(&format!(
        "rule-providers:\n  one: {{type: http, behavior: domain, format: text, proxy: chosen, path: one.txt, url: 'http://{address}/one', interval: 0}}\n  two: {{type: http, behavior: domain, format: text, proxy: chosen, path: two.txt, url: 'http://{address}/two', interval: 0}}\nrules: ['RULE-SET,one,REJECT', 'RULE-SET,two,REJECT', 'MATCH,DIRECT']"
    ));
    // Preparation must inherit the predecessor's live DIRECT choice, even
    // though both this new default and the on-disk desired choice are REJECT.
    config.proxy_groups[0].proxies = vec!["REJECT".into(), "DIRECT".into()];
    config
}

fn selected(snapshot: &RuntimeSnapshot) -> String {
    snapshot.proxy_info("chosen").unwrap().now.unwrap().into()
}

fn flow(host: &str) -> FlowMetadata {
    FlowMetadata::new(Network::Tcp, Destination::Domain(host.into()), 443)
}

fn matches(catalog: &Catalog, index: usize, host: &str) -> bool {
    catalog
        .version(index)
        .unwrap()
        .data()
        .matches(&flow(host), None)
}

struct Origin {
    address: SocketAddr,
    jobs: JoinSet<()>,
}

impl Origin {
    async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut jobs = JoinSet::new();
        jobs.spawn(async move {
            for expected in ["/one", "/two"] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    assert!(head.len() < 8192);
                    let mut byte = [0];
                    socket.read_exact(&mut byte).await.unwrap();
                    head.push(byte[0]);
                }
                let head = std::str::from_utf8(&head).unwrap();
                assert_eq!(head.split_whitespace().nth(1), Some(expected));
                let body: &[u8] = if expected == "/one" {
                    b"new-one.test\n"
                } else {
                    b"new-two.test\n"
                };
                socket
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                socket.write_all(body).await.unwrap();
            }
        });
        Self { address, jobs }
    }

    async fn finish(mut self) {
        while let Some(result) = self.jobs.join_next().await {
            result.unwrap();
        }
    }
}

struct Fixture {
    directory: Directory,
    generations: RuntimeGenerations,
    previous: Arc<RuntimeGeneration>,
    candidate: Arc<RuntimeGeneration>,
    resources: Option<GenerationResources>,
    old_catalog: Arc<Catalog>,
    selected_bytes: Vec<u8>,
}

impl Fixture {
    async fn new() -> Self {
        let directory = Directory::new();
        let initial = inline_config();
        let generations = RuntimeGenerations::from_config(&initial).unwrap();
        let previous = generations.pin().unwrap();
        let resources =
            GenerationResources::prepare(&initial, &directory.0, previous.snapshot().clone(), None)
                .await
                .unwrap();
        resources.initialize_selected(&directory.0).unwrap();
        previous
            .snapshot()
            .try_select_group("chosen", "REJECT")
            .unwrap();
        previous.snapshot().flush_selected().unwrap();
        previous
            .snapshot()
            .try_select_group("chosen", "DIRECT")
            .unwrap();
        let selected_bytes = fs::read(directory.0.join("selected-cache")).unwrap();
        let old_catalog = previous.snapshot().rule_provider_reader().pin();
        drop(resources);
        fs::write(directory.0.join("one.txt"), INVALID).unwrap();
        fs::write(directory.0.join("two.txt"), INVALID).unwrap();

        let origin = Origin::new().await;
        let next = downloaded_config(origin.address);
        let candidate = generations.compile_candidate(&next).unwrap();
        let resources = GenerationResources::prepare(
            &next,
            &directory.0,
            candidate.snapshot().clone(),
            Some(previous.snapshot()),
        )
        .await
        .unwrap();
        // Repeated selected initialization must not discard live inheritance.
        resources.initialize_selected(&directory.0).unwrap();
        assert_eq!(selected(candidate.snapshot()), "DIRECT");
        assert_eq!(fs::read(directory.0.join("one.txt")).unwrap(), INVALID);
        assert_eq!(fs::read(directory.0.join("two.txt")).unwrap(), INVALID);
        assert_eq!(
            fs::read(directory.0.join("selected-cache")).unwrap(),
            selected_bytes
        );
        origin.finish().await;
        Self {
            directory,
            generations,
            previous,
            candidate,
            resources: Some(resources),
            old_catalog,
            selected_bytes,
        }
    }

    fn commit(&self) -> GenerationCommit {
        GenerationCommit {
            generations: self.generations.clone(),
            previous: self.previous.clone(),
            candidate: self.candidate.clone(),
        }
    }

    fn assert_files_unchanged(&self) {
        assert_eq!(fs::read(self.directory.0.join("one.txt")).unwrap(), INVALID);
        assert_eq!(fs::read(self.directory.0.join("two.txt")).unwrap(), INVALID);
        assert_eq!(
            fs::read(self.directory.0.join("selected-cache")).unwrap(),
            self.selected_bytes
        );
    }
}

async fn assert_candidate_closed(snapshot: &RuntimeSnapshot) {
    let mut query = Message::query();
    query.add_query(Query::query(
        Name::from_ascii("closed-candidate.test.").unwrap(),
        RecordType::A,
    ));
    assert_eq!(
        snapshot
            .dns_runtime()
            .unwrap()
            .unwrap()
            .answer(query)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );
    assert_eq!(
        snapshot
            .update_rule_provider("one")
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );
}

#[tokio::test]
async fn commit_installs_two_downloads_and_final_selected_without_replacing_old_catalog_pins() {
    timeout(WAIT, async {
        let mut fixture = Fixture::new().await;
        let old = fixture.previous.clone();
        let commit = fixture.commit();
        let running = fixture
            .resources
            .take()
            .unwrap()
            .start_impl(
                Some(commit),
                Some(Box::new(move || {
                    // A PUT accepted after preparation must be inherited again at the
                    // final fence, rather than lost behind the candidate's old choice.
                    old.snapshot().try_select_group("chosen", "REJECT").unwrap();
                })),
            )
            .await
            .unwrap();
        assert!(Arc::ptr_eq(
            &fixture.generations.pin().unwrap(),
            &fixture.candidate
        ));
        assert_eq!(selected(fixture.candidate.snapshot()), "REJECT");
        assert_eq!(
            fixture
                .previous
                .snapshot()
                .try_select_group("chosen", "DIRECT"),
            Err(SelectionError::Unavailable)
        );
        assert_eq!(
            fs::read(fixture.directory.0.join("one.txt")).unwrap(),
            b"new-one.test\n"
        );
        assert_eq!(
            fs::read(fixture.directory.0.join("two.txt")).unwrap(),
            b"new-two.test\n"
        );
        let new_catalog = fixture.candidate.snapshot().rule_provider_reader().pin();
        assert!(!Arc::ptr_eq(&fixture.old_catalog, &new_catalog));
        for (index, old_name, new_name) in [
            (0, "old-one.test", "new-one.test"),
            (1, "old-two.test", "new-two.test"),
        ] {
            assert!(matches(&fixture.old_catalog, index, old_name));
            assert!(!matches(&fixture.old_catalog, index, new_name));
            assert!(matches(&new_catalog, index, new_name));
            assert!(!matches(&new_catalog, index, old_name));
        }
        let restored = RuntimeSnapshot::from_config(&inline_config()).unwrap();
        restored.initialize_selected(&fixture.directory.0).unwrap();
        assert_eq!(selected(&restored), "REJECT");
        running.finish().await.unwrap();
        fixture.previous.snapshot().shutdown_resolver().await;
        assert!(fs::read_dir(&fixture.directory.0)
            .unwrap()
            .all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".mihomo-provider-")));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn commit_later_rename_failure_restores_all_caches_and_does_not_start_candidate_owners() {
    for failed_index in 0..3 {
        timeout(WAIT, async {
            let mut fixture = Fixture::new().await;
            let commit = fixture.commit();
            assert!(fixture
                .resources
                .take()
                .unwrap()
                .start_impl(
                    Some(commit),
                    Some(Box::new(move || {
                        crate::provider_store::fail_activation(Some(failed_index), false, false);
                    }))
                )
                .await
                .is_err());
            assert!(Arc::ptr_eq(
                &fixture.generations.pin().unwrap(),
                &fixture.previous
            ));
            fixture.assert_files_unchanged();
            assert_eq!(selected(fixture.previous.snapshot()), "DIRECT");
            fixture
                .previous
                .snapshot()
                .resource_epoch()
                .with_current(|| Ok(()))
                .unwrap();
            fixture
                .previous
                .snapshot()
                .try_select_group("chosen", "REJECT")
                .unwrap();
            assert_candidate_closed(fixture.candidate.snapshot()).await;
            fixture.previous.snapshot().shutdown_resolver().await;
            assert!(fs::read_dir(&fixture.directory.0)
                .unwrap()
                .all(|entry| !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".mihomo-provider-")));
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn commit_rollback_failure_blocks_old_writers_and_future_publication_and_retains_journal() {
    timeout(WAIT, async {
        let mut fixture = Fixture::new().await;
        let commit = fixture.commit();
        assert!(fixture
            .resources
            .take()
            .unwrap()
            .start_impl(
                Some(commit),
                Some(Box::new(|| {
                    crate::provider_store::fail_activation(Some(1), true, false);
                }))
            )
            .await
            .is_err());
        assert!(Arc::ptr_eq(
            &fixture.generations.pin().unwrap(),
            &fixture.previous
        ));
        assert!(fixture
            .previous
            .snapshot()
            .resource_epoch()
            .with_current::<()>(|| panic!("blocked writer ran"))
            .is_err());
        assert_eq!(
            fixture
                .previous
                .snapshot()
                .try_select_group("chosen", "REJECT"),
            Err(SelectionError::Unavailable)
        );
        let later = fixture
            .generations
            .compile_candidate(&inline_config())
            .unwrap();
        assert!(fixture
            .generations
            .try_commit(&fixture.previous, later)
            .is_err());
        assert!(fs::read_dir(&fixture.directory.0)
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| entry.path().is_dir() && entry.path().join("journal").is_file()));
        assert_candidate_closed(fixture.candidate.snapshot()).await;
        fixture.previous.snapshot().shutdown_resolver().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stale_commit_does_not_activate_downloads_or_overwrite_selected_cache() {
    timeout(WAIT, async {
        let mut fixture = Fixture::new().await;
        let latest = fixture
            .generations
            .compile_candidate(&inline_config())
            .unwrap();
        fixture
            .generations
            .try_commit(&fixture.previous, latest.clone())
            .unwrap();
        let commit = fixture.commit();
        assert!(fixture
            .resources
            .take()
            .unwrap()
            .start(Some(commit))
            .await
            .is_err());
        assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &latest));
        fixture.assert_files_unchanged();
        assert_candidate_closed(fixture.candidate.snapshot()).await;
        fixture.previous.snapshot().shutdown_resolver().await;
        latest.snapshot().shutdown_resolver().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn commit_accepts_a_symlinked_configuration_root_with_and_without_providers() {
    for providers in [false, true] {
        timeout(WAIT, async {
            let directory = Directory::new();
            let real = directory.0.join("real");
            let alias = directory.0.join("alias");
            fs::create_dir(&real).unwrap();
            std::os::unix::fs::symlink(&real, &alias).unwrap();
            let config = if providers {
                inline_config()
            } else {
                config("rules: ['MATCH,DIRECT']")
            };
            let generations = RuntimeGenerations::from_config(&config).unwrap();
            let previous = generations.pin().unwrap();
            let initial =
                GenerationResources::prepare(&config, &alias, previous.snapshot().clone(), None)
                    .await
                    .unwrap();
            initial.initialize_selected(&alias).unwrap();
            drop(initial);
            previous
                .snapshot()
                .try_select_group("chosen", "REJECT")
                .unwrap();
            let candidate = generations.compile_candidate(&config).unwrap();
            let resources = GenerationResources::prepare(
                &config,
                &alias,
                candidate.snapshot().clone(),
                Some(previous.snapshot()),
            )
            .await
            .unwrap();
            let running = resources
                .start(Some(GenerationCommit {
                    generations: generations.clone(),
                    previous: previous.clone(),
                    candidate: candidate.clone(),
                }))
                .await
                .unwrap();
            assert!(Arc::ptr_eq(&generations.pin().unwrap(), &candidate));
            assert_eq!(selected(candidate.snapshot()), "REJECT");
            assert!(real.join("selected-cache").is_file());
            let restored = RuntimeSnapshot::from_config(&config).unwrap();
            restored.initialize_selected(&alias).unwrap();
            assert_eq!(selected(&restored), "REJECT");
            running.finish().await.unwrap();
            previous.snapshot().shutdown_resolver().await;
        })
        .await
        .unwrap();
    }
}
