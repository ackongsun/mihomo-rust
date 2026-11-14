//! Shared listener-plan contracts at the startup and reload boundaries.

use std::{fs, io, path::Path, path::PathBuf, time::Duration};

use mihomo_config::{parse_config_str, Config};
use tokio::{net::TcpListener, time::timeout};

use crate::{ProxyServer, ReloadError};

const WAIT: Duration = Duration::from_secs(5);

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        Self(
            nix::unistd::mkdtemp(&std::env::temp_dir().join("mihomo-listener-plan-XXXXXX"))
                .unwrap(),
        )
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn config() -> Config {
    parse_config_str(
        "profile: {store-selected: false, store-fake-ip: false}\nrules: ['MATCH,DIRECT']",
    )
    .unwrap()
}

fn set_port(config: &mut Config, role: usize, port: Option<u16>) {
    match role {
        0 => config.general.mixed_port = port,
        1 => config.general.port = port,
        2 => config.general.socks_port = port,
        _ => panic!("unknown synthetic listener role"),
    }
}

fn assert_duplicate(error: anyhow::Error) {
    let cause = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<io::Error>())
        .expect("listener-plan error retains its IO classification");
    assert_eq!(cause.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(cause.to_string(), "duplicate TCP listener address");
}

fn policy(current: &Config, candidate: &Config, rebind: bool) -> Result<(), ReloadError> {
    crate::reload_policy::validate_bindings(
        current,
        candidate,
        Path::new("/synthetic/listener-plan"),
        rebind,
        false,
        None,
        false,
    )
}

#[test]
fn listener_plan_validation_rejects_each_pair_of_duplicate_conventional_roles() {
    for (first, second) in [(0, 1), (0, 2), (1, 2)] {
        let mut candidate = config();
        set_port(&mut candidate, first, Some(17890));
        set_port(&mut candidate, second, Some(17890));
        // The app plan owns this cross-role check, not YAML deserialization.
        candidate.validate().unwrap();
        assert_duplicate(ProxyServer::validate(&candidate).unwrap_err());
    }
}

#[test]
fn listener_plan_zero_and_absent_ports_remain_disabled_in_every_role() {
    let current = config();
    for bits in 0..8 {
        let mut candidate = current.clone();
        for role in 0..3 {
            set_port(&mut candidate, role, (bits & (1 << role) != 0).then_some(0));
        }
        ProxyServer::validate(&candidate).unwrap();
        assert_eq!(policy(&current, &candidate, false), Ok(()));
        assert_eq!(policy(&candidate, &current, false), Ok(()));
    }
}

#[tokio::test]
async fn listener_plan_validation_does_not_bind_but_real_occupied_bind_retains_addr_in_use() {
    timeout(WAIT, async {
        let directory = Directory::new();
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = occupied.local_addr().unwrap();
        let mut candidate = config();
        candidate.general.mixed_port = Some(address.port());
        ProxyServer::validate(&candidate).unwrap();
        let error = ProxyServer::bind_in_dir(&candidate, &directory.0)
            .await
            .err()
            .unwrap();
        assert!(error.chain().any(|cause| {
            cause
                .downcast_ref::<io::Error>()
                .is_some_and(|cause| cause.kind() == io::ErrorKind::AddrInUse)
        }));
        assert_eq!(occupied.local_addr().unwrap(), address);
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn listener_plan_duplicate_bind_fails_before_required_provider_resource_io() {
    timeout(WAIT, async {
        let directory = Directory::new();
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = occupied.local_addr().unwrap().port();
        for (first, second) in [(0, 1), (0, 2), (1, 2)] {
            let mut candidate = parse_config_str(
                "profile: {store-selected: false, store-fake-ip: false}\nrule-providers: {p: {type: file, behavior: domain, format: text, path: missing-provider.txt}}\nrules: ['RULE-SET,p,REJECT', 'MATCH,DIRECT']",
            )
            .unwrap();
            set_port(&mut candidate, first, Some(port));
            set_port(&mut candidate, second, Some(port));
            candidate.validate().unwrap();
            let error = ProxyServer::bind_in_dir(&candidate, &directory.0)
                .await
                .err()
                .unwrap();
            assert_duplicate(error);
            assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 0);
        }
        assert_eq!(occupied.local_addr().unwrap().port(), port);
    })
    .await
    .unwrap();
}

#[test]
fn listener_plan_reload_rejects_duplicate_candidates_as_invalid_configuration() {
    let current = config();
    for (first, second) in [(0, 1), (0, 2), (1, 2)] {
        let mut candidate = current.clone();
        set_port(&mut candidate, first, Some(17890));
        set_port(&mut candidate, second, Some(17890));
        for rebind in [false, true] {
            assert_eq!(
                policy(&current, &candidate, rebind),
                Err(ReloadError::InvalidConfig)
            );
        }
    }
}

#[test]
fn listener_plan_effective_address_equality_does_not_relax_fixed_or_transparent_guards() {
    for enabled in [false, true] {
        let mut current = config();
        current.general.mixed_port = enabled.then_some(17890);
        let mut candidate = current.clone();
        // LAN=false keeps both effective bind addresses at 127.0.0.1.
        candidate.general.bind_address = "127.0.0.2".into();
        assert_eq!(
            policy(&current, &candidate, false),
            Err(ReloadError::RequiresRestart)
        );
        assert_eq!(policy(&current, &candidate, true), Ok(()));
        for redir in [false, true] {
            let mut guarded = current.clone();
            if redir {
                guarded.general.redir_port = Some(17891);
            } else {
                guarded.general.tproxy_port = Some(17891);
            }
            let mut changed = guarded.clone();
            changed.general.bind_address = "127.0.0.2".into();
            assert_eq!(
                policy(&guarded, &changed, true),
                Err(ReloadError::RequiresRestart)
            );
            assert_eq!(
                policy(&changed, &guarded, true),
                Err(ReloadError::RequiresRestart)
            );
        }
    }
}

#[test]
fn listener_plan_does_not_make_invalid_bind_addresses_inert_for_complete_configurations() {
    for enabled in [false, true] {
        for allow_lan in [false, true] {
            let mut candidate = config();
            candidate.general.mixed_port = enabled.then_some(17890);
            candidate.general.allow_lan = allow_lan;
            candidate.general.bind_address = "private-invalid-bind-sentinel".into();
            let error = candidate.validate().unwrap_err();
            assert_eq!(error.safe_field(), Some("bind-address"));
            assert!(ProxyServer::validate(&candidate).is_err());
            for rendered in [error.to_string(), format!("{error:?}")] {
                assert!(!rendered.contains("private-invalid-bind-sentinel"));
            }
        }
    }
}
