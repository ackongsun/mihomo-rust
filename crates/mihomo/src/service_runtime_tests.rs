use super::*;
use crate::{runtime_failure, service_diagnostics::ServiceKind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::sync::oneshot;

const WAIT: Duration = Duration::from_secs(5);

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-service-exit-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn server(directory: &Directory) -> (ProxyServer, SocketAddr, Arc<mihomo_dns::DnsRuntime>) {
    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = reservation.local_addr().unwrap();
    let config = mihomo_config::parse_config_str(&format!("mixed-port: {}\nallow-lan: false\nprofile: {{store-selected: false, store-fake-ip: false}}\ndns: {{enable: true, nameserver: ['127.0.0.1:9'], use-hosts: false, use-system-hosts: false}}\nrules: ['MATCH,REJECT']", address.port())).unwrap();
    drop(reservation);
    let server = ProxyServer::bind_in_dir(&config, &directory.0)
        .await
        .unwrap();
    let dns = server.snapshot.dns_runtime().unwrap().unwrap().clone();
    (server, address, dns)
}

fn inject<F, Fut>(server: &mut ProxyServer, kind: ServiceKind, start: F)
where
    F: FnOnce(watch::Receiver<bool>) -> Fut + Send + 'static,
    Fut: Future<Output = io::Result<()>> + Send + 'static,
{
    server
        .test_services
        .push((kind, Box::new(move |stop| Box::pin(start(stop)))));
}

async fn assert_cleaned(address: SocketAddr, dns: &mihomo_dns::DnsRuntime) {
    let rebound = TcpListener::bind(address).await.unwrap();
    drop(rebound);
    use hickory_resolver::proto::{
        op::{Message, Query},
        rr::{Name, RecordType},
    };
    let mut request = Message::query();
    request.add_query(Query::query(
        Name::from_ascii("service-cleanup.test").unwrap(),
        RecordType::A,
    ));
    assert_eq!(
        dns.answer(request).await.unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
}

#[tokio::test]
async fn listener_returned_error_and_unexpected_success_keep_distinct_service_identity() {
    tokio::time::timeout(WAIT, async {
        for (service, returns_error, expected_service, expected_exit) in [
            (
                ServiceKind::Controller,
                true,
                "controller",
                "returned-error",
            ),
            (
                ServiceKind::DnsListener,
                false,
                "dns-listener",
                "unexpected-return",
            ),
        ] {
            let directory = Directory::new();
            let (mut server, address, dns) = server(&directory).await;
            inject(&mut server, service, move |_| async move {
                if returns_error {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "private-service-sentinel",
                    ))
                } else {
                    Ok(())
                }
            });
            let error = server.serve(std::future::pending()).await.unwrap_err();
            let failure =
                runtime_failure(&error).expect("service identity must survive serving cleanup");
            assert_eq!(
                (failure.service(), failure.exit()),
                (expected_service, expected_exit)
            );
            assert_eq!(
                error.kind(),
                if returns_error {
                    io::ErrorKind::PermissionDenied
                } else {
                    io::ErrorKind::Other
                }
            );
            assert!(!format!("{error:?} {error}").contains("private-service-sentinel"));
            assert_cleaned(address, &dns).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn listener_panic_keeps_identity_without_copying_the_panic_payload() {
    tokio::time::timeout(WAIT, async {
        let directory = Directory::new();
        let (mut server, address, dns) = server(&directory).await;
        inject(&mut server, ServiceKind::Tun, |_| async {
            panic!("private-panic-sentinel");
            #[allow(unreachable_code)]
            Ok(())
        });
        let error = server.serve(std::future::pending()).await.unwrap_err();
        let failure = runtime_failure(&error).expect("panic must retain the service identity");
        assert_eq!((failure.service(), failure.exit()), ("tun", "panic"));
        assert!(!format!("{error:?} {error}").contains("private-panic-sentinel"));
        assert_cleaned(address, &dns).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn first_service_failure_remains_primary_while_another_service_drains_with_error() {
    tokio::time::timeout(WAIT, async {
        let directory = Directory::new();
        let (mut server, address, dns) = server(&directory).await;
        let drained = Arc::new(AtomicBool::new(false));
        let observed = drained.clone();
        inject(
            &mut server,
            ServiceKind::DnsListener,
            move |mut stopped| async move {
                if !*stopped.borrow() {
                    let _ = stopped.changed().await;
                }
                observed.store(true, Ordering::Release);
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "private-secondary-sentinel",
                ))
            },
        );
        inject(&mut server, ServiceKind::Controller, |_| async {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "private-primary-sentinel",
            ))
        });
        let error = server.serve(std::future::pending()).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(runtime_failure(&error).unwrap().service(), "controller");
        assert!(drained.load(Ordering::Acquire));
        assert_cleaned(address, &dns).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn explicit_shutdown_keeps_normal_service_completion_successful() {
    tokio::time::timeout(WAIT, async {
        let directory = Directory::new();
        let (mut server, address, dns) = server(&directory).await;
        let (ready, waiting) = oneshot::channel();
        inject(
            &mut server,
            ServiceKind::Controller,
            move |mut stopped| async move {
                let _ = ready.send(());
                if !*stopped.borrow() {
                    let _ = stopped.changed().await;
                }
                Ok(())
            },
        );
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(server.serve(async {
            let _ = stopped.await;
        }));
        waiting.await.unwrap();
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
        assert_cleaned(address, &dns).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn empty_managers_stay_active_until_explicit_shutdown() {
    tokio::time::timeout(WAIT, async {
        let directory = Directory::new();
        let config = mihomo_config::parse_config_str(
            "profile: {store-selected: false, store-fake-ip: false}\nrules: ['MATCH,REJECT']",
        )
        .unwrap();
        let mut server = ProxyServer::bind_in_dir(&config, &directory.0)
            .await
            .unwrap();
        assert!(server.local_addrs().unwrap().is_empty());
        assert!(server.dns_addr().unwrap().is_none());
        let (ready, waiting) = oneshot::channel();
        inject(
            &mut server,
            ServiceKind::Controller,
            move |mut stopped| async move {
                let _ = ready.send(());
                if !*stopped.borrow() {
                    let _ = stopped.changed().await;
                }
                Ok(())
            },
        );
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(server.serve(async {
            let _ = stopped.await;
        }));
        waiting.await.unwrap();
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn supervisor_failure_remains_primary_over_listener_drain_failure() {
    tokio::time::timeout(WAIT, async {
        let directory = Directory::new();
        let (mut server, address, dns) = server(&directory).await;
        server.test_background = Some(Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "private-background-primary",
            ))
        }));
        let drained = Arc::new(AtomicBool::new(false));
        let observed = drained.clone();
        inject(
            &mut server,
            ServiceKind::DnsListener,
            move |mut stopped| async move {
                if !*stopped.borrow() {
                    let _ = stopped.changed().await;
                }
                observed.store(true, Ordering::Release);
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "private-listener-secondary",
                ))
            },
        );
        let error = server.serve(std::future::pending()).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(runtime_failure(&error).unwrap().service(), "rule-providers");
        assert!(drained.load(Ordering::Acquire));
        assert_cleaned(address, &dns).await;
    })
    .await
    .unwrap();
}
