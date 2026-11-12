use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use hickory_resolver::proto::{
    op::Message,
    rr::{RData, Record, RecordType},
};
use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::parse_config_str;
use mihomo_outbound::TunnelStream;
use mihomo_rule_provider::{compile_inline, Behavior, Limits};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::RuntimeSnapshot;

const DEADLINE: Duration = Duration::from_secs(5);
const DOMAIN: &str = "resource.bootstrap.test";
const BANNER: &[u8] = b"provider-ready";

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-provider-bootstrap-{}-{}",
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

// Dropping the JoinSet also cancels all server work on assertion failure or timeout.
#[derive(Default)]
struct Servers {
    jobs: JoinSet<()>,
}

impl Servers {
    async fn dns(&mut self) -> (SocketAddr, Arc<AtomicUsize>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let observed = requests.clone();
        self.jobs.spawn(async move {
            let mut bytes = [0; 2048];
            for _ in 0..16 {
                let (length, source) = timeout(DEADLINE, socket.recv_from(&mut bytes))
                    .await
                    .unwrap()
                    .unwrap();
                let query = Message::from_vec(&bytes[..length]).unwrap();
                assert_eq!(query.queries.len(), 1);
                assert_eq!(query.queries[0].name().to_ascii(), format!("{DOMAIN}."));
                assert_eq!(query.queries[0].query_type(), RecordType::A);
                observed.fetch_add(1, Ordering::SeqCst);
                let mut reply = Message::response(query.id, query.op_code);
                reply.metadata.recursion_desired = query.recursion_desired;
                reply.metadata.recursion_available = true;
                reply.add_queries(query.queries.clone());
                reply.add_answer(Record::from_rdata(
                    query.queries[0].name().clone(),
                    0,
                    RData::A(Ipv4Addr::LOCALHOST.into()),
                ));
                timeout(DEADLINE, socket.send_to(&reply.to_vec().unwrap(), source))
                    .await
                    .unwrap()
                    .unwrap();
            }
            panic!("DNS request budget exhausted");
        });
        (address, requests)
    }

    async fn tcp(&mut self) -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let observed = accepts.clone();
        self.jobs.spawn(async move {
            for expected in [b"cold", b"warm"] {
                timeout(DEADLINE, async {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    observed.fetch_add(1, Ordering::SeqCst);
                    let mut payload = [0; 4];
                    socket.read_exact(&mut payload).await.unwrap();
                    assert_eq!(&payload, expected);
                    socket.write_all(BANNER).await.unwrap();
                    socket.shutdown().await.unwrap();
                })
                .await
                .unwrap();
            }
        });
        (address, accepts)
    }

    async fn shutdown(&mut self) {
        self.jobs.abort_all();
        while let Some(result) = self.jobs.join_next().await {
            if let Err(error) = result {
                assert!(error.is_cancelled(), "server failed: {error}");
            }
        }
    }
}

async fn exchange(mut stream: TunnelStream, payload: &[u8]) {
    stream.write_all(payload).await.unwrap();
    let mut banner = [0; BANNER.len()];
    stream.read_exact(&mut banner).await.unwrap();
    assert_eq!(banner, BANNER);
    stream.shutdown().await.unwrap();
}

#[tokio::test]
async fn initial_direct_provider_connections_use_bootstrap_dns_until_catalog_is_ready() {
    for proxy in [None, Some("DIRECT"), Some("resource-direct")] {
        timeout(DEADLINE, async {
            let directory = Directory::new();
            let mut servers = Servers::default();
            let (main_dns, main_queries) = servers.dns().await;
            let (bootstrap_dns, bootstrap_queries) = servers.dns().await;
            let (direct_dns, direct_queries) = servers.dns().await;
            let (endpoint, accepts) = servers.tcp().await;
            let mut config = parse_config_str(&format!(
                "proxies: [{{name: resource-direct, type: direct}}]\n\
                 rules: ['RULE-SET,p,REJECT', 'MATCH,DIRECT']\n\
                 dns:\n  enable: true\n  respect-rules: true\n  ipv6: false\n  nameserver: ['{main_dns}']\n  proxy-server-nameserver: ['{bootstrap_dns}']\n  direct-nameserver: ['{direct_dns}']\n  use-hosts: false\n  use-system-hosts: false\n\
                 profile: {{store-fake-ip: false}}"
            ))
            .unwrap();
            // Exercise the core contract independently of the app configuration gate.
            config.rule_providers = serde_yaml::from_str(
                "p: {type: file, behavior: domain, path: never-read.yaml}",
            )
            .unwrap();
            let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
            snapshot.initialize_dns_with_router(&directory.0).unwrap();
            let reader = snapshot.rule_provider_reader();
            assert!(!reader.pin().is_ready());
            assert!(reader.pin().version(0).is_none());
            let flow = FlowMetadata::new(
                Network::Tcp,
                Destination::Domain(DOMAIN.into()),
                endpoint.port(),
            );
            assert_eq!(
                snapshot.connect_tcp(&flow).await.err().unwrap().kind(),
                ErrorKind::NotConnected
            );
            assert_eq!(accepts.load(Ordering::SeqCst), 0);
            assert_eq!(main_queries.load(Ordering::SeqCst), 0);
            assert_eq!(bootstrap_queries.load(Ordering::SeqCst), 0);
            assert_eq!(direct_queries.load(Ordering::SeqCst), 0);

            let cold = snapshot
                .connect_initial_rule_provider(&flow, proxy)
                .await
                .unwrap();
            exchange(cold, b"cold").await;
            assert_eq!(accepts.load(Ordering::SeqCst), 1);
            assert_eq!(main_queries.load(Ordering::SeqCst), 0);
            assert_eq!(bootstrap_queries.load(Ordering::SeqCst), 1);
            assert_eq!(direct_queries.load(Ordering::SeqCst), 0);
            assert!(!reader.pin().is_ready());
            assert_eq!(
                snapshot.connect_tcp(&flow).await.err().unwrap().kind(),
                ErrorKind::NotConnected
            );

            let mut writer = snapshot.take_rule_provider_writer().unwrap();
            let data = compile_inline(Behavior::Domain, &[], &Limits::default()).unwrap();
            writer
                .prepare_update(0, data, SystemTime::now())
                .unwrap()
                .commit();
            writer.mark_ready().unwrap();
            assert!(reader.pin_serving().unwrap().is_ready());
            let warm = snapshot.connect_tcp(&flow).await.unwrap();
            exchange(warm, b"warm").await;
            assert_eq!(accepts.load(Ordering::SeqCst), 2);
            assert_eq!(main_queries.load(Ordering::SeqCst), 0);
            assert_eq!(bootstrap_queries.load(Ordering::SeqCst), 1);
            assert_eq!(direct_queries.load(Ordering::SeqCst), 1);
            snapshot.shutdown_resolver().await;
            servers.shutdown().await;
        })
        .await
        .unwrap_or_else(|_| panic!("provider bootstrap lane timed out: {proxy:?}"));
    }
}
