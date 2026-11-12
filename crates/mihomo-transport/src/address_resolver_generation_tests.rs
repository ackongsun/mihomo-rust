use super::*;
use crate::dns_exchange::{
    DnsBudget, DnsClientOptions, DnsEndpoint, DnsPolicy, DnsPolicySelection,
};
use hickory_resolver::proto::op::Message;
use hickory_resolver::proto::rr::{RData, Record};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const HOST: &str = "generation.raw.test.";

struct Peer {
    address: SocketAddr,
    received: oneshot::Receiver<()>,
    release: oneshot::Sender<()>,
    task: OwnedTask,
}

struct OwnedTask(JoinHandle<()>);

impl OwnedTask {
    async fn join(mut self) {
        (&mut self.0).await.unwrap();
    }
}

impl Drop for OwnedTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Peer {
    async fn start(ip: Ipv4Addr) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let (seen, received) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let task = tokio::spawn(async move {
            let mut bytes = [0; 2048];
            let (length, source) = socket.recv_from(&mut bytes).await.unwrap();
            let request = Message::from_vec(&bytes[..length]).unwrap();
            assert_eq!(request.queries[0].name().to_ascii(), HOST);
            seen.send(()).unwrap();
            if released.await.is_err() {
                return;
            }
            let mut response = Message::response(request.id, request.op_code);
            response.queries = request.queries.clone();
            response.metadata.recursion_available = true;
            response.add_answer(Record::from_rdata(
                request.queries[0].name().clone(),
                60,
                RData::A(ip.into()),
            ));
            socket
                .send_to(&response.to_vec().unwrap(), source)
                .await
                .unwrap();
        });
        Self {
            address,
            received,
            release,
            task: OwnedTask(task),
        }
    }
}

struct Policy {
    generation: AtomicU64,
    old: Arc<[DnsEndpoint]>,
    new: Arc<[DnsEndpoint]>,
}

impl DnsPolicy for Policy {
    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
    fn select(&self, domain: &str) -> io::Result<Option<Arc<[DnsEndpoint]>>> {
        Ok(self.select_for_cache(domain)?.endpoints)
    }
    fn select_for_cache(&self, _domain: &str) -> io::Result<DnsPolicySelection> {
        let generation = self.generation();
        Ok(DnsPolicySelection {
            generation,
            endpoints: Some(if generation == 1 {
                self.old.clone()
            } else {
                self.new.clone()
            }),
        })
    }
}

fn configured(
    old: SocketAddr,
    new: SocketAddr,
) -> (Arc<AddressResolver>, Arc<DnsClient>, Arc<Policy>) {
    let policy = Arc::new(Policy {
        generation: AtomicU64::new(1),
        old: vec![DnsEndpoint::parse(&old.to_string()).unwrap()].into(),
        new: vec![DnsEndpoint::parse(&new.to_string()).unwrap()].into(),
    });
    let client = Arc::new(
        DnsClient::with_options(
            vec![DnsEndpoint::parse(&old.to_string()).unwrap()],
            None,
            Arc::new(DnsBudget::new()),
            None,
            DnsClientOptions {
                policy: Some(policy.clone()),
                ..DnsClientOptions::default()
            },
        )
        .unwrap(),
    );
    let resolver = Arc::new(
        AddressResolver::from_dns_client_with_hosts(
            client.clone(),
            Arc::new(Hosts::default()),
            false,
        )
        .unwrap(),
    );
    (resolver, client, policy)
}

#[tokio::test]
async fn published_generation_does_not_join_an_unreleased_old_same_name_lookup() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let old = Peer::start(Ipv4Addr::new(192, 0, 2, 1)).await;
        let new = Peer::start(Ipv4Addr::new(192, 0, 2, 2)).await;
        let (resolver, client, policy) = configured(old.address, new.address);
        let pending = {
            let resolver = resolver.clone();
            tokio::spawn(async move { resolver.lookup_ip(HOST).await })
        };
        old.received.await.unwrap();
        policy.generation.store(2, Ordering::Release);
        let current = {
            let resolver = resolver.clone();
            tokio::spawn(async move { resolver.lookup_ip(HOST).await })
        };
        // This receive cannot complete if Hickory reuses the old pool's
        // same-name singleflight. The old peer remains gated throughout.
        new.received.await.unwrap();
        new.release.send(()).unwrap();
        assert_eq!(
            current.await.unwrap().unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))]
        );
        assert!(!pending.is_finished());
        old.release.send(()).unwrap();
        assert_eq!(
            pending.await.unwrap().unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]
        );
        old.task.join().await;
        new.task.join().await;
        resolver.shutdown().await;
        client.shutdown().await;
    })
    .await
    .expect("raw generation lookup deadline");
}

#[tokio::test]
async fn shutdown_cancels_owned_jobs_from_both_old_and_current_raw_pools() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let old = Peer::start(Ipv4Addr::new(192, 0, 2, 1)).await;
        let new = Peer::start(Ipv4Addr::new(192, 0, 2, 2)).await;
        let (resolver, client, policy) = configured(old.address, new.address);
        let pending = {
            let resolver = resolver.clone();
            tokio::spawn(async move { resolver.lookup_ip(HOST).await })
        };
        old.received.await.unwrap();
        policy.generation.store(2, Ordering::Release);
        let current = {
            let resolver = resolver.clone();
            tokio::spawn(async move { resolver.lookup_ip(HOST).await })
        };
        new.received.await.unwrap();
        resolver.shutdown().await;
        assert_eq!(
            pending.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(
            current.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(
            resolver.lookup_ip(HOST).await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(resolver.budget.available_permits(), MAXIMUM_LOOKUPS);
        assert!(resolver.resolver.lock().unwrap().is_none());
        drop(old.release);
        drop(new.release);
        old.task.join().await;
        new.task.join().await;
        client.shutdown().await;
    })
    .await
    .expect("raw generation shutdown deadline");
}
