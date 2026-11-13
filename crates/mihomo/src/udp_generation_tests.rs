use super::*;
use mihomo_config::parse_config_str;
use mihomo_core::RuntimeGenerations;
use tokio::net::UdpSocket;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(3);

fn config(target: &str) -> mihomo_config::Config {
    parse_config_str(&format!(
        "profile: {{store-selected: false}}\nrules: ['MATCH,{target}']"
    ))
    .unwrap()
}

fn sink(_: SocketAddr) -> io::Result<UdpSocket> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket)
}

async fn receive(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut bytes = vec![0; 65536];
    let (length, peer) = timeout(WAIT, socket.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    bytes.truncate(length);
    (bytes, peer)
}

#[tokio::test]
async fn new_udp_flows_use_published_rules_while_old_flow_and_its_lease_survive() {
    timeout(WAIT, async {
        let generations = RuntimeGenerations::from_config(&config("DIRECT")).unwrap();
        let old = generations.pin().unwrap();
        let old_weak = Arc::downgrade(old.snapshot());
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let budget = Arc::new(Semaphore::new(2));
        let mut table = FlowTable::new(generations.clone(), budget.clone(), None, sink);
        let source = client.local_addr().unwrap();
        let target = origin.local_addr().unwrap();
        assert!(table.dispatch(source, target, b"before"));
        let (bytes, upstream) = receive(&origin).await;
        assert_eq!(bytes, b"before");
        origin.send_to(b"first-reply", upstream).await.unwrap();
        assert_eq!(receive(&client).await.0, b"first-reply");

        let candidate = generations.compile_candidate(&config("REJECT")).unwrap();
        drop(generations.try_commit(&old, candidate).unwrap());
        drop(old);
        assert!(
            old_weak.upgrade().is_some(),
            "old flow must retain its plan"
        );
        assert!(table.dispatch(source, target, b"after"));
        let (bytes, peer) = receive(&origin).await;
        assert_eq!(bytes, b"after");
        assert_eq!(peer, upstream);
        origin.send_to(b"old-still-live", peer).await.unwrap();
        assert_eq!(receive(&client).await.0, b"old-still-live");

        let rejected = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(table.dispatch(rejected.local_addr().unwrap(), target, b"new-flow"));
        assert!(
            timeout(Duration::from_millis(100), origin.recv_from(&mut [0; 64]))
                .await
                .is_err()
        );
        table.stop().await;
        assert_eq!(budget.available_permits(), 2);
        assert!(
            old_weak.upgrade().is_none(),
            "listener must not retain the old plan"
        );
        generations
            .pin()
            .unwrap()
            .snapshot()
            .shutdown_resolver()
            .await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dispatch_captures_its_generation_before_the_flow_task_is_first_polled() {
    timeout(WAIT, async {
        let generations = RuntimeGenerations::from_config(&config("DIRECT")).unwrap();
        let old = generations.pin().unwrap();
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let budget = Arc::new(Semaphore::new(1));
        let mut table = FlowTable::new(generations.clone(), budget.clone(), None, sink);
        assert!(table.dispatch(
            client.local_addr().unwrap(),
            origin.local_addr().unwrap(),
            b"admitted"
        ));
        let candidate = generations.compile_candidate(&config("REJECT")).unwrap();
        drop(generations.try_commit(&old, candidate).unwrap());
        assert_eq!(receive(&origin).await.0, b"admitted");
        table.stop().await;
        assert_eq!(budget.available_permits(), 1);
        old.snapshot().shutdown_resolver().await;
        generations
            .pin()
            .unwrap()
            .snapshot()
            .shutdown_resolver()
            .await;
    })
    .await
    .unwrap();
}
