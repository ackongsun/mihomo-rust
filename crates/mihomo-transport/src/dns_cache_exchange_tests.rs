use super::*;
use hickory_resolver::proto::rr::{rdata::A, RData, Record};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Peer {
    endpoint: DnsEndpoint,
    count: Arc<AtomicUsize>,
    hold: watch::Sender<bool>,
    marker: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}
impl Peer {
    async fn new() -> Self {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let endpoint = DnsEndpoint::new(socket.local_addr().unwrap(), DnsProtocol::Udp).unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let observed = count.clone();
        let marker = Arc::new(AtomicUsize::new(1));
        let selected = marker.clone();
        let (hold, held) = watch::channel(false);
        let task = tokio::spawn(async move {
            let mut children = JoinSet::new();
            let mut wire = vec![0; MAX_DNS_MESSAGE_BYTES];
            loop {
                tokio::select! {
                    packet = socket.recv_from(&mut wire) => {
                        let (size, source) = packet.unwrap();
                        observed.fetch_add(1, Ordering::SeqCst);
                        let mut response = decode_message(&wire[..size]).unwrap();
                        response.metadata.message_type = MessageType::Response;
                        response.add_answer(Record::from_rdata(response.queries[0].name().clone(), 1,
                            RData::A(A(Ipv4Addr::new(127, 0, 0, selected.load(Ordering::SeqCst) as u8)))));
                        let socket = socket.clone();
                        let mut held = held.clone();
                        children.spawn(async move {
                            while *held.borrow() { held.changed().await.unwrap(); }
                            socket.send_to(&response.to_vec().unwrap(), source).await.unwrap();
                        });
                    }
                    result = children.join_next(), if !children.is_empty() => { result.unwrap().unwrap(); }
                }
            }
        });
        Self {
            endpoint,
            count,
            hold,
            marker,
            task,
        }
    }
    async fn wait(&self, count: usize) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while self.count.load(Ordering::SeqCst) < count {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(self.count.load(Ordering::SeqCst), count);
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
fn request(name: &str) -> Message {
    let mut query = Message::query();
    query.metadata.id = 77;
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    query
}
fn cached(peer: &Peer, budget: Arc<DnsBudget>) -> Arc<DnsClient> {
    Arc::new(
        DnsClient::with_options(
            vec![peer.endpoint.clone()],
            None,
            budget,
            None,
            DnsClientOptions {
                cache: Some(DnsCacheOptions {
                    capacity: 8,
                    budget: Arc::new(DnsCacheBudget::new()),
                }),
                ..Default::default()
            },
        )
        .unwrap(),
    )
}
fn marker(message: &Message) -> Ipv4Addr {
    match message.answers[0].data {
        RData::A(A(ip)) => ip,
        _ => panic!("address answer missing"),
    }
}

#[tokio::test]
async fn stale_refresh_is_deduplicated_owned_and_shutdown_releases_all_network_permits() {
    let peer = Peer::new().await;
    let budget = Arc::new(DnsBudget::new());
    let client = cached(&peer, budget.clone());
    assert_eq!(
        marker(&client.exchange(request("owned.cache.test.")).await.unwrap()),
        Ipv4Addr::new(127, 0, 0, 1)
    );
    peer.hold.send_replace(true);
    peer.marker.store(2, Ordering::SeqCst);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::time::resume();
    let stale = client.exchange(request("owned.cache.test.")).await.unwrap();
    assert_eq!(marker(&stale), Ipv4Addr::new(127, 0, 0, 1));
    assert_eq!(stale.answers[0].ttl, 1);
    peer.wait(2).await;
    for _ in 0..8 {
        assert_eq!(
            marker(&client.exchange(request("owned.cache.test.")).await.unwrap()),
            Ipv4Addr::new(127, 0, 0, 1)
        );
    }
    assert_eq!(peer.count.load(Ordering::SeqCst), 2);
    assert_eq!(budget.available_work(), MAX_WORK - 1);
    client.shutdown().await;
    assert_eq!(budget.available_work(), MAX_WORK);
    assert!(client.exchange(request("owned.cache.test.")).await.is_err());
    assert_eq!(peer.count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn service_and_address_bridge_share_cache_and_refresh_without_detached_jobs() {
    let peer = Peer::new().await;
    let budget = Arc::new(DnsBudget::new());
    let client = cached(&peer, budget.clone());
    let resolver = crate::AddressResolver::from_dns_client_with_hosts(
        client.clone(),
        Arc::new(hickory_resolver::Hosts::default()),
        false,
    )
    .unwrap();
    assert_eq!(
        marker(
            &client
                .exchange(request("bridge.cache.test."))
                .await
                .unwrap()
        ),
        Ipv4Addr::new(127, 0, 0, 1)
    );
    assert_eq!(
        resolver.lookup_ip("bridge.cache.test").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]
    );
    assert_eq!(peer.count.load(Ordering::SeqCst), 1);
    peer.hold.send_replace(true);
    peer.marker.store(2, Ordering::SeqCst);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::time::resume();
    assert_eq!(
        resolver.lookup_ip("bridge.cache.test").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]
    );
    peer.wait(2).await;
    assert_eq!(
        marker(
            &client
                .exchange(request("bridge.cache.test."))
                .await
                .unwrap()
        ),
        Ipv4Addr::new(127, 0, 0, 1)
    );
    assert_eq!(peer.count.load(Ordering::SeqCst), 2);
    peer.hold.send_replace(false);
    tokio::time::timeout(Duration::from_secs(2), async {
        while budget.available_work() != MAX_WORK {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        marker(
            &client
                .exchange(request("bridge.cache.test."))
                .await
                .unwrap()
        ),
        Ipv4Addr::new(127, 0, 0, 2)
    );
    assert_eq!(peer.count.load(Ordering::SeqCst), 2);
    resolver.shutdown().await;
    client.shutdown().await;
}

#[tokio::test]
async fn cold_misses_coalesce_across_caller_cancellation_and_restore_each_identifier() {
    let peer = Peer::new().await;
    peer.hold.send_replace(true);
    let budget = Arc::new(DnsBudget::new());
    let client = cached(&peer, budget.clone());
    let leader_client = client.clone();
    let leader =
        tokio::spawn(async move { leader_client.exchange(request("single.cache.test.")).await });
    peer.wait(1).await;
    leader.abort();
    let _ = leader.await;
    let mut followers = JoinSet::new();
    for id in [91, 92] {
        let client = client.clone();
        followers.spawn(async move {
            let mut q = request("single.cache.test.");
            q.metadata.id = id;
            let response = client.exchange(q).await.unwrap();
            assert_eq!(response.id, id);
        });
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.admission.available_permits() != MAX_WORK - 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        peer.count.load(Ordering::SeqCst),
        1,
        "one cold leader must serve all bounded followers"
    );
    peer.hold.send_replace(false);
    while let Some(result) = followers.join_next().await {
        result.unwrap();
    }
    assert_eq!(
        marker(
            &client
                .exchange(request("single.cache.test."))
                .await
                .unwrap()
        ),
        Ipv4Addr::new(127, 0, 0, 1)
    );
    assert_eq!(peer.count.load(Ordering::SeqCst), 1);
    client.shutdown().await;
    assert_eq!(budget.available_work(), MAX_WORK);
}

#[tokio::test]
async fn a_queued_miss_rechecks_cache_after_an_address_job_finishes() {
    let peer = Peer::new().await;
    let client = cached(&peer, Arc::new(DnsBudget::new()));
    let jobs = client.jobs.lock().await;
    let queued_client = client.clone();
    let queued = tokio::spawn(async move {
        queued_client
            .exchange(request("queued.cache.test."))
            .await
            .unwrap()
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.admission.available_permits() != MAX_WORK - 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    client
        .exchange_in_current_task(request("queued.cache.test."))
        .await
        .unwrap();
    drop(jobs);
    assert_eq!(marker(&queued.await.unwrap()), Ipv4Addr::new(127, 0, 0, 1));
    assert_eq!(peer.count.load(Ordering::SeqCst), 1);
    client.shutdown().await;
}

#[tokio::test]
async fn cancelling_a_raw_leader_wakes_followers_and_a_new_query_can_lead() {
    let peer = Peer::new().await;
    peer.hold.send_replace(true);
    let budget = Arc::new(DnsBudget::new());
    let client = cached(&peer, budget.clone());
    let raw = client.clone();
    let leader = tokio::spawn(async move {
        raw.exchange_in_current_task(request("cancel.cache.test."))
            .await
    });
    peer.wait(1).await;
    let other = client.clone();
    let follower = tokio::spawn(async move { other.exchange(request("cancel.cache.test.")).await });
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if client
                .state
                .inflight
                .lock()
                .unwrap()
                .values()
                .any(|pending| pending.reply.receiver_count() == 1)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    leader.abort();
    let _ = leader.await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), follower)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );
    assert_eq!(budget.available_work(), MAX_WORK);
    peer.hold.send_replace(false);
    assert_eq!(
        marker(
            &client
                .exchange(request("cancel.cache.test."))
                .await
                .unwrap()
        ),
        Ipv4Addr::new(127, 0, 0, 1)
    );
    assert_eq!(peer.count.load(Ordering::SeqCst), 2);
    client.shutdown().await;
    assert!(client.state.inflight.lock().unwrap().is_empty());
}

#[tokio::test]
async fn fresh_and_stale_hits_still_answer_when_background_work_is_saturated() {
    let peer = Peer::new().await;
    let client = cached(&peer, Arc::new(DnsBudget::new()));
    client
        .exchange(request("pressure.cache.test."))
        .await
        .unwrap();
    let held = client
        .admission
        .clone()
        .try_acquire_many_owned(MAX_WORK as u32)
        .unwrap();
    assert_eq!(
        marker(
            &client
                .exchange(request("pressure.cache.test."))
                .await
                .unwrap()
        ),
        Ipv4Addr::new(127, 0, 0, 1)
    );
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::time::resume();
    let stale = client
        .exchange(request("pressure.cache.test."))
        .await
        .unwrap();
    assert_eq!(stale.answers[0].ttl, 1);
    assert_eq!(peer.count.load(Ordering::SeqCst), 1);
    drop(held);
    peer.hold.send_replace(true);
    client
        .exchange(request("pressure.cache.test."))
        .await
        .unwrap();
    peer.wait(2).await;
    client.shutdown().await;
}
