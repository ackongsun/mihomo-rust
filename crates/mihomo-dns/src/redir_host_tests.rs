use super::*;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use hickory_resolver::proto::op::{Query, ResponseCode};
use hickory_resolver::proto::rr::{rdata::CNAME, Name, RData, Record};
use mihomo_config::{Dns, Profile};
use tokio::net::UdpSocket;

use crate::DnsRuntime;

fn query(host: &str, kind: RecordType) -> Message {
    let mut query = Message::query();
    query.metadata.id = 1234;
    query.add_query(Query::query(Name::from_ascii(host).unwrap(), kind));
    query
}

fn response(request: &Message, addresses: &[(IpAddr, u32)]) -> Message {
    let mut response = Message::response(request.id, request.op_code);
    response.queries = request.queries.clone();
    for &(ip, ttl) in addresses {
        let data = match ip {
            IpAddr::V4(ip) => RData::A(ip.into()),
            IpAddr::V6(ip) => RData::AAAA(ip.into()),
        };
        response.add_answer(Record::from_rdata(
            Name::from_ascii("canonical.test.").unwrap(),
            ttl,
            data,
        ));
    }
    response
}

#[test]
fn cname_aliases_map_answer_addresses_and_never_authority_or_additional_glue() {
    let cache = RedirHostCache::new();
    let request = query("Alias.test.", RecordType::CNAME);
    let v4 = "192.0.2.7".parse().unwrap();
    let v6 = "2001:db8::7".parse().unwrap();
    let mut answer = response(&request, &[(v4, 30), (v6, 40)]);
    answer.answers.insert(0, Record::from_rdata(
        request.queries[0].name().clone(),
        1,
        RData::CNAME(CNAME(Name::from_ascii("canonical.test.").unwrap())),
    ));
    let glue = Record::from_rdata(
        Name::from_ascii("glue.test.").unwrap(),
        60,
        RData::A("192.0.2.9".parse::<Ipv4Addr>().unwrap().into()),
    );
    answer.authorities.push(glue.clone());
    answer.additionals.push(glue);
    cache.observe(&request, &answer, false);
    assert_eq!(cache.get(v4).as_deref(), Some("Alias.test"));
    assert_eq!(cache.get(v6).as_deref(), Some("Alias.test"));
    assert_eq!(cache.get("192.0.2.9".parse().unwrap()), None);

    let mut empty = response(&query("missing.test.", RecordType::A), &[]);
    empty.metadata.response_code = ResponseCode::NXDomain;
    cache.observe(&request, &empty, false);
    assert_eq!(cache.get(v4).as_deref(), Some("Alias.test"));
    cache.observe(&query("ignored.test.", RecordType::TXT), &answer, false);
    assert_eq!(cache.get(v4).as_deref(), Some("Alias.test"));
}

#[tokio::test(start_paused = true)]
async fn record_ttl_has_a_one_second_floor_and_lookups_never_extend_it() {
    let cache = RedirHostCache::new();
    let ip = "192.0.2.7".parse().unwrap();
    let request = query("first.test.", RecordType::A);
    cache.observe(&request, &response(&request, &[(ip, 0)]), false);
    tokio::time::advance(Duration::from_millis(500)).await;
    assert_eq!(cache.get(ip).as_deref(), Some("first.test"));
    tokio::time::advance(Duration::from_millis(500)).await;
    assert_eq!(cache.get(ip), None);

    cache.observe(&request, &response(&request, &[(ip, 60)]), false);
    let replacement = query("second.test.", RecordType::A);
    cache.observe(&replacement, &response(&replacement, &[(ip, 2)]), false);
    assert_eq!(cache.get(ip).as_deref(), Some("second.test"));
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(cache.get(ip), None);
}

#[test]
fn mapping_is_lru_bounded_and_private_or_mapped_unicast_addresses_are_eligible() {
    let cache = RedirHostCache::new();
    let request = query("capacity.test.", RecordType::A);
    for index in 0..MAX_ENTRIES {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, (index / 256) as u8, index as u8));
        cache.observe(&request, &response(&request, &[(ip, 60)]), false);
    }
    assert!(cache.get("10.0.0.0".parse().unwrap()).is_some());
    let extra = "198.18.0.1".parse().unwrap();
    cache.observe(&request, &response(&request, &[(extra, 60)]), false);
    assert_eq!(cache.entries.lock().unwrap().len(), MAX_ENTRIES);
    assert_eq!(cache.get("10.0.0.1".parse().unwrap()), None);
    assert!(cache.get("10.0.0.0".parse().unwrap()).is_some());

    let mapped = "::ffff:192.0.2.7".parse().unwrap();
    cache.observe(&request, &response(&request, &[(mapped, 60)]), false);
    assert!(cache.get("192.0.2.7".parse().unwrap()).is_some());
    assert!(cache.get(mapped).is_some());
    for raw in ["0.0.0.0", "127.0.0.1", "169.254.1.1", "224.0.0.1", "255.255.255.255", "::", "::1", "fe80::1", "ff02::1"] {
        let ip = raw.parse().unwrap();
        cache.observe(&request, &response(&request, &[(ip, 60)]), false);
        assert_eq!(cache.get(ip), None, "upstream address {raw}");
    }
    let local = "127.0.0.1".parse().unwrap();
    cache.observe(&request, &response(&request, &[(local, 10)]), true);
    assert!(cache.get(local).is_some(), "trusted hosts responses bypass upstream filter");
}

fn options(mode: &str, upstream: SocketAddr) -> Dns {
    Dns {
        enable: true,
        enhanced_mode: Some(mode.into()),
        nameserver: vec![upstream.to_string()],
        use_hosts: true,
        use_system_hosts: false,
        ..Dns::default()
    }
}

#[tokio::test(start_paused = true)]
async fn only_redir_host_records_builtin_hosts_and_never_allocates_fake_ips() {
    for mode in ["normal", "fake-ip", "redir-host"] {
        let runtime = DnsRuntime::from_config(
            &options(mode, "127.0.0.1:9".parse().unwrap()),
            &Profile::default(),
            Path::new("."),
        ).unwrap();
        let answer = runtime.answer(query("LOCALHOST.", RecordType::A)).await.unwrap();
        assert_eq!(answer.answers[0].ttl, 10);
        let expected = (mode == "redir-host").then_some("LOCALHOST");
        assert_eq!(runtime.mapped_host("127.0.0.1".parse().unwrap()).as_deref(), expected);
        assert_eq!(runtime.pool().is_some(), mode == "fake-ip");
        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!(runtime.mapped_host("127.0.0.1".parse().unwrap()), None);
        runtime.shutdown().await;
    }
}

struct Server(tokio::task::JoinHandle<()>);
impl Drop for Server {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[tokio::test]
async fn service_answers_learn_real_addresses_but_internal_resolvers_do_not() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        let _server = Server(tokio::spawn(async move {
            let mut wire = [0; 2048];
            loop {
                let (size, peer) = socket.recv_from(&mut wire).await.unwrap();
                let request = Message::from_vec(&wire[..size]).unwrap();
                let mut reply = Message::response(request.id, request.op_code);
                reply.queries = request.queries.clone();
                reply.add_answer(Record::from_rdata(request.queries[0].name().clone(), 30, RData::A("192.0.2.7".parse::<Ipv4Addr>().unwrap().into())));
                seen.fetch_add(1, Ordering::Relaxed);
                socket.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
            }
        }));
        let mut config = options("redir-host", address);
        config.use_hosts = false;
        let runtime = DnsRuntime::from_config(&config, &Profile::default(), Path::new(".")).unwrap();
        let ip = "192.0.2.7".parse().unwrap();
        for resolver in [runtime.route_resolver(), runtime.proxy_resolver(), runtime.direct_resolver()] {
            assert_eq!(resolver.lookup_ip("internal.test").await.unwrap(), vec![ip]);
        }
        assert_eq!(count.load(Ordering::Relaxed), 1, "omitted roles inherit the same cached client");
        assert_eq!(runtime.mapped_host(ip), None);
        let request = query("Alias.test.", RecordType::A);
        let answer = runtime.answer(request.clone()).await.unwrap();
        assert_eq!(answer.answers, vec![Record::from_rdata(request.queries[0].name().clone(), 30, RData::A("192.0.2.7".parse::<Ipv4Addr>().unwrap().into()))]);
        assert_eq!(runtime.mapped_host(ip).as_deref(), Some("Alias.test"));
        runtime.proxy_resolver().lookup_ip("node.test").await.unwrap();
        assert_eq!(runtime.mapped_host(ip).as_deref(), Some("Alias.test"));
        assert_eq!(count.load(Ordering::Relaxed), 3);
        let mut cached_request = query("internal.test.", RecordType::A);
        cached_request.metadata.recursion_desired = true;
        runtime.answer(cached_request).await.unwrap();
        assert_eq!(runtime.mapped_host(ip).as_deref(), Some("internal.test"));
        assert_eq!(count.load(Ordering::Relaxed), 3, "service learns mappings even from a cached internal answer");
        runtime.shutdown().await;
    }).await.expect("bounded local DNS mapping fixture");
}
