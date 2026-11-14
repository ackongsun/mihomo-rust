use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_resolver::proto::op::{Message, Query};
use hickory_resolver::proto::rr::{rdata::CNAME, Name, RData, Record, RecordType};
use mihomo_common::ResourceEpoch;
use mihomo_config::{parse_config_str, Config};
use tokio::net::UdpSocket;

use crate::{CompiledDns, DnsRuntime, DnsRuntimeResources, FakeIpPool};

fn config(endpoint: SocketAddr, options: &str) -> Config {
    parse_config_str(&format!(
        "hosts: {{mapped.test: 192.0.2.51, alias.test: mapped.test}}\nprofile: {{store-fake-ip: false}}\ndns: {{enable: true, ipv6: false, nameserver: ['{endpoint}'], use-hosts: true, use-system-hosts: false{options}}}"
    ))
    .unwrap()
}

fn question(host: &str, kind: RecordType) -> Message {
    let mut request = Message::query();
    request.metadata.id = 0x51ab;
    request.add_query(Query::query(Name::from_ascii(host).unwrap(), kind));
    request
}

fn a_response(response: &Message) -> Ipv4Addr {
    let [record] = response.answers.as_slice() else {
        panic!("one synthetic A record expected")
    };
    let RData::A(address) = record.data else {
        panic!("synthetic A record expected")
    };
    address.0
}

fn bind(plan: &CompiledDns, config: &Config, resources: DnsRuntimeResources) -> Arc<DnsRuntime> {
    DnsRuntime::from_compiled_with_resources(plan, &config.profile, Path::new("."), resources)
        .unwrap()
}

#[tokio::test]
async fn compiled_hosts_survive_independent_bindings_original_config_changes_and_shutdown() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut original = config(socket.local_addr().unwrap(), ", enhanced-mode: fake-ip");
        let plan = CompiledDns::compile_with_hosts(&original.dns, original.hosts.clone()).unwrap();
        original.hosts = parse_config_str("hosts: {mapped.test: 192.0.2.99}")
            .unwrap()
            .hosts;
        let range = plan.fake_ip_range().unwrap();
        let left_pool = Arc::new(FakeIpPool::new(range).unwrap());
        let right_pool = Arc::new(FakeIpPool::new(range).unwrap());
        let private = left_pool.allocate("private.left.test").unwrap();
        let left = bind(
            &plan,
            &original,
            DnsRuntimeResources {
                resource_epoch: Some(ResourceEpoch::active()),
                inherited_fake_ip_pool: Some(left_pool.clone()),
                ..Default::default()
            },
        );
        let right = bind(
            &plan,
            &original,
            DnsRuntimeResources {
                resource_epoch: Some(ResourceEpoch::active()),
                inherited_fake_ip_pool: Some(right_pool.clone()),
                ..Default::default()
            },
        );
        assert!(Arc::ptr_eq(left.pool().unwrap(), &left_pool));
        assert!(Arc::ptr_eq(right.pool().unwrap(), &right_pool));
        assert!(right_pool.reverse(private.into()).is_none());
        for runtime in [&left, &right] {
            for host in ["mapped.test.", "alias.test."] {
                let response = runtime.answer(question(host, RecordType::A)).await.unwrap();
                assert_eq!(a_response(&response), Ipv4Addr::new(192, 0, 2, 51));
            }
        }
        left.shutdown().await;
        for (host, kind) in [
            ("mapped.test.", RecordType::A),
            ("alias.test.", RecordType::A),
            ("alias.test.", RecordType::CNAME),
        ] {
            assert_eq!(
                left.answer(question(host, kind)).await.unwrap_err().kind(),
                io::ErrorKind::NotConnected
            );
            let live = right.answer(question(host, kind)).await.unwrap();
            assert_eq!(live.answers.len(), 1);
            if kind == RecordType::A {
                assert_eq!(a_response(&live), Ipv4Addr::new(192, 0, 2, 51));
            } else {
                assert!(matches!(&live.answers[0].data, RData::CNAME(name) if name.0.to_ascii() == "mapped.test."));
            }
        }
        assert_eq!(
            left.route_resolver().lookup_ip("mapped.test").await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(
            right.route_resolver().lookup_ip("mapped.test").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 51))]
        );
        assert_eq!(socket.try_recv_from(&mut [0; 512]).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        right.shutdown().await;
    })
    .await
    .expect("independent hosts runtime bindings must finish");
}

struct Upstream {
    address: SocketAddr,
    requests: Arc<Mutex<Vec<(String, RecordType)>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Upstream {
    async fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let observed = requests.clone();
        let task = tokio::spawn(async move {
            let mut bytes = [0; 2048];
            loop {
                let (length, peer) = socket.recv_from(&mut bytes).await.unwrap();
                let request = Message::from_vec(&bytes[..length]).unwrap();
                let query = &request.queries[0];
                observed
                    .lock()
                    .unwrap()
                    .push((query.name().to_ascii(), query.query_type()));
                let mut response = Message::response(request.id, request.op_code);
                response.queries = request.queries.clone();
                response.metadata.recursion_available = true;
                let data = match query.query_type() {
                    RecordType::A => RData::A(Ipv4Addr::new(192, 0, 2, 71).into()),
                    RecordType::CNAME => {
                        RData::CNAME(CNAME(Name::from_ascii("upstream.cname.test.").unwrap()))
                    }
                    kind => panic!("unexpected upstream record type: {kind}"),
                };
                response.add_answer(Record::from_rdata(query.name().clone(), 60, data));
                socket
                    .send_to(&response.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        Self {
            address,
            requests,
            task,
        }
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn disabling_dns_hosts_forwards_a_and_cname_but_all_internal_roles_keep_the_table() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let main = Upstream::start().await;
        let proxy = Upstream::start().await;
        let direct = Upstream::start().await;
        let mut options = config(main.address, "");
        options.dns.use_hosts = false;
        options.dns.proxy_server_nameserver = vec![proxy.address.to_string()];
        options.dns.direct_nameserver = vec![direct.address.to_string()];
        let plan = CompiledDns::compile_with_hosts(&options.dns, options.hosts.clone()).unwrap();
        let runtime = bind(&plan, &options, DnsRuntimeResources::default());
        let request = question("mapped.test.", RecordType::A);
        let response = runtime.answer(request.clone()).await.unwrap();
        assert_eq!(response.queries, request.queries);
        assert_eq!(a_response(&response), Ipv4Addr::new(192, 0, 2, 71));
        let request = question("alias.test.", RecordType::CNAME);
        let response = runtime.answer(request.clone()).await.unwrap();
        assert_eq!(response.queries, request.queries);
        assert!(matches!(&response.answers[0].data, RData::CNAME(name) if name.0.to_ascii() == "upstream.cname.test."));
        for resolver in [runtime.route_resolver(), runtime.proxy_resolver(), runtime.direct_resolver()] {
            for host in ["mapped.test", "alias.test"] {
                assert_eq!(resolver.lookup_ip(host).await.unwrap(), vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 51))]);
            }
        }
        assert_eq!(main.requests.lock().unwrap().as_slice(), &[
            ("mapped.test.".to_owned(), RecordType::A),
            ("alias.test.".to_owned(), RecordType::CNAME),
        ]);
        assert!(proxy.requests.lock().unwrap().is_empty());
        assert!(direct.requests.lock().unwrap().is_empty());
        runtime.shutdown().await;
    }).await.expect("DNS use-hosts switch must preserve internal role hosts");
}

#[tokio::test]
async fn dangling_alias_fake_answer_has_a_reversible_final_name_and_followup_reuses_it() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut options = config(socket.local_addr().unwrap(), ", enhanced-mode: fake-ip");
        options.hosts =
            parse_config_str("hosts: {alias.test: middle.test, middle.test: final.test}")
                .unwrap()
                .hosts;
        let plan = CompiledDns::compile_with_hosts(&options.dns, options.hosts.clone()).unwrap();
        let runtime = bind(&plan, &options, DnsRuntimeResources::default());
        let request = question("alias.test.", RecordType::A);
        let response = runtime.answer(request.clone()).await.unwrap();
        assert_eq!(response.id, request.id);
        assert_eq!(response.queries, request.queries);
        let [cname, address] = response.answers.as_slice() else {
            panic!("alias CNAME and fake A record expected")
        };
        assert_eq!(&cname.name, request.queries[0].name());
        assert!(matches!(&cname.data, RData::CNAME(name) if name.0.to_ascii() == "final.test."));
        let RData::A(fake) = address.data else {
            panic!("fake A answer expected")
        };
        let pool = runtime.pool().unwrap();
        assert!(pool.contains_range(fake.0.into()));
        assert!(pool.exists(fake.0.into()));
        assert_eq!(pool.reverse(fake.0.into()).as_deref(), Some("final.test"));
        assert_eq!(address.name.to_ascii(), "final.test.");
        let followup = runtime
            .answer(question("final.test.", RecordType::A))
            .await
            .unwrap();
        assert_eq!(a_response(&followup), fake.0);
        assert_eq!(
            socket.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        runtime.shutdown().await;
    })
    .await
    .expect("dangling alias Fake-IP mapping must remain reversible");
}
