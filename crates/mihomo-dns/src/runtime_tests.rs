use super::*;
use hickory_resolver::proto::op::{Message,Query,ResponseCode};
use hickory_resolver::proto::rr::{Name, RData, Record,RecordType};
use tokio::net::UdpSocket;
use std::sync::atomic::{AtomicUsize,Ordering};
use std::time::Duration;

struct Upstream {address:std::net::SocketAddr,count:Arc<AtomicUsize>,task:tokio::task::JoinHandle<()>}
impl Upstream {
    async fn start()->Self {
        let socket=UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address=socket.local_addr().unwrap();let count=Arc::new(AtomicUsize::new(0));let seen=count.clone();
        let task=tokio::spawn(async move {
            let mut bytes=vec![0;65535];
            loop {
                let (n,peer)=socket.recv_from(&mut bytes).await.unwrap();
                let request=Message::from_vec(&bytes[..n]).unwrap();seen.fetch_add(1,Ordering::Relaxed);
                let mut answer=Message::response(request.id,request.op_code);answer.queries=request.queries.clone();answer.metadata.recursion_available=true;
                let query=&request.queries[0];
                if query.name().to_ascii().starts_with("missing.") {answer.metadata.response_code=ResponseCode::NXDomain;} else if query.query_type()==RecordType::A {
                    answer.add_answer(Record::from_rdata(query.name().clone(),30,RData::A(std::net::Ipv4Addr::LOCALHOST.into())));
                } else if query.query_type()==RecordType::AAAA {
                    answer.add_answer(Record::from_rdata(query.name().clone(),30,RData::AAAA(std::net::Ipv6Addr::LOCALHOST.into())));
                }
                socket.send_to(&answer.to_vec().unwrap(),peer).await.unwrap();
            }
        });
        Self{address,count,task}
    }
    fn config(&self,fake:bool)->Dns {
        Dns{enable:true,ipv6:true,use_hosts:false,use_system_hosts:false,nameserver:vec![self.address.to_string()],enhanced_mode:Some(if fake {"fake-ip"} else {"normal"}.into()),..Dns::default()}
    }
}
impl Drop for Upstream {fn drop(&mut self){self.task.abort();}}
fn request(host:&str,kind:RecordType)->Message {
    let mut m=Message::query();m.metadata.id=0x1234;m.metadata.recursion_desired=true;m.metadata.checking_disabled=true;
    m.add_query(Query::query(Name::from_ascii(host).unwrap(),kind));m
}
#[tokio::test]
async fn fake_answers_are_stable_without_upstream_and_ttl_is_not_mapping_expiry() {
    let upstream=Upstream::start().await;let runtime=DnsRuntime::from_config(&upstream.config(true),&Profile::default(),Path::new(".")).unwrap();
    let q=request("Synthetic.test.",RecordType::A);let reply=runtime.answer(q.clone()).await.unwrap();
    assert_eq!(reply.id,0x1234);assert!(reply.authoritative);assert!(reply.recursion_available);assert!(reply.recursion_desired);assert!(reply.checking_disabled);
    assert_eq!(reply.answers[0].ttl,1);
    assert_eq!(reply.answers[0].data,RData::A("198.18.0.4".parse::<std::net::Ipv4Addr>().unwrap().into()));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(runtime.answer(request("synthetic.TEST.",RecordType::A)).await.unwrap().answers,reply.answers);
    assert_eq!(runtime.pool().unwrap().reverse("198.18.0.4".parse().unwrap()).as_deref(),Some("synthetic.test"));
    for kind in [RecordType::AAAA,RecordType::HTTPS,RecordType::SVCB] {let answer=runtime.answer(request("synthetic.test.",kind)).await.unwrap();assert!(answer.answers.is_empty());assert_eq!(answer.response_code,ResponseCode::NoError);}
    assert_eq!(upstream.count.load(Ordering::Relaxed),0);
    runtime.shutdown().await;
}
#[tokio::test]
async fn normal_negatives_and_ipv6_policy_preserve_complete_messages() {
    let upstream=Upstream::start().await;let mut options=upstream.config(false);
    let runtime=DnsRuntime::from_config(&options,&Profile::default(),Path::new(".")).unwrap();
    let reply=runtime.answer(request("missing.test.",RecordType::A)).await.unwrap();assert_eq!(reply.response_code,ResponseCode::NXDomain);assert!(reply.authoritative);assert!(reply.answers.is_empty());
    assert_eq!(runtime.answer(request("v6.test.",RecordType::AAAA)).await.unwrap().answers.len(),1);
    runtime.shutdown().await;
    options.ipv6=false;
    let runtime=DnsRuntime::from_config(&options,&Profile::default(),Path::new(".")).unwrap();let before=upstream.count.load(Ordering::Relaxed);
    assert!(runtime.answer(request("v6.test.",RecordType::AAAA)).await.unwrap().answers.is_empty());assert_eq!(before,upstream.count.load(Ordering::Relaxed));runtime.shutdown().await;
}
#[tokio::test]
async fn filters_and_builtin_hosts_precede_fake_allocation() {
    let upstream=Upstream::start().await;let mut options=upstream.config(true);options.use_hosts=true;options.fake_ip_filter=vec!["+.real.test".into()];
    let runtime=DnsRuntime::from_config(&options,&Profile::default(),Path::new(".")).unwrap();
    let local=runtime.answer(request("LOCALHOST.",RecordType::A)).await.unwrap();assert_eq!(local.answers[0].ttl,10);assert!(runtime.answer(request("localhost.",RecordType::AAAA)).await.unwrap().answers.is_empty());
    for host in ["real.test.","a.real.test."] {assert_eq!(runtime.answer(request(host,RecordType::A)).await.unwrap().answers[0].ttl,30);}
    assert_eq!(runtime.pool().unwrap().allocate("fake.test").unwrap(),"198.18.0.4".parse::<std::net::Ipv4Addr>().unwrap());runtime.shutdown().await;
}
#[tokio::test]
async fn shutdown_rejects_new_dns_and_real_address_resolution_work() {
    let upstream=Upstream::start().await;let runtime=DnsRuntime::from_config(&upstream.config(false),&Profile::default(),Path::new(".")).unwrap();
    runtime.shutdown().await;
    assert!(runtime.answer(request("closed.test.",RecordType::A)).await.is_err());
    assert_eq!(runtime.route_resolver().lookup_ip("closed.test").await.unwrap_err().kind(),io::ErrorKind::NotConnected);
}

#[test]
fn identifiable_self_upstreams_are_rejected_without_network_or_cache_io() {
    for (listen,upstream) in [("127.0.0.1:5353","127.0.0.1:5353"),("0.0.0.0:5353","127.0.0.1:5353"),("[::]:5353","[::1]:5353")] {
        let options=Dns{enable:true,listen:listen.into(),nameserver:vec![upstream.into()],..Dns::default()};
        assert_eq!(DnsRuntime::validate(&options).unwrap_err().kind(),io::ErrorKind::InvalidInput);
    }
}
