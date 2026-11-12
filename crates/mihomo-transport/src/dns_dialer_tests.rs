use super::*;
use hickory_resolver::proto::rr::{rdata::A, RData, Record};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex as StdMutex;

fn query() -> Message {
    let mut request = Message::query();
    request.metadata.id = 1234;
    request.queries.push(Query::query(
        Name::from_ascii("routed.test.").unwrap(),
        RecordType::A,
    ));
    request
}

#[test]
fn routed_attempts_reserve_shared_capacity_for_proxy_bootstrap() {
    let budget = DnsBudget::new();
    let endpoint = DnsEndpoint::parse("127.0.0.1:53").unwrap();
    let routed = (0..MAX_ROUTED_WORK)
        .map(|_| admit_one(endpoint.clone(), &budget, true).unwrap())
        .collect::<Vec<_>>();
    assert!(admit_one(endpoint.clone(), &budget, true).is_none());
    assert_eq!(budget.available_work(), MAX_WORK - MAX_ROUTED_WORK);
    let endpoints = vec![endpoint; MAX_WORK];
    let bootstrap = admit(&endpoints, &budget, false);
    assert_eq!(bootstrap.len(), MAX_WORK - MAX_ROUTED_WORK);
    assert_eq!(budget.available_work(), 0);
    drop((bootstrap, routed));
    assert_eq!(budget.available_work(), MAX_WORK);
    assert_eq!(budget.routed.available_permits(), MAX_ROUTED_WORK);
}

struct RejectDialer(AtomicUsize);
impl DnsDialer for RejectDialer {
    fn connect_tcp(&self, _: SocketAddr) -> DnsFuture<'_, Box<dyn DnsStream>> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "policy rejected",
            ))
        })
    }
    fn connect_udp(&self, _: SocketAddr) -> DnsFuture<'_, Box<dyn DnsDatagram>> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "policy rejected",
            ))
        })
    }
}

#[tokio::test]
async fn rejected_routed_dns_never_opens_a_native_udp_or_tcp_path() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tcp = tokio::net::TcpListener::bind(udp.local_addr().unwrap())
        .await
        .unwrap();
    let dialer = Arc::new(RejectDialer(AtomicUsize::new(0)));
    for protocol in [DnsProtocol::Udp, DnsProtocol::Tcp] {
        let client = DnsClient::with_dialer(
            vec![DnsEndpoint::new(udp.local_addr().unwrap(), protocol).unwrap()],
            None,
            Arc::new(DnsBudget::new()),
            dialer.clone(),
        )
        .unwrap();
        let error = client.exchange(query()).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        client.shutdown().await;
    }
    assert_eq!(dialer.0.load(Ordering::Relaxed), 2);
    assert_eq!(
        udp.try_recv(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(20), tcp.accept())
            .await
            .is_err()
    );
}

struct TruncatedDatagram {
    address: SocketAddr,
    request: Option<Message>,
}
impl DnsDatagram for TruncatedDatagram {
    fn send<'a>(&'a mut self, wire: &'a [u8]) -> DnsFuture<'a, usize> {
        Box::pin(async move {
            self.request = Some(decode_message(wire)?);
            Ok(wire.len())
        })
    }
    fn recv<'a>(&'a mut self, buffer: &'a mut [u8]) -> DnsFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            let request = self.request.as_ref().unwrap();
            let mut response = Message::response(request.id, request.op_code);
            response.metadata.truncation = true;
            response.queries = request.queries.clone();
            let wire = response.to_vec().unwrap();
            buffer[..wire.len()].copy_from_slice(&wire);
            Ok((wire.len(), self.address))
        })
    }
}

#[derive(Default)]
struct TruncatingDialer {
    calls: StdMutex<Vec<(DnsProtocol, SocketAddr)>>,
    servers: StdMutex<Vec<tokio::task::JoinHandle<()>>>,
}
impl Drop for TruncatingDialer {
    fn drop(&mut self) {
        for server in self.servers.get_mut().unwrap().drain(..) {
            server.abort();
        }
    }
}
impl DnsDialer for TruncatingDialer {
    fn connect_tcp(&self, address: SocketAddr) -> DnsFuture<'_, Box<dyn DnsStream>> {
        self.calls.lock().unwrap().push((DnsProtocol::Tcp, address));
        Box::pin(async move {
            let (client, mut server) = tokio::io::duplex(4096);
            let task = tokio::spawn(async move {
                let size = server.read_u16().await.unwrap() as usize;
                let mut wire = vec![0; size];
                server.read_exact(&mut wire).await.unwrap();
                let request = decode_message(&wire).unwrap();
                let mut response = Message::response(request.id, request.op_code);
                response.queries = request.queries.clone();
                response.add_answer(Record::from_rdata(
                    request.queries[0].name().clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 77))),
                ));
                let wire = response.to_vec().unwrap();
                server.write_u16(wire.len() as u16).await.unwrap();
                server.write_all(&wire).await.unwrap();
            });
            self.servers.lock().unwrap().push(task);
            Ok(Box::new(client) as Box<dyn DnsStream>)
        })
    }
    fn connect_udp(&self, address: SocketAddr) -> DnsFuture<'_, Box<dyn DnsDatagram>> {
        self.calls.lock().unwrap().push((DnsProtocol::Udp, address));
        Box::pin(async move {
            Ok(Box::new(TruncatedDatagram {
                address,
                request: None,
            }) as Box<dyn DnsDatagram>)
        })
    }
}

#[tokio::test]
async fn truncated_routed_udp_gets_a_fresh_tcp_dial_and_restores_request_identity() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let address = "192.0.2.53:53".parse().unwrap();
        let dialer = Arc::new(TruncatingDialer::default());
        let budget = Arc::new(DnsBudget::new());
        let client = DnsClient::with_dialer(
            vec![DnsEndpoint::new(address, DnsProtocol::Udp).unwrap()],
            None,
            budget.clone(),
            dialer.clone(),
        )
        .unwrap();
        let response = client.exchange(query()).await.unwrap();
        assert_eq!(response.id, 1234);
        assert_eq!(
            response.answers[0].data.ip_addr(),
            Some("192.0.2.77".parse().unwrap())
        );
        assert_eq!(
            *dialer.calls.lock().unwrap(),
            [(DnsProtocol::Udp, address), (DnsProtocol::Tcp, address)]
        );
        let servers = std::mem::take(&mut *dialer.servers.lock().unwrap());
        for server in servers {
            server.await.unwrap();
        }
        client.shutdown().await;
        assert_eq!(budget.available_work(), MAX_WORK);
        assert_eq!(budget.routed.available_permits(), MAX_ROUTED_WORK);
    })
    .await
    .unwrap();
}
