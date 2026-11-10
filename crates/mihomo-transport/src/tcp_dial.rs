//! Destination-aware TCP dialing.
//!
//! IP literals connect directly; domains use the shared bounded async address
//! resolver. Every socket connect takes a SocketAddr so no hidden OS resolver
//! job can outlive a cancelled data-plane connection.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use mihomo_common::Destination;
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::AddressResolver;

const MAXIMUM_ATTEMPTS: usize = 2;
const ATTEMPT_STAGGER: Duration = Duration::from_millis(250);
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);

/// Connect to `destination:port`.
///
/// Port zero is rejected with [`io::ErrorKind::InvalidInput`]. A [`Destination::Ip`]
/// connects directly; a [`Destination::Domain`] resolves first (the caller is
/// responsible for any DNS policy).
pub async fn connect_destination(
    resolver: &AddressResolver,
    destination: &Destination,
    port: u16,
) -> io::Result<TcpStream> {
    if port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination port is zero",
        ));
    }
    let addresses = match destination {
        Destination::Ip(ip) => vec![SocketAddr::new(*ip, port)],
        Destination::Domain(name) => resolver
            .lookup_ip(name)
            .await?
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect(),
    };
    let stream = connect_addresses(addresses, TcpStream::connect).await?;
    crate::tcp_liveness::configure(&stream)?;
    Ok(stream)
}

/// Keep at most two temporary socket attempts alive. A pending first address
/// must not consume the caller's entire setup deadline before a later usable
/// address is tried. This is bounded address fallback, not an IP-family policy.
async fn connect_addresses<F, Fut>(
    addresses: Vec<SocketAddr>,
    mut connect: F,
) -> io::Result<TcpStream>
where
    F: FnMut(SocketAddr) -> Fut + Send,
    Fut: Future<Output = io::Result<TcpStream>> + Send + 'static,
{
    let mut addresses = addresses.into_iter().peekable();
    let mut attempts = JoinSet::new();
    let mut next_start = Instant::now();
    let mut refill = true;
    let mut last_error = io::Error::new(io::ErrorKind::NotFound, "no TCP addresses available");
    loop {
        if attempts.len() < MAXIMUM_ATTEMPTS
            && addresses.peek().is_some()
            && (attempts.is_empty() || refill || Instant::now() >= next_start)
        {
            let address = addresses.next().expect("candidate was checked above");
            let future = connect(address);
            let deadline = Instant::now() + ATTEMPT_TIMEOUT;
            attempts.spawn(async move {
                tokio::time::timeout_at(deadline, future)
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "TCP address attempt timed out")
                    })?
            });
            next_start = Instant::now() + ATTEMPT_STAGGER;
            refill = false;
            continue;
        }
        if attempts.is_empty() {
            return Err(last_error);
        }
        let can_stagger = attempts.len() < MAXIMUM_ATTEMPTS && addresses.peek().is_some();
        tokio::select! {
            result = attempts.join_next() => {
                match result {
                    Some(Ok(Ok(stream))) => {
                        attempts.shutdown().await;
                        return Ok(stream);
                    }
                    Some(Ok(Err(error))) => last_error = error,
                    Some(Err(_)) => last_error = io::Error::other("TCP address attempt task failed"),
                    None => return Err(last_error),
                }
                // A failed attempt has freed a slot. Fill it immediately
                // rather than imposing the stagger on an already failed path.
                refill = true;
            }
            _ = tokio::time::sleep_until(next_start), if can_stagger => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    fn resolver() -> AddressResolver {
        // All tests below use literals or the built-in localhost mapping.
        // This loopback nameserver is never queried.
        AddressResolver::from_nameserver("127.0.0.1:9".parse().unwrap()).unwrap()
    }

    async fn listener_address() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                drop(stream);
            }
        });
        address
    }

    #[tokio::test]
    async fn connects_ip_literal() {
        let address = listener_address().await;
        let destination = Destination::Ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        let stream = connect_destination(&resolver(), &destination, address.port())
            .await
            .unwrap();
        let peer = stream.peer_addr().unwrap();
        assert_eq!(peer.port(), address.port());
    }

    #[tokio::test]
    async fn connects_local_domain() {
        let address = listener_address().await;
        // The built-in localhost mapping needs no DNS I/O.
        let destination = Destination::Domain("localhost".to_string());
        let stream = connect_destination(&resolver(), &destination, address.port())
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap().port(), address.port());
    }

    #[tokio::test]
    async fn retries_later_dns_addresses_after_a_connect_failure() {
        use hickory_resolver::proto::op::Message;
        use hickory_resolver::proto::rr::{rdata::A, RData, Record};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = AddressResolver::from_nameserver(dns.local_addr().unwrap()).unwrap();
        let server = tokio::spawn(async move {
            let mut packet = vec![0; u16::MAX as usize];
            let (length, peer) = dns.recv_from(&mut packet).await.unwrap();
            let query = Message::from_vec(&packet[..length]).unwrap();
            let question = query.queries[0].clone();
            let mut reply = Message::response(query.id, query.op_code);
            reply.metadata.recursion_desired = true;
            reply.metadata.recursion_available = true;
            reply.add_query(question.clone());
            for ip in [Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::LOCALHOST] {
                reply.add_answer(Record::from_rdata(
                    question.name().clone(),
                    0,
                    RData::A(A(ip)),
                ));
            }
            dns.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
        });
        let stream = tokio::time::timeout(
            Duration::from_secs(2),
            connect_destination(
                &resolver,
                &Destination::Domain("fallback.test.".into()),
                address.port(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), address);
        server.await.unwrap();
        resolver.shutdown().await;
    }

    struct AttemptGuard {
        active: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Drop for AttemptGuard {
        fn drop(&mut self) {
            self.active
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn entered_attempt(
        active: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
        peak: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
        started: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> AttemptGuard {
        use std::sync::atomic::Ordering;
        let count = active.fetch_add(1, Ordering::SeqCst) + 1;
        peak.fetch_max(count, Ordering::SeqCst);
        started.fetch_add(1, Ordering::SeqCst);
        AttemptGuard {
            active: active.clone(),
        }
    }

    async fn wait_count(counter: &std::sync::atomic::AtomicUsize, expected: usize) {
        for _ in 0..1000 {
            if counter.load(std::sync::atomic::Ordering::SeqCst) == expected {
                return;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), expected);
    }

    fn candidates(count: u16) -> Vec<SocketAddr> {
        (1..=count)
            .map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn address_attempts_are_staggered_bounded_and_timed_out() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let (owned_active, owned_peak, owned_started) =
            (active.clone(), peak.clone(), started.clone());
        let task = tokio::spawn(connect_addresses(candidates(4), move |_| {
            let guard = entered_attempt(&owned_active, &owned_peak, &owned_started);
            async move {
                let _guard = guard;
                std::future::pending::<io::Result<TcpStream>>().await
            }
        }));
        wait_count(&started, 1).await;
        tokio::time::advance(Duration::from_millis(249)).await;
        tokio::task::yield_now().await;
        assert_eq!(started.load(Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_millis(2)).await;
        wait_count(&started, 2).await;
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(started.load(Ordering::SeqCst), 2);
        assert_eq!(active.load(Ordering::SeqCst), 2);
        let error = task.await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(started.load(Ordering::SeqCst), 4);
        assert_eq!(peak.load(Ordering::SeqCst), 2);
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_attempts_refill_without_waiting_for_the_stagger() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        let started = Arc::new(AtomicUsize::new(0));
        let count = started.clone();
        let before = tokio::time::Instant::now();
        let error = connect_addresses(candidates(4), move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            async { Err(io::Error::from(io::ErrorKind::ConnectionRefused)) }
        })
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(started.load(Ordering::SeqCst), 4);
        assert_eq!(tokio::time::Instant::now(), before);
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_a_dial_drops_all_pending_attempts() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let (owned_active, owned_peak, owned_started) =
            (active.clone(), peak.clone(), started.clone());
        let task = tokio::spawn(connect_addresses(candidates(8), move |_| {
            let guard = entered_attempt(&owned_active, &owned_peak, &owned_started);
            async move {
                let _guard = guard;
                std::future::pending::<io::Result<TcpStream>>().await
            }
        }));
        wait_count(&started, 1).await;
        tokio::time::advance(Duration::from_millis(251)).await;
        wait_count(&started, 2).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        wait_count(&active, 0).await;
        assert_eq!(started.load(Ordering::SeqCst), 2);
        assert_eq!(peak.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn first_success_cancels_and_drains_the_other_attempt() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let connected = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (_peer, _) = listener.accept().await.unwrap();
        let expected = connected.local_addr().unwrap();
        let mut winner = Some(connected);
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let (owned_active, owned_peak, owned_started) =
            (active.clone(), peak.clone(), started.clone());
        let task = tokio::spawn(connect_addresses(candidates(3), move |address| {
            let guard = entered_attempt(&owned_active, &owned_peak, &owned_started);
            let ready = if address.port() == 2 {
                winner.take()
            } else {
                None
            };
            async move {
                let _guard = guard;
                match ready {
                    Some(stream) => Ok(stream),
                    None => std::future::pending::<io::Result<TcpStream>>().await,
                }
            }
        }));
        wait_count(&started, 1).await;
        tokio::time::advance(Duration::from_millis(251)).await;
        let stream = task.await.unwrap().unwrap();
        assert_eq!(stream.local_addr().unwrap(), expected);
        assert_eq!(started.load(Ordering::SeqCst), 2);
        assert_eq!(peak.load(Ordering::SeqCst), 2);
        assert_eq!(
            active.load(Ordering::SeqCst),
            0,
            "success must drain the loser before returning"
        );
    }

    #[tokio::test]
    async fn rejects_port_zero_before_connecting() {
        let destination = Destination::Ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        let error = connect_destination(&resolver(), &destination, 0)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn fails_when_nothing_listens() {
        let reserved = tokio::net::TcpSocket::new_v4().unwrap();
        reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = reserved.local_addr().unwrap().port();
        let destination = Destination::Ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            connect_destination(&resolver(), &destination, port),
        )
        .await;
        assert!(result.is_err() || result.unwrap().is_err());
    }
}
