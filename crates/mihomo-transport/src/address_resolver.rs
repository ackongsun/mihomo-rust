//! Shared, bounded asynchronous address resolution for TCP routing and dialers.
//!
//! This is a client resolver, not the mihomo DNS service. Work permits stay
//! with owned lookup tasks even if their callers disappear, so repeated
//! connection cancellation cannot bypass the DNS concurrency budget.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_resolver::config::{
    LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts,
};
use hickory_resolver::net::NetError;
use hickory_resolver::{Hosts, Resolver};
use tokio::sync::{oneshot, Mutex as AsyncMutex, Semaphore, TryAcquireError};
use tokio::task::JoinSet;

use crate::dns_provider::DnsConnectionProvider;

const MAXIMUM_LOOKUPS: usize = 16;
const MAXIMUM_ADDRESSES: usize = 64;
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const MAXIMUM_NAME_SERVERS: usize = 16;
const MAXIMUM_SEARCH_DOMAINS: usize = 6;

/// One shared resolver with a fixed work budget, bounded results and owned
/// shutdown. Cloning an Arc to this value does not create another DNS pool.
pub struct AddressResolver {
    budget: Arc<Semaphore>,
    resolver: Mutex<Option<Resolver<DnsConnectionProvider>>>,
    jobs: AsyncMutex<JoinSet<()>>,
}

impl fmt::Debug for AddressResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddressResolver")
            .field("closed", &self.budget.is_closed())
            .field("available_work", &self.budget.available_permits())
            .finish_non_exhaustive()
    }
}

impl AddressResolver {
    /// Load system DNS and hosts once during startup. Initialization errors
    /// propagate; there is no fallback to a public resolver.
    pub fn from_system() -> io::Result<Self> {
        let (config, options) =
            hickory_resolver::system_conf::read_system_conf().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "cannot load system DNS configuration",
                )
            })?;
        let hosts = Hosts::from_system()?;
        Self::from_parts(system_config(config), options, hosts)
    }

    /// Use one explicit UDP/TCP nameserver with the same resource budget.
    /// This constructor does not read system DNS or hosts configuration.
    pub fn from_nameserver(address: SocketAddr) -> io::Result<Self> {
        if address.port() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS server port is zero",
            ));
        }
        let mut server = NameServerConfig::udp_and_tcp(address.ip());
        for connection in &mut server.connections {
            connection.port = address.port();
        }
        let config = ResolverConfig::from_parts(None, Vec::new(), vec![server]);
        Self::from_parts(config, ResolverOpts::default(), Hosts::default())
    }

    fn from_parts(
        config: ResolverConfig,
        mut options: ResolverOpts,
        hosts: Hosts,
    ) -> io::Result<Self> {
        if config.name_servers().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS configuration has no servers",
            ));
        }
        if config.name_servers().len() > MAXIMUM_NAME_SERVERS
            || config
                .name_servers()
                .iter()
                .flat_map(|server| &server.connections)
                .count()
                > MAXIMUM_NAME_SERVERS
            || config.search().len() > MAXIMUM_SEARCH_DOMAINS
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS configuration exceeds resolver capacity",
            ));
        }
        options.cache_size = 0;
        options.num_concurrent_reqs = 1;
        options.max_active_requests = MAXIMUM_LOOKUPS;
        options.attempts = 1;
        options.timeout = LOOKUP_TIMEOUT;
        // This bounded stub uses ordinary UDP/TCP DNS. Keep EDNS disabled on
        // both system and explicit nameservers rather than inheriting defaults.
        options.edns0 = false;
        options.ip_strategy = LookupIpStrategy::Ipv4thenIpv6;
        options.preserve_intermediates = false;
        // Load hosts explicitly above rather than using Hickory's built-in
        // best-effort loader, which intentionally suppresses file errors.
        options.use_hosts_file = ResolveHosts::Never;
        let mut resolver = Resolver::builder_with_config(config, DnsConnectionProvider::default())
            .with_options(options)
            .build()
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "cannot initialize DNS resolver",
                )
            })?;
        resolver.set_hosts(Arc::new(hosts));
        Ok(Self {
            budget: Arc::new(Semaphore::new(MAXIMUM_LOOKUPS)),
            resolver: Mutex::new(Some(resolver)),
            jobs: AsyncMutex::new(JoinSet::new()),
        })
    }

    /// Resolve at most 64 addresses. A saturated budget fails immediately;
    /// callers never join a second, unbounded admission queue.
    pub async fn lookup_ip(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        if self.budget.is_closed() {
            return Err(closed());
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if host.eq_ignore_ascii_case("localhost") {
            return Ok(vec![Ipv4Addr::LOCALHOST.into()]);
        }
        if host.is_empty() || host.len() > 253 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid DNS hostname length",
            ));
        }
        let permit = self
            .budget
            .clone()
            .try_acquire_owned()
            .map_err(|error| match error {
                TryAcquireError::Closed => closed(),
                TryAcquireError::NoPermits => {
                    io::Error::new(io::ErrorKind::WouldBlock, "DNS work budget exhausted")
                }
            })?;
        let (sender, receiver) = oneshot::channel();
        {
            let mut jobs = self.jobs.lock().await;
            while jobs.try_join_next().is_some() {}
            // A permit may have been acquired immediately before shutdown.
            // Recheck under the same lock which shutdown holds while draining.
            if self.budget.is_closed() {
                return Err(closed());
            }
            let resolver = self
                .resolver
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .cloned()
                .ok_or_else(closed)?;
            let hostname = host.to_owned();
            let deadline = tokio::time::Instant::now() + LOOKUP_TIMEOUT;
            jobs.spawn(async move {
                let _permit = permit;
                let result =
                    match tokio::time::timeout_at(deadline, resolver.lookup_ip(hostname)).await {
                        Err(_) => Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "DNS lookup deadline exceeded",
                        )),
                        Ok(Err(error)) => {
                            let kind = match error {
                                NetError::Timeout => io::ErrorKind::TimedOut,
                                NetError::Busy => io::ErrorKind::WouldBlock,
                                _ => io::ErrorKind::NotFound,
                            };
                            Err(io::Error::new(kind, "DNS lookup failed"))
                        }
                        Ok(Ok(lookup)) => {
                            let mut addresses = Vec::new();
                            for address in lookup.iter() {
                                if !addresses.contains(&address) {
                                    addresses.push(address);
                                    if addresses.len() == MAXIMUM_ADDRESSES {
                                        break;
                                    }
                                }
                            }
                            if addresses.is_empty() {
                                Err(io::Error::new(
                                    io::ErrorKind::NotFound,
                                    "DNS lookup returned no addresses",
                                ))
                            } else {
                                Ok(addresses)
                            }
                        }
                    };
                let _ = sender.send(result);
            });
        }
        receiver.await.map_err(|_| closed())?
    }

    /// Close admission, cancel/drain owned queries and release the DNS pool
    /// even when this AddressResolver object remains alive afterwards.
    pub async fn shutdown(&self) {
        self.budget.close();
        // Retain task ownership in self across the await. Concurrent shutdowns
        // serialize, and cancelling one shutdown leaves its aborted tasks for
        // a subsequent caller to finish draining.
        let mut jobs = self.jobs.lock().await;
        let resolver = self
            .resolver
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        jobs.shutdown().await;
        drop(resolver);
    }
}

impl Drop for AddressResolver {
    fn drop(&mut self) {
        self.budget.close();
        // JoinSet's destructor aborts its remaining jobs. They hold only a
        // Hickory clone and their permit, never an Arc<AddressResolver>.
    }
}

fn system_config(config: ResolverConfig) -> ResolverConfig {
    let (domain, search, mut servers) = config.into_parts();
    // Preserve the system-path policy from Hickory 0.25: a negative answer
    // from one configured server does not prevent trying the remaining ones.
    for server in &mut servers {
        server.trust_negative_responses = false;
    }
    ResolverConfig::from_parts(domain, search, servers)
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "address resolver is shut down")
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::op::Message;
    use hickory_resolver::proto::rr::{rdata::A, RData, Record, RecordType};
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Poll;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    #[test]
    fn nameserver_initialization_rejects_missing_servers_and_zero_ports() {
        assert_eq!(
            AddressResolver::from_nameserver("127.0.0.1:0".parse().unwrap())
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput,
        );
        assert!(AddressResolver::from_parts(
            ResolverConfig::from_parts(None, Vec::new(), Vec::new()),
            ResolverOpts::default(),
            Hosts::default(),
        )
        .is_err());
    }

    #[test]
    fn nameserver_capacity_counts_udp_and_tcp_connections_separately() {
        let servers = vec![NameServerConfig::udp_and_tcp(Ipv4Addr::LOCALHOST.into()); 8];
        let at_limit = ResolverConfig::from_parts(None, Vec::new(), servers.clone());
        assert!(
            AddressResolver::from_parts(at_limit, ResolverOpts::default(), Hosts::default())
                .is_ok()
        );
        let mut too_many = servers;
        too_many.push(NameServerConfig::udp_and_tcp(Ipv4Addr::LOCALHOST.into()));
        assert!(AddressResolver::from_parts(
            ResolverConfig::from_parts(None, Vec::new(), too_many),
            ResolverOpts::default(),
            Hosts::default(),
        )
        .is_err());
    }

    #[test]
    fn system_nameservers_keep_untrusted_negative_responses() {
        let server = NameServerConfig::udp_and_tcp(Ipv4Addr::LOCALHOST.into());
        assert!(server.trust_negative_responses);
        let config = system_config(ResolverConfig::from_parts(
            Some("base.test.".parse().unwrap()),
            vec!["search.test.".parse().unwrap()],
            vec![server],
        ));
        assert_eq!(config.domain().unwrap().to_ascii(), "base.test.");
        assert_eq!(config.search()[0].to_ascii(), "search.test.");
        assert_eq!(config.name_servers().len(), 1);
        assert!(!config.name_servers()[0].trust_negative_responses);
        assert_eq!(config.name_servers()[0].connections.len(), 2);
    }

    #[test]
    fn nameserver_options_disable_edns_and_bound_multiplexed_requests() {
        let resolver = AddressResolver::from_nameserver("127.0.0.1:53".parse().unwrap()).unwrap();
        let pool = resolver.resolver.lock().unwrap();
        let options = pool.as_ref().unwrap().options();
        assert!(!options.edns0);
        assert_eq!(options.max_active_requests, MAXIMUM_LOOKUPS);
        assert_eq!(options.cache_size, 0);
        assert_eq!(options.num_concurrent_reqs, 1);
        assert_eq!(options.attempts, 1);
        assert_eq!(options.timeout, LOOKUP_TIMEOUT);
    }

    struct UdpFixture {
        address: SocketAddr,
        queries: Arc<AtomicUsize>,
        task: tokio::task::JoinHandle<()>,
    }

    impl UdpFixture {
        async fn new(answer: bool) -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = socket.local_addr().unwrap();
            let queries = Arc::new(AtomicUsize::new(0));
            let count = queries.clone();
            let task = tokio::spawn(async move {
                let mut packet = vec![0; u16::MAX as usize];
                loop {
                    let (length, peer) = socket.recv_from(&mut packet).await.unwrap();
                    count.fetch_add(1, Ordering::Relaxed);
                    if answer {
                        let request = Message::from_vec(&packet[..length]).unwrap();
                        let reply = response(&request, &[Ipv4Addr::LOCALHOST], false);
                        socket
                            .send_to(&reply.to_vec().unwrap(), peer)
                            .await
                            .unwrap();
                    }
                }
            });
            Self {
                address,
                queries,
                task,
            }
        }
    }

    impl Drop for UdpFixture {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn response(request: &Message, addresses: &[Ipv4Addr], truncated: bool) -> Message {
        let mut reply = Message::response(request.id, request.op_code);
        reply.metadata.recursion_desired = true;
        reply.metadata.recursion_available = true;
        reply.metadata.truncation = truncated;
        for query in &request.queries {
            reply.add_query(query.clone());
            if !truncated && query.query_type() == RecordType::A {
                for address in addresses {
                    reply.add_answer(Record::from_rdata(
                        query.name().clone(),
                        0,
                        RData::A(A(*address)),
                    ));
                }
            }
        }
        reply
    }

    async fn wait_for_admission(resolver: &AddressResolver, available: usize) {
        for _ in 0..1000 {
            if resolver.budget.available_permits() == available {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("DNS job was not admitted");
    }

    #[tokio::test]
    async fn local_dns_answers_and_cache_is_disabled() {
        let fixture = UdpFixture::new(true).await;
        let resolver = AddressResolver::from_nameserver(fixture.address).unwrap();
        for _ in 0..2 {
            assert_eq!(
                resolver.lookup_ip("synthetic.test.").await.unwrap(),
                [IpAddr::V4(Ipv4Addr::LOCALHOST)]
            );
        }
        assert_eq!(fixture.queries.load(Ordering::Relaxed), 2);
        resolver.shutdown().await;
    }

    #[tokio::test]
    async fn one_lookup_does_not_fan_out_udp_retries_after_the_retry_floor() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let resolver =
                Arc::new(AddressResolver::from_nameserver(socket.local_addr().unwrap()).unwrap());
            let owned = resolver.clone();
            let caller = tokio::spawn(async move { owned.lookup_ip("single-send.test.").await });
            let mut packet = [0; 2048];
            let (length, _) = socket.recv_from(&mut packet).await.unwrap();
            assert!(Message::from_vec(&packet[..length]).unwrap().edns.is_none());
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(1)).await;
            tokio::time::resume();
            assert!(
                tokio::time::timeout(Duration::from_millis(50), socket.recv_from(&mut packet))
                    .await
                    .is_err()
            );
            resolver.shutdown().await;
            assert_eq!(
                caller.await.unwrap().unwrap_err().kind(),
                io::ErrorKind::NotConnected
            );
            assert_eq!(resolver.budget.available_permits(), MAXIMUM_LOOKUPS);
        })
        .await
        .expect("one admitted lookup must not create speculative UDP sends");
    }

    #[tokio::test]
    async fn literals_and_builtin_localhost_never_use_dns() {
        let fixture = UdpFixture::new(false).await;
        let resolver = AddressResolver::from_nameserver(fixture.address).unwrap();
        for host in ["localhost", "LOCALHOST", "LocalHost", "127.0.0.1"] {
            assert_eq!(
                resolver.lookup_ip(host).await.unwrap(),
                [IpAddr::V4(Ipv4Addr::LOCALHOST)]
            );
        }
        assert_eq!(
            resolver.lookup_ip("::1").await.unwrap(),
            ["::1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(fixture.queries.load(Ordering::Relaxed), 0);
        resolver.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_caller_cancellation_cannot_release_dns_work_budget() {
        let fixture = UdpFixture::new(false).await;
        let resolver = Arc::new(AddressResolver::from_nameserver(fixture.address).unwrap());
        for index in 0..MAXIMUM_LOOKUPS {
            let owned = resolver.clone();
            let caller =
                tokio::spawn(
                    async move { owned.lookup_ip(&format!("cancel-{index}.test.")).await },
                );
            wait_for_admission(&resolver, MAXIMUM_LOOKUPS - index - 1).await;
            caller.abort();
            assert!(caller.await.unwrap_err().is_cancelled());
        }
        for _ in 0..128 {
            assert_eq!(
                resolver
                    .lookup_ip("over-budget.test.")
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::WouldBlock
            );
        }
        assert_eq!(resolver.budget.available_permits(), 0);
        resolver.shutdown().await;
        assert_eq!(resolver.budget.available_permits(), MAXIMUM_LOOKUPS);
    }

    #[tokio::test(start_paused = true)]
    async fn whole_lookup_deadline_releases_owned_budget() {
        let fixture = UdpFixture::new(false).await;
        let resolver = Arc::new(AddressResolver::from_nameserver(fixture.address).unwrap());
        let owned = resolver.clone();
        let caller = tokio::spawn(async move { owned.lookup_ip("deadline.test.").await });
        wait_for_admission(&resolver, MAXIMUM_LOOKUPS - 1).await;
        tokio::time::advance(LOOKUP_TIMEOUT + Duration::from_secs(1)).await;
        assert_eq!(
            caller.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(resolver.budget.available_permits(), MAXIMUM_LOOKUPS);
        resolver.shutdown().await;
    }

    #[tokio::test]
    async fn truncated_udp_uses_tcp_caps_results_and_shutdown_closes_idle_pool() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let udp = UdpSocket::bind(address).await.unwrap();
        let udp_task = tokio::spawn(async move {
            let mut packet = vec![0; u16::MAX as usize];
            loop {
                let (length, peer) = udp.recv_from(&mut packet).await.unwrap();
                let request = Message::from_vec(&packet[..length]).unwrap();
                let reply = response(&request, &[], true).to_vec().unwrap();
                udp.send_to(&reply, peer).await.unwrap();
            }
        });
        let (closed, closed_rx) = oneshot::channel();
        let tcp_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let length = stream.read_u16().await.unwrap();
            let mut packet = vec![0; usize::from(length)];
            stream.read_exact(&mut packet).await.unwrap();
            let request = Message::from_vec(&packet).unwrap();
            let addresses: Vec<_> = (1..=70)
                .map(|index| Ipv4Addr::new(192, 0, 2, index))
                .collect();
            let reply = response(&request, &addresses, false).to_vec().unwrap();
            stream
                .write_u16(u16::try_from(reply.len()).unwrap())
                .await
                .unwrap();
            stream.write_all(&reply).await.unwrap();
            // Keep the DNS TCP connection open after its successful response.
            // The resolver object itself remains alive across shutdown below.
            let eof = stream.read(&mut [0; 1]).await.unwrap();
            let _ = closed.send(eof);
        });
        let resolver = AddressResolver::from_nameserver(address).unwrap();
        let addresses = resolver.lookup_ip("many-answers.test.").await.unwrap();
        assert_eq!(addresses.len(), MAXIMUM_ADDRESSES);
        assert_eq!(addresses[0], IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        resolver.shutdown().await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), closed_rx)
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(
            resolver.lookup_ip("localhost").await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        tcp_task.await.unwrap();
        udp_task.abort();
    }

    #[tokio::test]
    async fn concurrent_truncated_lookups_close_every_pooled_tcp_connection_on_shutdown() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let udp = UdpSocket::bind(address).await.unwrap();
            let udp_task = tokio::spawn(async move {
                let mut packet = [0; 2048];
                loop {
                    let (length, peer) = udp.recv_from(&mut packet).await.unwrap();
                    let request = Message::from_vec(&packet[..length]).unwrap();
                    udp.send_to(&response(&request, &[], true).to_vec().unwrap(), peer).await.unwrap();
                }
            });
            let accepted = Arc::new(AtomicUsize::new(0));
            let closed = Arc::new(AtomicUsize::new(0));
            let answered = Arc::new(AtomicUsize::new(0));
            let tcp_accepted = accepted.clone();
            let tcp_closed = closed.clone();
            let tcp_answered = answered.clone();
            let (stop, stopped) = oneshot::channel();
            let tcp_task = tokio::spawn(async move {
                let mut connections = JoinSet::new();
                tokio::pin!(stopped);
                loop {
                    tokio::select! {
                        _ = &mut stopped => break,
                        result = connections.join_next(), if !connections.is_empty() => {
                            result.unwrap().unwrap();
                        }
                        connection = listener.accept() => {
                            let (mut stream, _) = connection.unwrap();
                            assert!(tcp_accepted.fetch_add(1, Ordering::Relaxed) < MAXIMUM_LOOKUPS);
                            let closed = tcp_closed.clone();
                            let answered = tcp_answered.clone();
                            connections.spawn(async move {
                                let mut packet = [0; 2048];
                                loop {
                                    let high = match stream.read_u8().await {
                                        Ok(byte) => byte,
                                        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                                            closed.fetch_add(1, Ordering::Relaxed);
                                            return;
                                        }
                                        Err(error) => panic!("TCP DNS connection must close with EOF: {error}"),
                                    };
                                    let low = stream.read_u8().await.unwrap();
                                    let length = usize::from(u16::from_be_bytes([high, low]));
                                    assert!(length <= packet.len());
                                    stream.read_exact(&mut packet[..length]).await.unwrap();
                                    let request = Message::from_vec(&packet[..length]).unwrap();
                                    let reply = response(&request, &[Ipv4Addr::LOCALHOST], false).to_vec().unwrap();
                                    stream.write_u16(u16::try_from(reply.len()).unwrap()).await.unwrap();
                                    stream.write_all(&reply).await.unwrap();
                                    answered.fetch_add(1, Ordering::Relaxed);
                                }
                            });
                        }
                    }
                }
                while let Some(result) = connections.join_next().await {
                    result.unwrap();
                }
            });
            let resolver = Arc::new(AddressResolver::from_nameserver(address).unwrap());
            let mut lookups = JoinSet::new();
            for index in 0..MAXIMUM_LOOKUPS {
                let owned = resolver.clone();
                lookups.spawn(async move { owned.lookup_ip(&format!("parallel-{index}.test.")).await });
            }
            while let Some(result) = lookups.join_next().await {
                assert_eq!(result.unwrap().unwrap(), [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
            }
            assert_eq!(answered.load(Ordering::Relaxed), MAXIMUM_LOOKUPS);
            let count = accepted.load(Ordering::Relaxed);
            assert!((1..=MAXIMUM_LOOKUPS).contains(&count));
            assert_eq!(closed.load(Ordering::Relaxed), 0, "healthy TCP connections should remain pooled before shutdown");
            resolver.shutdown().await;
            stop.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(2), tcp_task).await.expect("shutdown must close all TCP pool sockets").unwrap();
            assert_eq!(closed.load(Ordering::Relaxed), count);
            assert_eq!(resolver.budget.available_permits(), MAXIMUM_LOOKUPS);
            assert!(resolver.resolver.lock().unwrap().is_none());
            udp_task.abort();
            assert!(udp_task.await.unwrap_err().is_cancelled());
        }).await.expect("parallel TCP fallback and its owned fixtures must stay bounded");
    }

    #[tokio::test]
    async fn shutdown_cancels_pending_receivers_and_rejects_new_work() {
        let fixture = UdpFixture::new(false).await;
        let resolver = Arc::new(AddressResolver::from_nameserver(fixture.address).unwrap());
        let owned = resolver.clone();
        let caller = tokio::spawn(async move { owned.lookup_ip("pending.test.").await });
        wait_for_admission(&resolver, MAXIMUM_LOOKUPS - 1).await;
        resolver.shutdown().await;
        assert_eq!(
            caller.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(resolver.budget.available_permits(), MAXIMUM_LOOKUPS);
        assert_eq!(
            resolver
                .lookup_ip("after-close.test.")
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
        resolver.shutdown().await;
    }

    #[tokio::test]
    async fn dropping_resolver_aborts_jobs_after_their_callers_were_cancelled() {
        let fixture = UdpFixture::new(false).await;
        let resolver = Arc::new(AddressResolver::from_nameserver(fixture.address).unwrap());
        let budget = resolver.budget.clone();
        let owned = resolver.clone();
        let caller = tokio::spawn(async move { owned.lookup_ip("drop-owner.test.").await });
        wait_for_admission(&resolver, MAXIMUM_LOOKUPS - 1).await;
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        drop(resolver);
        for _ in 0..1000 {
            if budget.available_permits() == MAXIMUM_LOOKUPS {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(budget.available_permits(), MAXIMUM_LOOKUPS);
        assert!(budget.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_shutdown_still_drains_after_first_shutdown_is_cancelled() {
        let fixture = UdpFixture::new(false).await;
        let resolver = Arc::new(AddressResolver::from_nameserver(fixture.address).unwrap());
        let mut callers = Vec::new();
        for index in 0..MAXIMUM_LOOKUPS {
            let owned = resolver.clone();
            callers.push(tokio::spawn(async move {
                owned.lookup_ip(&format!("shutdown-{index}.test.")).await
            }));
            wait_for_admission(&resolver, MAXIMUM_LOOKUPS - index - 1).await;
        }
        assert_eq!(resolver.budget.available_permits(), 0);

        let mut first = Box::pin(resolver.shutdown());
        let mut second = Box::pin(resolver.shutdown());
        // Poll both without yielding between them. The first aborts the jobs,
        // but this runtime has not yet run their cancellation destructors. The
        // second shutdown must wait rather than observe a replaced empty set.
        std::future::poll_fn(|cx| {
            assert!(first.as_mut().poll(cx).is_pending());
            assert!(second.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(first);
        second.await;

        assert_eq!(resolver.budget.available_permits(), MAXIMUM_LOOKUPS);
        assert!(resolver.budget.is_closed());
        assert_eq!(
            resolver
                .lookup_ip("after-close.test.")
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
        for caller in callers {
            assert_eq!(
                caller.await.unwrap().unwrap_err().kind(),
                io::ErrorKind::NotConnected
            );
        }
        assert!(resolver.resolver.lock().unwrap().is_none());
    }
}
