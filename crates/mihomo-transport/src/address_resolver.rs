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
use ipnet::Ipv4Net;
use mihomo_hosts::{HostMatch, Hosts as CustomHosts};
use tokio::sync::{oneshot, Mutex as AsyncMutex, Semaphore, TryAcquireError};
use tokio::task::JoinSet;

use crate::dns_exchange::DnsClient;
use crate::dns_provider::DnsConnectionProvider;

#[cfg(test)]
#[path = "address_resolver_generation_tests.rs"]
mod generation_tests;

#[cfg(test)]
#[path = "hosts_resolver_tests.rs"]
mod hosts_tests;

const MAXIMUM_LOOKUPS: usize = 16;
const MAXIMUM_ADDRESSES: usize = 64;
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const MAXIMUM_NAME_SERVERS: usize = 16;
const MAXIMUM_SEARCH_DOMAINS: usize = 6;

/// One shared resolver with a fixed work budget, bounded results and owned
/// shutdown. Cloning an Arc to this value does not create another DNS pool.
pub struct AddressResolver {
    budget: Arc<Semaphore>,
    resolver: Mutex<Option<ResolverSlot>>,
    jobs: AsyncMutex<JoinSet<()>>,
    forbidden_fake_ipv4: Option<Ipv4Net>,
    custom_hosts: CustomHosts,
}

struct ResolverSlot {
    resolver: Resolver<DnsConnectionProvider>,
    raw: Option<RawPool>,
}

struct RawPool {
    client: Arc<DnsClient>,
    config: ResolverConfig,
    options: ResolverOpts,
    hosts: Arc<Hosts>,
    generation: u64,
}

impl ResolverSlot {
    fn current(&mut self) -> io::Result<Resolver<DnsConnectionProvider>> {
        if let Some(raw) = &mut self.raw {
            let generation = raw.client.policy_generation();
            if raw.generation != generation {
                // Hickory's active-request singleflight is pool-local even
                // with cache_size=0. Old owned jobs retain their pool clones;
                // new jobs cannot join those old-policy futures.
                self.resolver = build_resolver(
                    raw.config.clone(),
                    raw.options.clone(),
                    raw.hosts.clone(),
                    DnsConnectionProvider::raw(raw.client.clone()),
                )?;
                raw.generation = generation;
            }
        }
        Ok(self.resolver.clone())
    }
}

fn build_resolver(
    config: ResolverConfig,
    options: ResolverOpts,
    hosts: Arc<Hosts>,
    provider: DnsConnectionProvider,
) -> io::Result<Resolver<DnsConnectionProvider>> {
    let mut resolver = Resolver::builder_with_config(config, provider)
        .with_options(options)
        .build()
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot initialize DNS resolver",
            )
        })?;
    resolver.set_hosts(hosts);
    Ok(resolver)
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

    /// Use the service's separately selected proxy/bootstrap role without
    /// synthesizing Fake-IP addresses or loading system DNS/hosts. Hickory
    /// retains CNAME/AAAA semantics; each owned address job has its own CPU
    /// admission and takes a shared network permit only for an actual exchange.
    pub fn from_dns_client(client: Arc<DnsClient>) -> io::Result<Self> {
        Self::from_dns_client_with_hosts(client, Arc::new(Hosts::default()), true)
    }

    /// Reuse the runtime's bounded, startup-loaded hosts table across roles.
    /// Disable AAAA resolution when the DNS runtime's IPv6 option is false.
    pub fn from_dns_client_with_hosts(
        client: Arc<DnsClient>,
        hosts: Arc<Hosts>,
        ipv6: bool,
    ) -> io::Result<Self> {
        // This is one logical Hickory connection. The Raw provider handles the
        // literal endpoints and never opens a socket to this marker address.
        let config = ResolverConfig::from_parts(
            None,
            Vec::new(),
            vec![NameServerConfig::udp(Ipv4Addr::LOCALHOST.into())],
        );
        Self::from_parts_with_provider(
            config,
            ResolverOpts::default(),
            hosts,
            DnsConnectionProvider::raw(client),
            if ipv6 {
                LookupIpStrategy::Ipv4thenIpv6
            } else {
                LookupIpStrategy::Ipv4Only
            },
        )
    }

    fn from_parts(config: ResolverConfig, options: ResolverOpts, hosts: Hosts) -> io::Result<Self> {
        Self::from_parts_with_provider(
            config,
            options,
            Arc::new(hosts),
            DnsConnectionProvider::default(),
            LookupIpStrategy::Ipv4thenIpv6,
        )
    }

    fn from_parts_with_provider(
        config: ResolverConfig,
        mut options: ResolverOpts,
        hosts: Arc<Hosts>,
        provider: DnsConnectionProvider,
        strategy: LookupIpStrategy,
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
        options.ip_strategy = strategy;
        options.preserve_intermediates = false;
        // Load hosts explicitly above rather than using Hickory's built-in
        // best-effort loader, which intentionally suppresses file errors.
        options.use_hosts_file = ResolveHosts::Never;
        let raw = match &provider {
            DnsConnectionProvider::Raw { client, .. } => Some(RawPool {
                client: client.clone(),
                config: config.clone(),
                options: options.clone(),
                hosts: hosts.clone(),
                generation: client.policy_generation(),
            }),
            DnsConnectionProvider::Native(_) => None,
        };
        let resolver = build_resolver(config, options, hosts, provider)?;
        Ok(Self {
            budget: Arc::new(Semaphore::new(MAXIMUM_LOOKUPS)),
            resolver: Mutex::new(Some(ResolverSlot { resolver, raw })),
            jobs: AsyncMutex::new(JoinSet::new()),
            forbidden_fake_ipv4: None,
            custom_hosts: CustomHosts::default(),
        })
    }

    /// Set the generation's immutable hosts table before sharing this resolver.
    /// Alias misses retain this resolver's DNS role and resource budget.
    pub fn with_custom_hosts(mut self, hosts: CustomHosts) -> Self {
        self.custom_hosts = hosts;
        self
    }

    /// Keep real-address roles from resolving back into the runtime's Fake-IP
    /// range. Configure before sharing the resolver; the native default has no
    /// filter and retains its existing address representation.
    pub fn forbid_fake_ipv4(&mut self, range: Ipv4Net) {
        self.forbidden_fake_ipv4 = Some(range);
    }

    /// Resolve at most 64 addresses. A saturated budget fails immediately;
    /// callers never join a second, unbounded admission queue.
    pub async fn lookup_ip(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        if self.budget.is_closed() {
            return Err(closed());
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return allowed_address(ip, self.forbidden_fake_ipv4)
                .map(|ip| vec![ip])
                .ok_or_else(forbidden_answer);
        }
        let host = match self.custom_hosts.lookup(host) {
            Some(HostMatch::Addresses(addresses)) => {
                return bounded_addresses(addresses.iter().copied(), self.forbidden_fake_ipv4);
            }
            Some(HostMatch::Alias(alias)) => alias,
            None => host,
        };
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
                .as_mut()
                .ok_or_else(closed)?
                .current()?;
            let hostname = host.to_owned();
            let forbidden = self.forbidden_fake_ipv4;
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
                        Ok(Ok(lookup)) => bounded_addresses(lookup.iter(), forbidden),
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

fn allowed_address(address: IpAddr, forbidden: Option<Ipv4Net>) -> Option<IpAddr> {
    let Some(range) = forbidden else {
        return Some(address);
    };
    let address = address.to_canonical();
    match address {
        IpAddr::V4(ip) if range.contains(&ip) => None,
        _ => Some(address),
    }
}

fn bounded_addresses(
    source: impl IntoIterator<Item = IpAddr>,
    forbidden: Option<Ipv4Net>,
) -> io::Result<Vec<IpAddr>> {
    let mut addresses = Vec::new();
    let mut filtered = false;
    for address in source {
        let Some(address) = allowed_address(address, forbidden) else {
            filtered = true;
            continue;
        };
        if !addresses.contains(&address) {
            addresses.push(address);
            if addresses.len() == MAXIMUM_ADDRESSES {
                break;
            }
        }
    }
    if addresses.is_empty() && filtered {
        Err(forbidden_answer())
    } else if addresses.is_empty() {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "DNS lookup returned no addresses",
        ))
    } else {
        Ok(addresses)
    }
}

fn forbidden_answer() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "DNS lookup returned only forbidden Fake-IP addresses",
    )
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

    async fn bind_tcp_udp_fixture() -> io::Result<(TcpListener, UdpSocket)> {
        let mut last_collision = io::Error::new(
            io::ErrorKind::AddrInUse,
            "TCP/UDP fixture port allocation exhausted",
        );
        for _ in 0..32 {
            let listener = match TcpListener::bind("127.0.0.1:0").await {
                Ok(listener) => listener,
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                    last_collision = error;
                    continue;
                }
                Err(error) => return Err(error),
            };
            match UdpSocket::bind(listener.local_addr()?).await {
                Ok(udp) => return Ok((listener, udp)),
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                    last_collision = error;
                    drop(listener);
                }
                Err(error) => return Err(error),
            }
        }
        Err(last_collision)
    }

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
        let options = pool.as_ref().unwrap().resolver.options();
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
        let (listener, udp) = bind_tcp_udp_fixture().await.unwrap();
        let address = listener.local_addr().unwrap();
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
            let (listener, udp) = bind_tcp_udp_fixture().await.unwrap();
            let address = listener.local_addr().unwrap();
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

    async fn filter_fixture(addresses: Vec<IpAddr>) -> UdpFixture {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let count = queries.clone();
        let task = tokio::spawn(async move {
            let mut packet = vec![0; u16::MAX as usize];
            loop {
                let (length, peer) = socket.recv_from(&mut packet).await.unwrap();
                count.fetch_add(1, Ordering::Relaxed);
                let request = Message::from_vec(&packet[..length]).unwrap();
                let mut reply = Message::response(request.id, request.op_code);
                reply.metadata.recursion_available = true;
                for query in &request.queries {
                    reply.add_query(query.clone());
                    for address in &addresses {
                        let data = match (query.query_type(), address) {
                            (RecordType::A, IpAddr::V4(ip)) => RData::A(A(*ip)),
                            (RecordType::AAAA, IpAddr::V6(ip)) => {
                                RData::AAAA(hickory_resolver::proto::rr::rdata::AAAA(*ip))
                            }
                            _ => continue,
                        };
                        reply.add_answer(Record::from_rdata(query.name().clone(), 30, data));
                    }
                }
                socket
                    .send_to(&reply.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        UdpFixture {
            address,
            queries,
            task,
        }
    }

    fn filtered_resolver(address: SocketAddr, range: &str) -> (AddressResolver, Arc<DnsClient>) {
        use crate::dns_exchange::{DnsBudget, DnsEndpoint, DnsProtocol};
        let client = Arc::new(
            DnsClient::new(
                vec![DnsEndpoint::new(address, DnsProtocol::Udp).unwrap()],
                Arc::new(DnsBudget::new()),
            )
            .unwrap(),
        );
        let mut resolver = AddressResolver::from_dns_client(client.clone()).unwrap();
        resolver.forbid_fake_ipv4(range.parse().unwrap());
        (resolver, client)
    }

    #[tokio::test]
    async fn fake_ipv4_filter_is_opt_in_and_rejects_only_fake_upstream_answers() {
        let fixture = filter_fixture(vec!["198.18.0.7".parse().unwrap()]).await;
        let native = AddressResolver::from_nameserver(fixture.address).unwrap();
        assert_eq!(
            native.lookup_ip("native-fake.test.").await.unwrap(),
            vec!["198.18.0.7".parse::<IpAddr>().unwrap()]
        );
        native.shutdown().await;
        let (resolver, client) = filtered_resolver(fixture.address, "198.18.0.0/16");
        for _ in 0..2 {
            let error = resolver.lookup_ip("fake-loop.test.").await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                error.to_string(),
                "DNS lookup returned only forbidden Fake-IP addresses"
            );
        }
        assert_eq!(resolver.budget.available_permits(), MAXIMUM_LOOKUPS);
        resolver.shutdown().await;
        client.shutdown().await;
    }

    #[tokio::test]
    async fn fake_ipv4_filter_keeps_real_answers_deduplicated_and_capped_at_sixty_four() {
        let mut addresses = vec![
            "198.18.0.7".parse().unwrap(),
            "203.0.113.1".parse().unwrap(),
        ];
        addresses.extend((1..=70).map(|index| IpAddr::V4(Ipv4Addr::new(203, 0, 113, index))));
        let fixture = filter_fixture(addresses).await;
        let (resolver, client) = filtered_resolver(fixture.address, "198.18.0.0/16");
        let actual = resolver.lookup_ip("mixed.test.").await.unwrap();
        assert_eq!(actual.len(), MAXIMUM_ADDRESSES);
        assert_eq!(actual[0], "203.0.113.1".parse::<IpAddr>().unwrap());
        assert_eq!(
            actual,
            (1..=64)
                .map(|index| IpAddr::V4(Ipv4Addr::new(203, 0, 113, index)))
                .collect::<Vec<_>>()
        );
        resolver.shutdown().await;
        client.shutdown().await;
    }

    #[tokio::test]
    async fn fake_ipv4_filter_catches_mapped_aaaa_and_returns_canonical_real_addresses() {
        let fixture = filter_fixture(vec!["::ffff:198.18.1.7".parse().unwrap()]).await;
        let (resolver, client) = filtered_resolver(fixture.address, "198.18.0.0/16");
        assert_eq!(
            resolver
                .lookup_ip("mapped-fake.test.")
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        resolver.shutdown().await;
        client.shutdown().await;
        let fixture = filter_fixture(vec![
            "::ffff:192.0.2.7".parse().unwrap(),
            "2001:db8::7".parse().unwrap(),
        ])
        .await;
        let (resolver, client) = filtered_resolver(fixture.address, "198.18.0.0/16");
        assert_eq!(
            resolver.lookup_ip("mapped-real.test.").await.unwrap(),
            vec![
                "192.0.2.7".parse::<IpAddr>().unwrap(),
                "2001:db8::7".parse().unwrap()
            ]
        );
        resolver.shutdown().await;
        client.shutdown().await;
    }

    #[tokio::test]
    async fn fake_ipv4_filter_covers_literal_and_localhost_shortcuts_including_default_route() {
        let mut resolver =
            AddressResolver::from_nameserver("127.0.0.1:53".parse().unwrap()).unwrap();
        let mapped = "::ffff:198.18.0.7".parse::<IpAddr>().unwrap();
        assert_eq!(
            resolver.lookup_ip("::ffff:198.18.0.7").await.unwrap(),
            vec![mapped]
        );
        resolver.forbid_fake_ipv4("198.18.0.0/16".parse().unwrap());
        for literal in ["198.18.0.7", "::ffff:198.18.0.7"] {
            assert_eq!(
                resolver.lookup_ip(literal).await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        assert_eq!(
            resolver.lookup_ip("::ffff:192.0.2.7").await.unwrap(),
            vec!["192.0.2.7".parse::<IpAddr>().unwrap()]
        );
        resolver.forbid_fake_ipv4("127.0.0.0/8".parse().unwrap());
        for name in ["localhost", "LOCALHOST", "127.0.0.1"] {
            assert_eq!(
                resolver.lookup_ip(name).await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        resolver.forbid_fake_ipv4("0.0.0.0/0".parse().unwrap());
        for name in ["localhost", "192.0.2.7", "::ffff:192.0.2.7"] {
            assert_eq!(
                resolver.lookup_ip(name).await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        assert_eq!(
            resolver.lookup_ip("::1").await.unwrap(),
            vec!["::1".parse::<IpAddr>().unwrap()]
        );
        resolver.shutdown().await;
    }

    #[tokio::test]
    async fn fake_ipv4_default_route_rejects_all_ipv4_upstream_results() {
        let fixture = filter_fixture(vec![
            "198.18.0.7".parse().unwrap(),
            "192.0.2.7".parse().unwrap(),
        ])
        .await;
        let (resolver, client) = filtered_resolver(fixture.address, "0.0.0.0/0");
        assert_eq!(
            resolver
                .lookup_ip("all-ipv4.test.")
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        resolver.shutdown().await;
        client.shutdown().await;
    }

    async fn ipv6_policy_fixture(
        code: hickory_resolver::proto::op::ResponseCode,
    ) -> (UdpFixture, Arc<Mutex<Vec<RecordType>>>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let types = Arc::new(Mutex::new(Vec::new()));
        let observed = types.clone();
        let queries = Arc::new(AtomicUsize::new(0));
        let count = queries.clone();
        let task = tokio::spawn(async move {
            let mut packet = vec![0; u16::MAX as usize];
            loop {
                let (size, peer) = socket.recv_from(&mut packet).await.unwrap();
                count.fetch_add(1, Ordering::Relaxed);
                let request = Message::from_vec(&packet[..size]).unwrap();
                let mut response = Message::response(request.id, request.op_code);
                response.metadata.recursion_available = true;
                response.metadata.response_code = code;
                for query in &request.queries {
                    observed.lock().unwrap().push(query.query_type());
                    response.add_query(query.clone());
                    if query.query_type() == RecordType::AAAA
                        && code == hickory_resolver::proto::op::ResponseCode::NoError
                    {
                        response.add_answer(Record::from_rdata(
                            query.name().clone(),
                            30,
                            RData::AAAA(hickory_resolver::proto::rr::rdata::AAAA(
                                std::net::Ipv6Addr::LOCALHOST,
                            )),
                        ));
                    }
                }
                socket
                    .send_to(&response.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        (
            UdpFixture {
                address,
                task,
                queries,
            },
            types,
        )
    }

    #[tokio::test]
    async fn raw_ipv6_disabled_never_falls_back_to_aaaa_after_nodata_or_nxdomain() {
        use crate::dns_exchange::{DnsBudget, DnsEndpoint, DnsProtocol};
        use hickory_resolver::proto::op::ResponseCode;
        for code in [ResponseCode::NoError, ResponseCode::NXDomain] {
            let (fixture, types) = ipv6_policy_fixture(code).await;
            let client = Arc::new(
                DnsClient::new(
                    vec![DnsEndpoint::new(fixture.address, DnsProtocol::Udp).unwrap()],
                    Arc::new(DnsBudget::new()),
                )
                .unwrap(),
            );
            let resolver = AddressResolver::from_dns_client_with_hosts(
                client.clone(),
                Arc::new(Hosts::default()),
                false,
            )
            .unwrap();
            assert_eq!(
                resolver
                    .lookup_ip("ipv4-only.test.")
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotFound
            );
            assert_eq!(*types.lock().unwrap(), vec![RecordType::A]);
            resolver.shutdown().await;
            client.shutdown().await;
        }
    }

    #[tokio::test]
    async fn raw_ipv6_enabled_preserves_aaaa_fallback_after_a_nodata() {
        use crate::dns_exchange::{DnsBudget, DnsEndpoint, DnsProtocol};
        let (fixture, types) =
            ipv6_policy_fixture(hickory_resolver::proto::op::ResponseCode::NoError).await;
        let client = Arc::new(
            DnsClient::new(
                vec![DnsEndpoint::new(fixture.address, DnsProtocol::Udp).unwrap()],
                Arc::new(DnsBudget::new()),
            )
            .unwrap(),
        );
        let resolver = AddressResolver::from_dns_client_with_hosts(
            client.clone(),
            Arc::new(Hosts::default()),
            true,
        )
        .unwrap();
        assert_eq!(
            resolver.lookup_ip("ipv6-fallback.test.").await.unwrap(),
            vec!["::1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            *types.lock().unwrap(),
            vec![RecordType::A, RecordType::AAAA]
        );
        resolver.shutdown().await;
        client.shutdown().await;
    }
}
