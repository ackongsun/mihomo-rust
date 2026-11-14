use std::io::{self, Read};
use std::net::IpAddr;
#[cfg(test)]
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::proto::op::{Edns, Message, Query};
use hickory_resolver::proto::rr::{rdata::CNAME, Name};
use hickory_resolver::proto::rr::{RData, Record, RecordType};
use hickory_resolver::Hosts;
use mihomo_common::ResourceEpoch;
use mihomo_config::{Dns, EnhancedMode, Profile};
use mihomo_transport::dns_exchange::{
    DnsBudget, DnsCacheBudget, DnsCacheOptions, DnsClient, DnsClientOptions, DnsDialer,
    DnsEndpoint, DnsFallback, DnsPolicy,
};
use mihomo_transport::AddressResolver;
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::diagnostics::{self, CompileReason};
use crate::fake_filter::{FakeIpFilter, FakeIpFilterPlan};
use crate::policy::PolicyRuleSets;
use crate::redir_host::RedirHostCache;
use crate::{CompiledDns, FakeIpPool};

#[derive(Default)]
pub struct DnsRuntimeResources {
    pub geoip: Option<Arc<mihomo_geodata::CountryMatcher>>,
    pub geosite: Option<Arc<mihomo_geodata::geosite::GeoSiteCatalog>>,
    pub dialer: Option<Arc<dyn DnsDialer>>,
    pub rule_sets: Option<Arc<dyn PolicyRuleSets>>,
    pub tls: Option<Arc<mihomo_transport::TlsClient>>,
    /// Share the process write epoch when preparing a replacement runtime.
    /// Standalone runtimes retain an independently active epoch by default.
    pub resource_epoch: Option<ResourceEpoch>,
    /// Read and validate persistence during preparation without creating or
    /// replacing the shared file. The owner starts writes after publication.
    pub defer_persistence: bool,
    /// Share live mappings and the allocation cursor across compatible runtime
    /// generations. The owner must also share its resource epoch chain, defer
    /// persistence until publication, and stop retired persistence writers.
    /// Filters and upstream clients remain private to each DNS runtime.
    pub inherited_fake_ip_pool: Option<Arc<FakeIpPool>>,
}

fn upstream_texts(config: &Dns) -> impl Iterator<Item = &String> {
    upstream_roles(config).map(|(_, text)| text)
}

fn upstream_roles(config: &Dns) -> impl Iterator<Item = (&'static str, &String)> {
    config
        .nameserver
        .iter()
        .map(|text| ("dns.nameserver", text))
        .chain(
            config
                .proxy_server_nameserver
                .iter()
                .map(|text| ("dns.proxy-server-nameserver", text)),
        )
        .chain(
            config
                .direct_nameserver
                .iter()
                .map(|text| ("dns.direct-nameserver", text)),
        )
        .chain(config.fallback.iter().map(|text| ("dns.fallback", text)))
        .chain(
            config
                .default_nameserver
                .iter()
                .map(|text| ("dns.default-nameserver", text)),
        )
        .chain(
            config
                .nameserver_policy
                .0
                .iter()
                .flat_map(|(_, servers)| servers)
                .map(|text| ("dns.nameserver-policy", text)),
        )
        .chain(
            config
                .proxy_server_nameserver_policy
                .0
                .iter()
                .flat_map(|(_, servers)| servers)
                .map(|text| ("dns.proxy-server-nameserver-policy", text)),
        )
}

pub struct DnsRuntime {
    custom_hosts: mihomo_config::Hosts,
    config: Arc<Dns>,
    main: Arc<DnsClient>,
    proxy: Arc<DnsClient>,
    direct: Arc<DnsClient>,
    route_resolver: Arc<AddressResolver>,
    proxy_resolver: Arc<AddressResolver>,
    direct_resolver: Arc<AddressResolver>,
    bootstrap: Option<(Arc<DnsClient>, Arc<AddressResolver>)>,
    hosts: Arc<Hosts>,
    filter: FakeIpFilter,
    pool: Option<Arc<FakeIpPool>>,
    mapping: Option<RedirHostCache>,
    persistence: Option<PathBuf>,
    resource_epoch: ResourceEpoch,
    closed: AtomicBool,
}

impl DnsRuntime {
    /// Whether these upstream definitions need verified TLS. This query does
    /// not validate configuration, load trust, or initialize a runtime. Owners
    /// should call it only for DNS configurations they intend to initialize.
    pub fn requires_tls(config: &Dns) -> bool {
        upstream_texts(config)
            .any(|text| text.starts_with("https://") || text.starts_with("tls://"))
    }

    pub fn from_config(config: &Dns, profile: &Profile, directory: &Path) -> io::Result<Arc<Self>> {
        Self::from_config_with_geoip(config, profile, directory, None)
    }

    /// Pure configuration compilation; performs no resource IO.
    pub fn validate(config: &Dns) -> io::Result<()> {
        config.validate().map_err(|error| {
            diagnostics::from_config_error(error, "dns", io::ErrorKind::InvalidInput)
        })?;
        if !config.enable {
            return Ok(());
        }
        if let Some(listen) = config.listen_address().map_err(|error| {
            diagnostics::from_config_error(error, "dns.listen", io::ErrorKind::InvalidInput)
        })? {
            for (field, endpoint) in upstream_roles(config) {
                let endpoint = DnsEndpoint::parse(endpoint).map_err(|error| {
                    diagnostics::context(error, field, CompileReason::InvalidEndpoint)
                })?;
                crate::compiled::validate_listener(&endpoint, listen).map_err(|error| {
                    diagnostics::context(error, field, CompileReason::ListenerLoop)
                })?;
            }
        }
        FakeIpFilterPlan::validate(config)?;
        Ok(())
    }

    pub fn from_config_with_geoip(
        config: &Dns,
        profile: &Profile,
        directory: &Path,
        geoip: Option<Arc<mihomo_geodata::CountryMatcher>>,
    ) -> io::Result<Arc<Self>> {
        Self::from_config_with_dialer(config, profile, directory, geoip, None)
    }

    pub fn from_config_with_dialer(
        config: &Dns,
        profile: &Profile,
        directory: &Path,
        geoip: Option<Arc<mihomo_geodata::CountryMatcher>>,
        dialer: Option<Arc<dyn DnsDialer>>,
    ) -> io::Result<Arc<Self>> {
        Self::from_config_with_resources(
            config,
            profile,
            directory,
            DnsRuntimeResources {
                geoip,
                dialer,
                ..Default::default()
            },
        )
    }

    pub fn from_config_with_resources(
        config: &Dns,
        profile: &Profile,
        directory: &Path,
        resources: DnsRuntimeResources,
    ) -> io::Result<Arc<Self>> {
        let compiled = CompiledDns::compile(config)?;
        Self::from_compiled_with_resources(&compiled, profile, directory, resources)
    }

    /// Bind resources to the exact definitions retained by pure compilation.
    /// Mutable clients, caches, budgets and lifecycle state belong to this new
    /// runtime; the plan retains none of the supplied resource owners.
    pub fn from_compiled_with_resources(
        compiled: &CompiledDns,
        profile: &Profile,
        directory: &Path,
        resources: DnsRuntimeResources,
    ) -> io::Result<Arc<Self>> {
        Self::bind_resources(compiled, profile, directory, resources)
            .map_err(|error| diagnostics::context(error, "dns", CompileReason::ResourceBinding))
    }

    fn bind_resources(
        compiled: &CompiledDns,
        profile: &Profile,
        directory: &Path,
        mut resources: DnsRuntimeResources,
    ) -> io::Result<Arc<Self>> {
        let config = compiled.config();
        let mode = compiled.mode;
        let fake = compiled.fake_range.is_some();
        // Bind immutable filter resources before any pool/persistence IO. A
        // failed replacement must not flush the inherited live mapping pool.
        let filter = compiled
            .filter
            .bind(resources.geosite.clone(), resources.rule_sets.clone())?;
        let inherited_fake_ip_pool = resources.inherited_fake_ip_pool.take();
        if let Some(pool) = &inherited_fake_ip_pool {
            if compiled.fake_range != Some(pool.range()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "incompatible live Fake-IP pool for DNS runtime",
                ));
            }
        }
        let resource_epoch = resources
            .resource_epoch
            .take()
            .unwrap_or_else(ResourceEpoch::active);
        let defer_persistence = resources.defer_persistence;
        let policy = Arc::new(compiled.policy.bind(
            resources.rule_sets.clone(),
            resources.geosite.clone(),
            true,
        )?);
        let proxy_policy = Arc::new(
            compiled
                .proxy_policy
                .bind(resources.rule_sets, resources.geosite.clone(), true)
                .map_err(diagnostics::proxy_policy)?,
        );
        let fallback_filter = compiled
            .fallback_filter
            .as_ref()
            .map(|filter| {
                filter
                    .bind(resources.geoip, resources.geosite)
                    .map(Arc::new)
            })
            .transpose()?;
        let budget = Arc::new(DnsBudget::new());
        let cache = DnsCacheOptions {
            capacity: config.cache_capacity(),
            budget: Arc::new(DnsCacheBudget::new()),
        };
        // Root DNS sockets use literal endpoints and cannot inherit policy,
        // routing or Fake-IP. Names of other DNS servers still honor hosts.
        let bootstrap = if config.default_nameserver.is_empty() {
            None
        } else {
            let client = Arc::new(DnsClient::with_options(
                compiled.bootstrap.clone(),
                None,
                budget.clone(),
                None,
                DnsClientOptions {
                    cache: Some(cache.clone()),
                    ..Default::default()
                },
            )?);
            let mut resolver = AddressResolver::from_dns_client_with_hosts(
                client.clone(),
                Arc::new(Hosts::default()),
                config.ipv6,
            )?
            .with_custom_hosts(compiled.hosts.clone());
            if let Some(range) = compiled.bootstrap_forbidden_range {
                resolver.forbid_fake_ipv4(range);
            }
            Some((client, Arc::new(resolver)))
        };
        let tls = if compiled.requires_tls() {
            Some(match resources.tls.take() {
                Some(tls) => tls,
                None => Arc::new(mihomo_transport::TlsClient::from_system(true)?),
            })
        } else {
            None
        };
        let options = |selected: Option<Arc<dyn DnsPolicy>>| DnsClientOptions {
            bootstrap: bootstrap.as_ref().map(|(_, resolver)| resolver.clone()),
            tls: tls.clone(),
            policy: selected,
            cache: Some(cache.clone()),
        };
        let main_policy = (!policy.is_empty()).then(|| policy.clone() as Arc<dyn DnsPolicy>);
        let main_endpoints = compiled.main.clone();
        let fallback = fallback_filter
            .map(|filter| -> io::Result<DnsFallback> {
                Ok(DnsFallback {
                    endpoints: compiled.fallback.clone(),
                    lazy: config.fallback_lazy_query,
                    filter,
                })
            })
            .transpose()?;
        let dialer = if config.respect_rules {
            Some(resources.dialer.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "dns.respect-rules requires a routing-aware DNS initializer",
                )
            })?)
        } else {
            None
        };
        let main = Arc::new(DnsClient::with_options(
            main_endpoints.clone(),
            fallback.clone(),
            budget.clone(),
            dialer,
            options(main_policy.clone()),
        )?);
        let proxy = if config.proxy_server_nameserver.is_empty() {
            if policy.has_rule_sets() {
                // This private role also resolves cold resource/proxy hosts.
                // Available seed rules still apply; missing sets cannot recurse
                // into their own download. Normal service queries retain ready.
                Arc::new(DnsClient::with_options(
                    main_endpoints,
                    fallback,
                    budget.clone(),
                    None,
                    options(Some(Arc::new(policy.for_initial()))),
                )?)
            } else {
                main.clone()
            }
        } else {
            let selected = if proxy_policy.is_empty() {
                None
            } else if proxy_policy.has_rule_sets() {
                Some(Arc::new(proxy_policy.for_initial()) as Arc<dyn DnsPolicy>)
            } else {
                Some(proxy_policy.clone() as Arc<dyn DnsPolicy>)
            };
            Arc::new(DnsClient::with_options(
                compiled.proxy.clone(),
                None,
                budget.clone(),
                None,
                options(selected),
            )?)
        };
        let follows_policy = config.direct_nameserver_follow_policy && !policy.is_empty();
        let direct = if config.direct_nameserver.is_empty() {
            main.clone()
        } else {
            Arc::new(DnsClient::with_options(
                compiled.direct.clone(),
                None,
                budget,
                None,
                options(if follows_policy { main_policy } else { None }),
            )?)
        };
        let mut hosts = Hosts::default();
        if config.use_system_hosts {
            let mut bytes = Vec::new();
            std::fs::File::open("/etc/hosts")
                .and_then(|file| file.take(1024 * 1024 + 1).read_to_end(&mut bytes))
                .map_err(|error| io::Error::new(error.kind(), "cannot load DNS system hosts"))?;
            if bytes.len() > 1024 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DNS system hosts exceed their capacity",
                ));
            }
            hosts
                .read_hosts_conf(bytes.as_slice())
                .map_err(|error| io::Error::new(error.kind(), "cannot parse DNS system hosts"))?;
        }
        let hosts = Arc::new(hosts);
        let mapping = matches!(mode, Some(EnhancedMode::RedirHost)).then(RedirHostCache::new);
        let fake_range = compiled.fake_range;
        let resolver_for = |client: Arc<DnsClient>| -> io::Result<Arc<AddressResolver>> {
            let mut resolver =
                AddressResolver::from_dns_client_with_hosts(client, hosts.clone(), config.ipv6)?
                    .with_custom_hosts(compiled.hosts.clone());
            if let Some(range) = fake_range {
                resolver.forbid_fake_ipv4(range);
            }
            Ok(Arc::new(resolver))
        };
        let route_resolver = resolver_for(main.clone())?;
        let proxy_resolver = if Arc::ptr_eq(&main, &proxy) {
            route_resolver.clone()
        } else {
            resolver_for(proxy.clone())?
        };
        let direct_resolver = if Arc::ptr_eq(&main, &direct) {
            route_resolver.clone()
        } else if Arc::ptr_eq(&proxy, &direct) {
            proxy_resolver.clone()
        } else {
            resolver_for(direct.clone())?
        };
        let persistence = (fake && profile.store_fake_ip).then(|| directory.join("fake-ip-cache"));
        let pool = if fake {
            let range = compiled
                .fake_range
                .expect("active Fake-IP plan has a range");
            let pool = match inherited_fake_ip_pool {
                Some(pool) => pool,
                None => Arc::new(match &persistence {
                    Some(path) => FakeIpPool::load(range, path)?,
                    None => FakeIpPool::new(range)?,
                }),
            };
            if let Some(path) = persistence.as_ref().filter(|_| !defer_persistence) {
                resource_epoch.with_current(|| pool.flush(path))?;
            }
            Some(pool)
        } else {
            None
        };
        Ok(Arc::new(Self {
            config: compiled.config.clone(),
            main,
            proxy,
            direct,
            route_resolver,
            proxy_resolver,
            direct_resolver,
            bootstrap,
            hosts,
            custom_hosts: compiled.hosts.clone(),
            filter,
            pool,
            mapping,
            persistence,
            resource_epoch,
            closed: AtomicBool::new(false),
        }))
    }

    pub fn pool(&self) -> Option<&Arc<FakeIpPool>> {
        self.pool.as_ref()
    }
    /// Recover a client-facing DNS name without changing its real IP address.
    /// Entries are bounded and expire without extending TTL on lookup.
    pub fn mapped_host(&self, ip: IpAddr) -> Option<String> {
        self.mapping.as_ref().and_then(|mapping| mapping.get(ip))
    }
    pub fn route_resolver(&self) -> &AddressResolver {
        &self.route_resolver
    }
    pub fn proxy_resolver(&self) -> &AddressResolver {
        &self.proxy_resolver
    }
    pub fn direct_resolver(&self) -> &AddressResolver {
        &self.direct_resolver
    }
    pub fn has_persistence(&self) -> bool {
        self.persistence.is_some()
    }
    pub fn direct_overrides_main(&self) -> bool {
        !Arc::ptr_eq(&self.direct, &self.main)
    }

    pub async fn answer(&self, request: Message) -> io::Result<Message> {
        self.validate_question(&request)?;
        let query = &request.queries[0];
        let host = query.name().to_ascii();
        let host = host.trim_end_matches('.');
        if self.config.use_hosts {
            if query.query_type() == RecordType::CNAME {
                if let Some(alias) = self.custom_hosts.first_alias(host) {
                    let mut response = empty_answer(&request);
                    response.add_answer(Record::from_rdata(
                        query.name().clone(),
                        10,
                        RData::CNAME(CNAME(
                            Name::from_ascii(format!("{alias}.")).map_err(|_| invalid_options())?,
                        )),
                    ));
                    return Ok(response);
                }
            }
            if matches!(query.query_type(), RecordType::A | RecordType::AAAA) {
                match self.custom_hosts.lookup(host) {
                    Some(mihomo_config::HostMatch::Addresses(addresses)) => {
                        let mut response = empty_answer(&request);
                        for address in addresses {
                            let data = match (query.query_type(), address) {
                                (RecordType::A, IpAddr::V4(ip)) => RData::A((*ip).into()),
                                (RecordType::AAAA, IpAddr::V6(ip)) => RData::AAAA((*ip).into()),
                                _ => continue,
                            };
                            response.add_answer(Record::from_rdata(query.name().clone(), 10, data));
                        }
                        self.remember_answer(&request, &response, true);
                        return Ok(response);
                    }
                    Some(mihomo_config::HostMatch::Alias(alias)) => {
                        let name =
                            Name::from_ascii(format!("{alias}.")).map_err(|_| invalid_options())?;
                        let mut canonical_request = request.clone();
                        canonical_request.queries[0].set_name(name.clone());
                        let mut response = self.answer_without_custom(canonical_request).await?;
                        if response.answers.len() >= 64 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "DNS hosts answer exceeds its capacity",
                            ));
                        }
                        response.answers.insert(
                            0,
                            Record::from_rdata(query.name().clone(), 10, RData::CNAME(CNAME(name))),
                        );
                        response.metadata.id = request.id;
                        response.queries = request.queries.clone();
                        self.remember_answer(&request, &response, false);
                        return Ok(response);
                    }
                    None => {}
                }
            }
        }
        self.answer_without_custom(request).await
    }

    fn validate_question(&self, request: &Message) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "DNS runtime is shut down",
            ));
        }
        if request.queries.len() != 1 {
            return Err(invalid_options());
        }
        let query = &request.queries[0];
        if query.query_class() != hickory_resolver::proto::rr::DNSClass::IN {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "DNS question class is unsupported",
            ));
        }
        Ok(())
    }

    async fn answer_without_custom(&self, request: Message) -> io::Result<Message> {
        self.validate_question(&request)?;
        let query = &request.queries[0];
        let host = query.name().to_ascii();
        if self.config.use_hosts
            && self.config.use_system_hosts
            && matches!(query.query_type(), RecordType::A | RecordType::AAAA)
        {
            let a = Query::query(query.name().clone(), RecordType::A);
            let aaaa = Query::query(query.name().clone(), RecordType::AAAA);
            if self.hosts.lookup_static_host(&a).is_some()
                || self.hosts.lookup_static_host(&aaaa).is_some()
            {
                let mut response = empty_answer(&request);
                if let Some(records) = self.hosts.lookup_static_host(query) {
                    for record in records.answers().iter().take(65) {
                        if response.answers.len() == 64 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "DNS hosts answer exceeds its capacity",
                            ));
                        }
                        let mut record = record.clone();
                        record.ttl = 10;
                        response.add_answer(record);
                    }
                }
                self.remember_answer(&request, &response, true);
                return Ok(response);
            }
        }
        if let Some(pool) = &self.pool {
            if matches!(
                query.query_type(),
                RecordType::A | RecordType::AAAA | RecordType::HTTPS | RecordType::SVCB
            ) && self.filter.should_fake_query(query.name(), &host)?
            {
                match query.query_type() {
                    RecordType::A => {
                        let address = pool.allocate(&host)?;
                        let mut response = empty_answer(&request);
                        response.add_answer(Record::from_rdata(
                            query.name().clone(),
                            self.config.fake_ip_ttl.max(1),
                            RData::A(address.into()),
                        ));
                        return Ok(response);
                    }
                    RecordType::AAAA | RecordType::HTTPS | RecordType::SVCB => {
                        return Ok(empty_suppressed(&request));
                    }
                    _ => {}
                }
            }
        }
        if !self.config.ipv6 && query.query_type() == RecordType::AAAA {
            return Ok(empty_suppressed(&request));
        }
        let mut response = self.main.exchange(request.clone()).await?;
        response.metadata.id = request.id;
        response.metadata.message_type = hickory_resolver::proto::op::MessageType::Response;
        response.metadata.recursion_desired = request.recursion_desired;
        response.metadata.checking_disabled = request.checking_disabled;
        response.metadata.authoritative = true;
        response.queries = request.queries.clone();
        add_edns_if_missing(&request, &mut response);
        self.remember_answer(&request, &response, false);
        Ok(response)
    }

    fn remember_answer(&self, request: &Message, response: &Message, hosts: bool) {
        if let Some(mapping) = &self.mapping {
            mapping.observe(request, response, hosts);
        }
    }

    /// Exactly one writer is owned by this future. DNS changes only mark the
    /// finite pool dirty; no query spawns a filesystem task or enqueues a save.
    pub async fn serve_persistence(
        self: Arc<Self>,
        mut stopped: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let (Some(pool), Some(path)) = (&self.pool, &self.persistence) else {
            while !*stopped.borrow_and_update() {
                if stopped.changed().await.is_err() {
                    break;
                }
            }
            return Ok(());
        };
        let mut writer = JoinSet::new();
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        while !*stopped.borrow_and_update() {
            tokio::select! {
                changed=stopped.changed()=> {if changed.is_err() || *stopped.borrow_and_update(){break;}},
                result=writer.join_next(),if !writer.is_empty()=>{result.ok_or_else(||io::Error::other("DNS cache writer disappeared"))?.map_err(|_|io::Error::other("DNS cache writer failed"))??;},
                _=interval.tick(),if writer.is_empty()=> {
                    if pool.is_dirty() {let pool=pool.clone();let path=path.clone();let epoch=self.resource_epoch.clone();writer.spawn_blocking(move||epoch.with_current(||pool.flush(path)));}
                }
            }
        }
        while let Some(result) = writer.join_next().await {
            result.map_err(|_| io::Error::other("DNS cache writer failed"))??;
        }
        Ok(())
    }

    pub async fn flush_final(self: &Arc<Self>) -> io::Result<()> {
        let (Some(pool), Some(path)) = (&self.pool, &self.persistence) else {
            return Ok(());
        };
        let pool = pool.clone();
        let path = path.clone();
        let epoch = self.resource_epoch.clone();
        tokio::task::spawn_blocking(move || epoch.with_current(|| pool.flush(path)))
            .await
            .map_err(|_| io::Error::other("DNS cache writer failed"))?
    }

    pub async fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        self.route_resolver.shutdown().await;
        self.proxy_resolver.shutdown().await;
        self.direct_resolver.shutdown().await;
        self.main.shutdown().await;
        self.proxy.shutdown().await;
        self.direct.shutdown().await;
        if let Some((client, resolver)) = &self.bootstrap {
            resolver.shutdown().await;
            client.shutdown().await;
        }
    }
}

pub(super) fn empty_answer(request: &Message) -> Message {
    let mut response = Message::response(request.id, request.op_code);
    response.metadata.recursion_desired = request.recursion_desired;
    response.metadata.checking_disabled = request.checking_disabled;
    response.metadata.authoritative = true;
    response.metadata.recursion_available = true;
    response.queries = request.queries.clone();
    response.edns = request.edns.clone();
    response
}
fn empty_suppressed(request: &Message) -> Message {
    let mut response = empty_answer(request);
    response.edns = None;
    add_edns_if_missing(request, &mut response);
    response
}
pub(super) fn add_edns_if_missing(request: &Message, response: &mut Message) {
    if response.edns.is_none() {
        if let Some(original) = &request.edns {
            let mut edns = Edns::new();
            edns.set_max_payload(1232);
            edns.set_dnssec_ok(original.flags().dnssec_ok);
            response.set_edns(edns);
        }
    }
}
fn invalid_options() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid or unsupported DNS options",
    )
}

#[cfg(test)]
mod tests {
    include!("runtime_tests.rs");
}

#[cfg(test)]
#[path = "hosts_bootstrap_tests.rs"]
mod hosts_bootstrap_tests;

#[cfg(test)]
mod fallback_tests {
    include!("fallback_tests.rs");
}

#[cfg(test)]
#[path = "dns_roles_advanced_tests.rs"]
mod advanced_roles_tests;

#[cfg(test)]
#[path = "runtime_epoch_tests.rs"]
mod epoch_tests;

#[cfg(test)]
#[path = "runtime_handoff_tests.rs"]
mod handoff_tests;
