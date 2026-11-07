//! Keep one admitted UDP query to one socket. Hickory's default provider
//! starts speculative retries internally; the resolver owner supplies our
//! retry policy, absolute deadline and work budget instead.

use std::net::{IpAddr, SocketAddr};

use hickory_resolver::config::{ConnectionConfig, ProtocolConfig};
use hickory_resolver::net::{runtime::TokioRuntimeProvider, udp::UdpClientStream, NetError};
use hickory_resolver::{ConnectionProvider, PoolContext};

#[derive(Clone, Default)]
pub(crate) struct DnsConnectionProvider(TokioRuntimeProvider);

impl ConnectionProvider for DnsConnectionProvider {
    type Conn = <TokioRuntimeProvider as ConnectionProvider>::Conn;
    type FutureConn = <TokioRuntimeProvider as ConnectionProvider>::FutureConn;
    type RuntimeProvider = TokioRuntimeProvider;

    fn new_connection(
        &self,
        ip: IpAddr,
        config: &ConnectionConfig,
        cx: &PoolContext,
    ) -> Result<Self::FutureConn, NetError> {
        if !matches!(config.protocol, ProtocolConfig::Udp) {
            return self.0.new_connection(ip, config, cx);
        }
        let stream = UdpClientStream::builder(SocketAddr::new(ip, config.port), self.0.clone())
            .with_timeout(Some(cx.options.timeout))
            .with_os_port_selection(cx.options.os_port_selection)
            .avoid_local_ports(cx.options.avoid_local_udp_ports.clone())
            .with_bind_addr(config.bind_addr)
            // Hickory calls this "max_retries", but its loop counts total
            // concurrent send futures, including the initial request.
            .with_max_retries(1);
        Ok(Box::pin(async move { Ok(stream.exchange()) }))
    }

    fn runtime_provider(&self) -> &Self::RuntimeProvider {
        &self.0
    }
}
