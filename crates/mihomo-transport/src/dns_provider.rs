//! Native stub DNS retains its existing bounded Hickory pool. The Raw provider
//! reuses the full-message client's literal upstreams inside the address job,
//! without another spawned exchange job or nested network permit acquisition.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use hickory_resolver::config::{ConnectionConfig, ProtocolConfig};
use hickory_resolver::net::xfer::{DnsExchange, DnsHandle, DnsResponseStream, FirstAnswer};
use hickory_resolver::net::{runtime::TokioRuntimeProvider, udp::UdpClientStream, NetError};
use hickory_resolver::proto::op::{DnsRequest, DnsResponse};
use hickory_resolver::{ConnectionProvider, PoolContext};

use crate::dns_exchange::DnsClient;

#[derive(Clone)]
pub(crate) enum DnsConnectionProvider {
    Native(TokioRuntimeProvider),
    Raw {
        client: Arc<DnsClient>,
        runtime: TokioRuntimeProvider,
    },
}
impl Default for DnsConnectionProvider {
    fn default() -> Self {
        Self::Native(TokioRuntimeProvider::default())
    }
}
impl DnsConnectionProvider {
    pub(crate) fn raw(client: Arc<DnsClient>) -> Self {
        Self::Raw {
            client,
            runtime: TokioRuntimeProvider::default(),
        }
    }
}

#[derive(Clone)]
pub(crate) enum DnsConnection {
    Native(DnsExchange<TokioRuntimeProvider>),
    Raw(Arc<DnsClient>),
}
impl DnsHandle for DnsConnection {
    type Response = DnsResponseStream;
    type Runtime = TokioRuntimeProvider;

    fn send(&self, request: DnsRequest) -> Self::Response {
        match self {
            Self::Native(handle) => {
                let handle = handle.clone();
                Box::pin(async move { handle.send(request).first_answer().await }).into()
            }
            Self::Raw(client) => {
                let client = client.clone();
                Box::pin(async move {
                    let (request, _) = request.into_parts();
                    let response = client.exchange_in_current_task(request).await.map_err(
                        |error| match error.kind() {
                            std::io::ErrorKind::TimedOut => NetError::Timeout,
                            std::io::ErrorKind::WouldBlock => NetError::Busy,
                            _ => NetError::from(error),
                        },
                    )?;
                    DnsResponse::from_message(response).map_err(NetError::from)
                })
                .into()
            }
        }
    }
}

impl ConnectionProvider for DnsConnectionProvider {
    type Conn = DnsConnection;
    type FutureConn = Pin<Box<dyn Future<Output = Result<Self::Conn, NetError>> + Send + 'static>>;
    type RuntimeProvider = TokioRuntimeProvider;

    fn new_connection(
        &self,
        ip: IpAddr,
        config: &ConnectionConfig,
        cx: &PoolContext,
    ) -> Result<Self::FutureConn, NetError> {
        let runtime = match self {
            Self::Native(runtime) => runtime,
            Self::Raw { client, .. } => {
                let client = client.clone();
                return Ok(Box::pin(async move { Ok(DnsConnection::Raw(client)) }));
            }
        };
        if !matches!(config.protocol, ProtocolConfig::Udp) {
            let future = runtime.new_connection(ip, config, cx)?;
            return Ok(Box::pin(
                async move { future.await.map(DnsConnection::Native) },
            ));
        }
        let stream = UdpClientStream::builder(SocketAddr::new(ip, config.port), runtime.clone())
            .with_timeout(Some(cx.options.timeout))
            .with_os_port_selection(cx.options.os_port_selection)
            .avoid_local_ports(cx.options.avoid_local_udp_ports.clone())
            .with_bind_addr(config.bind_addr)
            // Hickory's count includes the initial concurrent send future.
            .with_max_retries(1);
        Ok(Box::pin(async move {
            Ok(DnsConnection::Native(stream.exchange()))
        }))
    }

    fn runtime_provider(&self) -> &Self::RuntimeProvider {
        match self {
            Self::Native(runtime) | Self::Raw { runtime, .. } => runtime,
        }
    }
}
