use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use mihomo_budget::Budget;
use mihomo_config::Config;
use mihomo_core::{RuntimeGenerations, RuntimeSnapshot};
use tokio::net::{TcpListener, TcpSocket};
#[cfg(test)]
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tower::ServiceExt;

use crate::router::{router, router_with_source, HealthConnection};
use crate::streaming::StreamConnection;
use crate::write_timeout::WriteTimeoutIo;
use crate::{ApiSource, ApiState, ConfigReloader, PreparedUi};

const MAX_CONNECTIONS: usize = 32;
const HEADER_BYTES: usize = 8192;
const MAX_HEADERS: usize = 64;

/// A required controller listener. Construction initializes probe trust and
/// binds its socket before startup succeeds; it starts no separate runtime.
pub struct ApiServer {
    listener: TcpListener,
    state: ApiSource,
}

impl ApiServer {
    pub fn bind(
        address: SocketAddr,
        snapshot: Arc<RuntimeSnapshot>,
        config: &Config,
        ui: PreparedUi,
    ) -> io::Result<Self> {
        Self::bind_source(
            address,
            ApiSource::Static(ApiState::new(snapshot, config, ui)?),
        )
    }

    /// Reuse the controller listener and static controller policy while each
    /// HTTP request pins the current runtime generation independently.
    pub fn bind_with_generations(
        address: SocketAddr,
        generations: RuntimeGenerations,
        config: &Config,
        ui: PreparedUi,
    ) -> io::Result<Self> {
        Self::bind_source(
            address,
            ApiSource::with_generations(generations, config, ui)?,
        )
    }

    fn bind_source(address: SocketAddr, state: ApiSource) -> io::Result<Self> {
        let socket = if address.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        socket.set_reuseaddr(true)?;
        socket.bind(address)?;
        Ok(Self {
            listener: socket.listen(MAX_CONNECTIONS as u32)?,
            state,
        })
    }

    /// Connect the service-owned reload admission boundary before serving.
    /// Standalone controllers without this callback keep PUT /configs at 501.
    pub fn with_config_reloader(mut self, reloader: Arc<dyn ConfigReloader>) -> Self {
        self.state = self.state.with_config_reloader(reloader);
        self
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn tcp_listener_addresses(&self) -> io::Result<Vec<SocketAddr>> {
        mihomo_transport::transparent::tcp_listener_addresses(&self.listener)
    }

    /// Ordinary connections have a 30-second absolute lifetime; authenticated
    /// health, provider-update and config-reload requests may extend that to
    /// 35 seconds. Handler timeout only drops the app's observation receipt.
    /// Authenticated streams keep their owner until close or shutdown. All
    /// active connections are aborted and joined on shutdown or accept failure.
    pub async fn serve(self, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        let ui = self.state.ui();
        let stopping_ui = ui.clone();
        let mut sampler = JoinSet::new();
        sampler.spawn(self.state.statistics().run());
        let mut sampling_error = None;
        let app = match self.state {
            ApiSource::Static(state) => router(state),
            source => router_with_source(source),
        };
        let result = mihomo_transport::serve_with_shutdown(
            self.listener,
            Arc::new(Budget::new(MAX_CONNECTIONS)),
            async {
                tokio::select! {
                    _ = shutdown => {}
                    completed = sampler.join_next() => {
                        sampling_error = Some(match completed {
                            Some(Ok(Err(error))) => error,
                            _ => io::Error::other("controller statistics sampler stopped"),
                        });
                    }
                }
                stopping_ui.stop();
            },
            move |socket| {
                let app = app.clone();
                async move {
                    let socket = Arc::new(socket);
                    let health = Arc::new(AtomicBool::new(false));
                    let service_health = health.clone();
                    let streaming = StreamConnection::default();
                    let service_streaming = streaming.clone();
                    let service =
                        service_fn(move |mut request: hyper::Request<hyper::body::Incoming>| {
                            request
                                .extensions_mut()
                                .insert(HealthConnection(service_health.clone()));
                            request.extensions_mut().insert(service_streaming.clone());
                            app.clone().oneshot(request)
                        });
                    let mut builder = http1::Builder::new();
                    builder
                        .max_headers(MAX_HEADERS)
                        .max_header_size(HEADER_BYTES)
                        .max_buf_size(HEADER_BYTES)
                        .half_close(true)
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(5));
                    let connection = builder
                        .serve_connection(
                            TokioIo::new(WriteTimeoutIo::new(
                                mihomo_transport::SharedTcpStream::new(socket.clone()),
                            )),
                            service,
                        )
                        .with_upgrades();
                    tokio::pin!(connection);
                    let started = Instant::now();
                    let operation = async {
                        if tokio::time::timeout_at(
                            started + Duration::from_secs(30),
                            &mut connection,
                        )
                        .await
                        .is_err()
                        {
                            if streaming.active() {
                                let _ = (&mut connection).await;
                            } else if health.load(Ordering::Acquire) {
                                let _ = tokio::time::timeout_at(
                                    started + Duration::from_secs(35),
                                    &mut connection,
                                )
                                .await;
                            }
                        }
                    };
                    tokio::select! {
                        biased;
                        _ = mihomo_transport::wait_for_tcp_error(&socket) => return,
                        _ = operation => {}
                    }
                    if let Some(upgrade) = streaming.take_upgrade() {
                        // Keep the accepted handler and its permit alive for
                        // the upgraded protocol; shutdown aborts and joins it.
                        upgrade.run().await;
                    }
                }
            },
        )
        .await;
        sampler.shutdown().await;
        let cleanup = ui.shutdown().await;
        result
            .and(match sampling_error {
                Some(error) => Err(error),
                None => Ok(()),
            })
            .and(cleanup)
    }
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "streaming_tests.rs"]
mod streaming_tests;

#[cfg(test)]
#[path = "log_stream_tests.rs"]
mod log_stream_tests;

#[cfg(test)]
#[path = "generation_tests.rs"]
mod generation_tests;

#[cfg(test)]
#[path = "server_error_tests.rs"]
mod error_tests;
