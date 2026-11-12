use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use mihomo_config::Config;
use mihomo_core::RuntimeSnapshot;
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tower::ServiceExt;

use crate::router::{router, HealthConnection};
use crate::{ApiState, PreparedUi};

const MAX_CONNECTIONS: usize = 32;
const HEADER_BYTES: usize = 8192;
const MAX_HEADERS: usize = 64;

/// A required controller listener. Construction initializes probe trust and
/// binds its socket before startup succeeds; it starts no separate runtime.
pub struct ApiServer {
    listener: TcpListener,
    state: ApiState,
}

impl ApiServer {
    pub fn bind(
        address: SocketAddr,
        snapshot: Arc<RuntimeSnapshot>,
        config: &Config,
        ui: PreparedUi,
    ) -> io::Result<Self> {
        let state = ApiState::new(snapshot, config, ui)?;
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

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn tcp_listener_addresses(&self) -> io::Result<Vec<SocketAddr>> {
        mihomo_transport::transparent::tcp_listener_addresses(&self.listener)
    }

    /// Ordinary connections have a 30-second absolute lifetime; authenticated
    /// health and provider-update requests may extend that to 35 seconds. All
    /// active connections are aborted and joined on shutdown or accept failure.
    pub async fn serve(self, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        let ui = self.state.ui.clone();
        let stopping_ui = ui.clone();
        let app = router(self.state);
        let result = mihomo_transport::serve_with_shutdown(
            self.listener,
            Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            async move {
                shutdown.await;
                stopping_ui.stop();
            },
            move |socket| {
                let app = app.clone();
                async move {
                    let health = Arc::new(AtomicBool::new(false));
                    let service_health = health.clone();
                    let service =
                        service_fn(move |mut request: hyper::Request<hyper::body::Incoming>| {
                            request
                                .extensions_mut()
                                .insert(HealthConnection(service_health.clone()));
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
                    let connection = builder.serve_connection(TokioIo::new(socket), service);
                    tokio::pin!(connection);
                    let started = Instant::now();
                    if tokio::time::timeout_at(started + Duration::from_secs(30), &mut connection)
                        .await
                        .is_err()
                        && health.load(Ordering::Acquire)
                    {
                        let _ = tokio::time::timeout_at(
                            started + Duration::from_secs(35),
                            &mut connection,
                        )
                        .await;
                    }
                }
            },
        )
        .await;
        let cleanup = ui.shutdown().await;
        result.and(cleanup)
    }
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
