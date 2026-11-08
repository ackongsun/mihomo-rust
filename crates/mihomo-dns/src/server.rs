use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::wire::{prepare_udp, serve_tcp};
use crate::DnsRuntime;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

const WIRE_LIMIT: usize = 65535;
const REQUESTS: usize = 32;
const TCP_CLIENTS: usize = 16;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

pub struct DnsServer {
    udp: UdpSocket,
    tcp: TcpListener,
    runtime: Arc<DnsRuntime>,
    work: Arc<Semaphore>,
    clients: Arc<Semaphore>,
}
impl DnsServer {
    /// Bind both required protocols atomically. The UDP allocation chooses the
    /// port when zero is used by an embedding test; config listen:0 is disabled.
    pub async fn bind(address: SocketAddr, runtime: Arc<DnsRuntime>) -> io::Result<Self> {
        Self::bind_with_budget(address, runtime, Arc::new(Semaphore::new(REQUESTS))).await
    }

    /// Bind using a request budget shared with other DNS inbounds. Shutdown
    /// cancels only this server's work and never closes the shared semaphore.
    pub async fn bind_with_budget(
        address: SocketAddr,
        runtime: Arc<DnsRuntime>,
        work: Arc<Semaphore>,
    ) -> io::Result<Self> {
        Self::bind_with_limits(
            address,
            runtime,
            work,
            Arc::new(Semaphore::new(TCP_CLIENTS)),
        )
        .await
    }

    /// Share both request work and TCP client admission with packet inbounds.
    /// Stopping this listener never closes either caller-owned semaphore.
    pub async fn bind_with_limits(
        address: SocketAddr,
        runtime: Arc<DnsRuntime>,
        work: Arc<Semaphore>,
        clients: Arc<Semaphore>,
    ) -> io::Result<Self> {
        let udp = UdpSocket::bind(address).await?;
        let tcp = TcpListener::bind(udp.local_addr()?).await?;
        Ok(Self {
            udp,
            tcp,
            runtime,
            work,
            clients,
        })
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }

    pub fn tcp_listener_addresses(&self) -> io::Result<Vec<SocketAddr>> {
        mihomo_transport::transparent::tcp_listener_addresses(&self.tcp)
    }

    pub fn udp_listener_addresses(&self) -> io::Result<Vec<SocketAddr>> {
        mihomo_transport::transparent::udp_listener_addresses(&self.udp)
    }

    pub async fn serve(self, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        let udp = Arc::new(self.udp);
        let work = self.work;
        let clients = self.clients;
        let mut tasks = JoinSet::new();
        let (stop, stopped) = watch::channel(false);
        let mut buffer = vec![0; WIRE_LIMIT];
        tokio::pin!(shutdown);
        let result = 'serving: loop {
            while let Some(completed) = tasks.try_join_next() {
                if completed.is_err() {
                    break 'serving Err(io::Error::other("DNS request task failed"));
                }
            }
            tokio::select! {
                _=&mut shutdown=>break Ok(()),
                completed=tasks.join_next(),if !tasks.is_empty()=>{if matches!(completed,Some(Err(_))){break Err(io::Error::other("DNS request task failed"));}},
                packet=udp.recv_from(&mut buffer)=> {
                    let (length,peer)=match packet {Ok(value)=>value,Err(error)=>break Err(error)};
                    if tasks.len()>=REQUESTS+TCP_CLIENTS {continue;}
                    let Ok(permit)=work.clone().try_acquire_owned() else {continue;};
                    let prepared=match prepare_udp(&buffer[..length]) {Ok(prepared)=>prepared,Err(_)=>continue};
                    let socket=udp.clone();let runtime=self.runtime.clone();
                    tasks.spawn(async move {
                        let _permit=permit;
                        let _=tokio::time::timeout(REQUEST_TIMEOUT,async {
                            if let Ok(Some(bytes))=prepared.answer(&runtime).await {let _=socket.send_to(&bytes,peer).await;}
                        }).await;
                    });
                },
                connection=self.tcp.accept()=> {
                    let (socket,_)=match connection {Ok(value)=>value,Err(error)=>break Err(error)};
                    if tasks.len()>=REQUESTS+TCP_CLIENTS {drop(socket);continue;}
                    let Ok(permit)=clients.clone().try_acquire_owned() else {drop(socket);continue;};
                    let runtime=self.runtime.clone();let work=work.clone();let mut stopped=stopped.clone();
                    tasks.spawn(async move {
                        let _permit=permit;
                        tokio::select! {_=serve_tcp(socket,runtime,work)=>{},_=stopped.changed()=>{}}
                    });
                }
            }
        };
        let _ = stop.send(true);
        tasks.shutdown().await;
        result
    }
}

#[cfg(test)]
mod tests {
    include!("server_tests.rs");
}
