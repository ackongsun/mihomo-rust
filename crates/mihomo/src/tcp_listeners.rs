//! One owner for at most three conventional TCP listeners and their handlers.
//! Prepared sockets are private until installation; retiring an accept socket
//! never cancels the streams already admitted through it.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};

use mihomo_budget::Budget;
use mihomo_config::General;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Mixed,
    Http,
    Socks,
}
impl Kind {
    fn index(self) -> usize {
        match self {
            Self::Mixed => 0,
            Self::Http => 1,
            Self::Socks => 2,
        }
    }
}
const KINDS: [Kind; 3] = [Kind::Mixed, Kind::Http, Kind::Socks];
type Bindings = [Option<Binding>; 3];

/// Pure conventional listener definitions, in stable protocol-role order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Plan {
    ip: IpAddr,
    addresses: [Option<SocketAddr>; 3],
}

impl Plan {
    pub(crate) fn from_general(general: &General) -> io::Result<Self> {
        let ip = if !general.allow_lan {
            Ipv4Addr::LOCALHOST.into()
        } else if general.bind_address == "*" {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            general
                .bind_address
                .parse()
                .map_err(|_| invalid("invalid TCP listener bind address"))?
        };
        let addresses = [general.mixed_port, general.port, general.socks_port].map(|port| {
            port.filter(|port| *port != 0)
                .map(|port| SocketAddr::new(ip, port))
        });
        for (index, address) in addresses.iter().enumerate() {
            if address.is_some() && addresses[..index].contains(address) {
                return Err(invalid("duplicate TCP listener address"));
            }
        }
        Ok(Self { ip, addresses })
    }

    pub(crate) fn bind_ip(self) -> IpAddr {
        self.ip
    }

    pub(crate) fn entries(self) -> impl Iterator<Item = (Kind, SocketAddr)> {
        KINDS
            .into_iter()
            .zip(self.addresses)
            .filter_map(|(kind, address)| address.map(|address| (kind, address)))
    }
}

#[derive(Clone)]
struct Binding {
    listener: Arc<TcpListener>,
    address: SocketAddr,
    kind: Kind,
}
struct Current {
    bindings: Bindings,
    revision: u64,
    closed: bool,
}
struct Shared {
    current: Mutex<Current>,
}

#[derive(Clone)]
pub(crate) struct Control {
    shared: Arc<Shared>,
    updates: mpsc::Sender<Update>,
}
pub(crate) struct Manager {
    shared: Arc<Shared>,
    bindings: Bindings,
    updates: mpsc::Receiver<Update>,
}
pub(crate) struct Prepared {
    owner: Weak<Shared>,
    revision: u64,
    bindings: Bindings,
}
struct Update {
    prepared: Prepared,
    response: oneshot::Sender<io::Result<()>>,
}

/// An installation remains owned by the manager if its observer disconnects.
pub(crate) struct Receipt(oneshot::Receiver<io::Result<()>>);
impl Future for Receipt {
    type Output = io::Result<()>;
    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0)
            .poll(context)
            .map(|result| result.unwrap_or_else(|_| Err(stopped())))
    }
}

impl Control {
    pub(crate) fn local_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        let current = self
            .shared
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if current.closed {
            return Err(stopped());
        }
        Ok(current
            .bindings
            .iter()
            .flatten()
            .map(|binding| binding.address)
            .collect())
    }

    pub(crate) async fn prepare(&self, general: &General) -> io::Result<Prepared> {
        let wanted = Plan::from_general(general)?;
        let (previous, revision) = {
            let current = self
                .shared
                .current
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if current.closed || self.updates.is_closed() {
                return Err(stopped());
            }
            (current.bindings.clone(), current.revision)
        };
        let mut bindings = std::array::from_fn(|_| None);
        for (kind, address) in wanted.entries() {
            let listener = match previous
                .iter()
                .flatten()
                .find(|binding| binding.address == address)
            {
                Some(binding) => binding.listener.clone(),
                None => Arc::new(TcpListener::bind(address).await?),
            };
            bindings[kind.index()] = Some(Binding {
                listener,
                address,
                kind,
            });
        }
        Ok(Prepared {
            owner: Arc::downgrade(&self.shared),
            revision,
            bindings,
        })
    }

    pub(crate) fn install(&self, prepared: Prepared) -> io::Result<Receipt> {
        if !prepared.owner.ptr_eq(&Arc::downgrade(&self.shared)) {
            return Err(invalid(
                "TCP listener preparation belongs to another manager",
            ));
        }
        {
            let current = self
                .shared
                .current
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            validate(&current, &prepared)?;
        }
        let (response, receipt) = oneshot::channel();
        self.updates
            .try_send(Update { prepared, response })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "TCP listener installation is busy",
                ),
                mpsc::error::TrySendError::Closed(_) => stopped(),
            })?;
        Ok(Receipt(receipt))
    }
}

impl Manager {
    pub(crate) fn new(listeners: Vec<(TcpListener, Kind)>) -> io::Result<(Control, Self)> {
        if listeners.len() > KINDS.len() {
            return Err(invalid("too many TCP listeners"));
        }
        let mut bindings: Bindings = std::array::from_fn(|_| None);
        for (listener, kind) in listeners {
            let address = listener.local_addr()?;
            if bindings[kind.index()].is_some()
                || bindings
                    .iter()
                    .flatten()
                    .any(|binding| binding.address == address)
            {
                return Err(invalid("duplicate TCP listener binding"));
            }
            bindings[kind.index()] = Some(Binding {
                listener: Arc::new(listener),
                address,
                kind,
            });
        }
        let shared = Arc::new(Shared {
            current: Mutex::new(Current {
                bindings: bindings.clone(),
                revision: 0,
                closed: false,
            }),
        });
        let (updates, receiver) = mpsc::channel(1);
        Ok((
            Control {
                shared: shared.clone(),
                updates,
            },
            Self {
                shared,
                bindings,
                updates: receiver,
            },
        ))
    }

    pub(crate) async fn serve<F, Fut, S>(
        mut self,
        budget: Arc<Budget>,
        shutdown: S,
        handler: F,
    ) -> io::Result<()>
    where
        F: Fn(TcpStream, Kind) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
        S: Future<Output = ()>,
    {
        enum Event {
            Stop,
            Update(Option<Update>),
            Completed,
            Accepted(io::Result<(TcpStream, Kind)>),
        }
        let handler = Arc::new(handler);
        let mut handlers = JoinSet::new();
        let mut updates_open = true;
        tokio::pin!(shutdown);
        let result = loop {
            let event = tokio::select! {
                biased;
                _ = &mut shutdown => Event::Stop,
                update = self.updates.recv(), if updates_open => Event::Update(update),
                _ = handlers.join_next(), if !handlers.is_empty() => Event::Completed,
                accepted = accept_any(&self.bindings) => Event::Accepted(accepted),
            };
            match event {
                Event::Stop => break Ok(()),
                Event::Completed => {}
                Event::Update(None) => updates_open = false,
                Event::Update(Some(update)) => {
                    let result = self.apply(update.prepared);
                    let _ = update.response.send(result);
                }
                Event::Accepted(Err(error)) => break Err(error),
                Event::Accepted(Ok((stream, kind))) => {
                    // Completed entries must not accumulate behind ready accepts.
                    while handlers.try_join_next().is_some() {}
                    let Ok(permit) = budget.clone().try_acquire_owned() else {
                        continue;
                    };
                    if mihomo_transport::configure_tcp_liveness(&stream).is_err() {
                        continue;
                    }
                    let handler = handler.clone();
                    handlers.spawn(async move {
                        let _permit = permit;
                        handler(stream, kind).await;
                    });
                }
            }
        };
        self.updates.close();
        self.close();
        while let Ok(update) = self.updates.try_recv() {
            let _ = update.response.send(Err(stopped()));
        }
        handlers.shutdown().await;
        result
    }

    fn apply(&mut self, prepared: Prepared) -> io::Result<()> {
        let mut current = self
            .shared
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        validate(&current, &prepared)?;
        self.bindings = prepared.bindings;
        current.bindings = self.bindings.clone();
        current.revision = current.revision.wrapping_add(1);
        Ok(())
    }

    fn close(&mut self) {
        let mut current = self
            .shared
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        current.closed = true;
        current.bindings = std::array::from_fn(|_| None);
        self.bindings = std::array::from_fn(|_| None);
    }
}
impl Drop for Manager {
    fn drop(&mut self) {
        self.close();
    }
}

async fn accept_any(bindings: &Bindings) -> io::Result<(TcpStream, Kind)> {
    // Keep stop/installation priority in the outer select, while Tokio's
    // default fair polling prevents a busy port starving the other protocols.
    tokio::select! {
        accepted = accept(bindings[0].as_ref()) => accepted,
        accepted = accept(bindings[1].as_ref()) => accepted,
        accepted = accept(bindings[2].as_ref()) => accepted,
    }
}

async fn accept(binding: Option<&Binding>) -> io::Result<(TcpStream, Kind)> {
    match binding {
        Some(binding) => binding
            .listener
            .accept()
            .await
            .map(|(stream, _)| (stream, binding.kind)),
        None => std::future::pending().await,
    }
}
fn validate(current: &Current, prepared: &Prepared) -> io::Result<()> {
    if current.closed {
        return Err(stopped());
    }
    if current.revision != prepared.revision {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "TCP listener bindings changed during preparation",
        ));
    }
    Ok(())
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "TCP listener manager stopped")
}

#[cfg(test)]
#[path = "tcp_listeners_tests.rs"]
mod tests;

#[cfg(all(test, target_os = "linux"))]
impl Control {
    // Inspect actual socket coverage for the Linux transparent-loop regression.
    // This accessor never clones a listening FD or changes the accept plan.
    pub(crate) fn test_listener_coverage(&self) -> io::Result<Vec<Vec<SocketAddr>>> {
        let current = self
            .shared
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        current
            .bindings
            .iter()
            .flatten()
            .map(|binding| mihomo_transport::transparent::tcp_listener_addresses(&binding.listener))
            .collect()
    }
}
