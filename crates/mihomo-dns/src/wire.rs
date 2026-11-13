//! Shared DNS wire handling for listeners and in-process packet inbounds.
use std::io;
use std::sync::Arc;
use std::time::Duration;

use crate::runtime::{add_edns_if_missing, empty_answer};
use crate::{DnsRuntime, DnsRuntimeSource};
use hickory_resolver::proto::op::{Header, Message, MessageType, OpCode, ResponseCode};
use hickory_resolver::proto::serialize::binary::{
    BinDecodable, BinDecoder, BinEncodable, BinEncoder,
};
use mihomo_transport::dns_exchange::decode_message;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{watch, Semaphore};

const WIRE_LIMIT: usize = 65535;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const FRAME_TIMEOUT: Duration = Duration::from_secs(15);

/// Answer one UDP wire query without binding a listener. The owner admits the
/// request against its shared work budget and sends the returned bytes. Short
/// packets and incoming responses are ignored. Oversized input is rejected
/// before parsing. Query timeout is a drop, while runtime errors are SERVFAIL.
pub async fn answer_udp(runtime: &DnsRuntime, bytes: &[u8]) -> io::Result<Option<Vec<u8>>> {
    prepare_udp(bytes)?.answer(runtime).await
}

/// A validated query or protocol rejection. It owns only the decoded message,
/// allowing packet inbounds to recycle their finite ingress slab before await.
pub struct PreparedUdp {
    request: Request,
}

/// Validate one datagram without retaining its input bytes.
pub fn prepare_udp(bytes: &[u8]) -> io::Result<PreparedUdp> {
    if bytes.len() > WIRE_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS request exceeds its wire budget",
        ));
    }
    Ok(PreparedUdp {
        request: parse_request(bytes),
    })
}

impl PreparedUdp {
    /// Protocol errors and ignored packets need no runtime or generation pin.
    pub fn needs_runtime(&self) -> bool {
        matches!(self.request, Request::Query(_))
    }

    /// Resolve this prepared query within the same UDP deadline and wire limit
    /// used by the socket listener. Admission remains owned by the caller.
    pub async fn answer(self, runtime: &DnsRuntime) -> io::Result<Option<Vec<u8>>> {
        self.answer_with_runtime(Some(runtime)).await
    }

    /// Answer a protocol rejection without requiring a runtime. A validated
    /// query with no pinned runtime fails closed instead of using a fallback.
    pub async fn answer_with_runtime(
        self,
        runtime: Option<&DnsRuntime>,
    ) -> io::Result<Option<Vec<u8>>> {
        match self.request {
            Request::Ignore => Ok(None),
            Request::Reject(reply) => encode(&reply, 512).map(Some),
            Request::Query(message) => {
                let runtime = runtime.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotConnected,
                        "DNS runtime source is unavailable",
                    )
                })?;
                let limit = message
                    .edns
                    .as_ref()
                    .map_or(512, |edns| edns.max_payload().max(512));
                tokio::time::timeout(REQUEST_TIMEOUT, async {
                    encode(&answer(runtime, message).await, limit).map(Some)
                })
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
            }
        }
    }
}

/// Serve framed DNS on a caller-owned stream. Client admission and cancellation
/// belong to the owner; valid queries share its bounded request semaphore.
pub async fn serve_tcp<S>(
    socket: S,
    runtime: Arc<DnsRuntime>,
    work: Arc<Semaphore>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    serve_tcp_with_source(socket, runtime, work).await
}

/// Pin the source only after a complete valid query has arrived, and retain
/// that lease through its response. TCP keepalive never pins a retired runtime.
pub async fn serve_tcp_with_source<S, R>(
    socket: S,
    source: R,
    work: Arc<Semaphore>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: DnsRuntimeSource,
{
    let (_keep_alive, retired) = watch::channel(false);
    serve_tcp_with_source_until(socket, source, work, retired).await
}

/// Retiring a listener ends idle/partial frames immediately. An admitted query
/// retains its lease through its bounded response, then closes the session.
pub async fn serve_tcp_with_source_until<S, R>(
    mut socket: S,
    source: R,
    work: Arc<Semaphore>,
    mut retired: watch::Receiver<bool>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: DnsRuntimeSource,
{
    let mut buffer = vec![0; WIRE_LIMIT];
    loop {
        let frame = async {
            tokio::time::timeout(FRAME_TIMEOUT, async {
                let mut prefix = [0; 2];
                let first = socket.read(&mut prefix[..1]).await?;
                if first == 0 {
                    return Ok(None);
                }
                socket.read_exact(&mut prefix[1..]).await?;
                let length = usize::from(u16::from_be_bytes(prefix));
                socket.read_exact(&mut buffer[..length]).await?;
                Ok::<_, io::Error>(Some(length))
            })
            .await
        };
        let retiring = async {
            while !*retired.borrow() {
                if retired.changed().await.is_err() {
                    break;
                }
            }
        };
        let received = tokio::select! {
            biased;
            _ = retiring => Ok(Ok(None)),
            result = frame => result,
        };
        let length = match received {
            Ok(result) => match result? {
                Some(length) => length,
                None => {
                    tokio::time::timeout(REQUEST_TIMEOUT, socket.shutdown())
                        .await
                        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
                    return Ok(());
                }
            },
            Err(_) => return Err(io::ErrorKind::TimedOut.into()),
        };
        let mut admitted = None;
        let reply = match parse_request(&buffer[..length]) {
            Request::Ignore => continue,
            Request::Reject(reply) => reply,
            Request::Query(message) => {
                let permit = work.clone().try_acquire_owned().map_err(|_| {
                    io::Error::new(io::ErrorKind::WouldBlock, "DNS request capacity exhausted")
                })?;
                let lease = source.pin()?;
                admitted = Some((permit, lease));
                let runtime = admitted.as_ref().expect("admitted query").1.as_ref();
                tokio::time::timeout(REQUEST_TIMEOUT, answer(runtime, message))
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
            }
        };
        let bytes = encode(&reply, u16::MAX)?;
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            socket.write_u16(bytes.len() as u16).await?;
            socket.write_all(&bytes).await?;
            socket.flush().await
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        drop(admitted);
    }
}

async fn answer(runtime: &DnsRuntime, request: Message) -> Message {
    match runtime.answer(request.clone()).await {
        Ok(response) => response,
        Err(_) => {
            let mut response = empty_answer(&request);
            response.metadata.authoritative = false;
            response.metadata.recursion_available = false;
            response.metadata.response_code = ResponseCode::ServFail;
            response.edns = None;
            response
        }
    }
}

enum Request {
    Ignore,
    Reject(Message),
    Query(Message),
}
fn parse_request(bytes: &[u8]) -> Request {
    let Ok(header) = Header::read(&mut BinDecoder::new(bytes)) else {
        return Request::Ignore;
    };
    if header.message_type != MessageType::Query {
        return Request::Ignore;
    }
    let mut rejected = Message::response(header.id, header.op_code);
    rejected.metadata.recursion_desired = header.recursion_desired;
    rejected.metadata.checking_disabled = header.checking_disabled;
    if header.counts.queries != 1
        || header.counts.answers != 0
        || header.counts.authorities != 0
        || header.counts.additionals > 1
    {
        rejected.metadata.response_code = ResponseCode::FormErr;
        return Request::Reject(rejected);
    }
    let message = match decode_message(bytes) {
        Ok(message) => message,
        Err(_) => {
            rejected.metadata.response_code = ResponseCode::FormErr;
            return Request::Reject(rejected);
        }
    };
    if message.op_code != OpCode::Query
        || message.signature.is_some()
        || message.queries[0].query_class() != hickory_resolver::proto::rr::DNSClass::IN
    {
        rejected.queries = message.queries.clone();
        rejected.metadata.response_code = ResponseCode::NotImp;
        add_edns_if_missing(&message, &mut rejected);
        return Request::Reject(rejected);
    }
    Request::Query(message)
}
fn encode(message: &Message, limit: u16) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(usize::from(limit).min(1232));
    let mut encoder = BinEncoder::new(&mut bytes);
    encoder.set_max_size(limit);
    message
        .emit(&mut encoder)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "cannot encode DNS response"))?;
    // Hickory rolls a partial record back by restoring the encoder offset.
    // Commit that offset so no discarded record bytes remain in the Vec.
    encoder.trim();
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    include!("wire_tests.rs");
}
