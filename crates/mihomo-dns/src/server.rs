use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::runtime::{add_edns_if_missing, empty_answer};
use crate::DnsRuntime;
use hickory_resolver::proto::op::{Header, Message, MessageType, OpCode, ResponseCode};
use hickory_resolver::proto::serialize::binary::{
    BinDecodable, BinDecoder, BinEncodable, BinEncoder,
};
use mihomo_transport::dns_exchange::decode_message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

const WIRE_LIMIT: usize = 65535;
const REQUESTS: usize = 32;
const TCP_CLIENTS: usize = 16;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const FRAME_TIMEOUT: Duration = Duration::from_secs(15);

pub struct DnsServer {
    udp: UdpSocket,
    tcp: TcpListener,
    runtime: Arc<DnsRuntime>,
}
impl DnsServer {
    /// Bind both required protocols atomically. The UDP allocation chooses the
    /// port when zero is used by an embedding test; config listen:0 is disabled.
    pub async fn bind(address: SocketAddr, runtime: Arc<DnsRuntime>) -> io::Result<Self> {
        let udp = UdpSocket::bind(address).await?;
        let tcp = TcpListener::bind(udp.local_addr()?).await?;
        Ok(Self { udp, tcp, runtime })
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }
    pub async fn serve(self, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        let udp = Arc::new(self.udp);
        let work = Arc::new(Semaphore::new(REQUESTS));
        let clients = Arc::new(Semaphore::new(TCP_CLIENTS));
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
                    let message=match parse_request(&buffer[..length]) {Request::Ignore=>continue,Request::Reject(reply)=>{if let Ok(bytes)=encode(&reply,512){let _=udp.try_send_to(&bytes,peer);}continue;},Request::Query(message)=>message};
                    let socket=udp.clone();let runtime=self.runtime.clone();
                    tasks.spawn(async move {
                        let _permit=permit;
                        let _=tokio::time::timeout(REQUEST_TIMEOUT,async {
                            let limit=message.edns.as_ref().map_or(512,|edns|edns.max_payload().max(512));
                            let reply=answer(&runtime,message).await;
                            if let Ok(bytes)=encode(&reply,limit){let _=socket.send_to(&bytes,peer).await;}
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
                        tokio::select! {_=tcp_client(socket,runtime,work)=>{},_=stopped.changed()=>{}}
                    });
                }
            }
        };
        work.close();
        clients.close();
        let _ = stop.send(true);
        tasks.shutdown().await;
        result
    }
}

async fn tcp_client(
    mut socket: TcpStream,
    runtime: Arc<DnsRuntime>,
    work: Arc<Semaphore>,
) -> io::Result<()> {
    let mut buffer = vec![0; WIRE_LIMIT];
    loop {
        let length = match tokio::time::timeout(FRAME_TIMEOUT, async {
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
        {
            Ok(result) => match result? {
                Some(length) => length,
                None => return Ok(()),
            },
            Err(_) => return Err(io::ErrorKind::TimedOut.into()),
        };
        let reply = match parse_request(&buffer[..length]) {
            Request::Ignore => continue,
            Request::Reject(reply) => reply,
            Request::Query(message) => {
                let _permit = work.clone().try_acquire_owned().map_err(|_| {
                    io::Error::new(io::ErrorKind::WouldBlock, "DNS request capacity exhausted")
                })?;
                tokio::time::timeout(REQUEST_TIMEOUT, answer(&runtime, message))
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
    include!("server_tests.rs");
}
