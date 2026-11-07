use std::io;
use std::sync::atomic::Ordering;

use tokio::net::TcpStream;

use crate::{auth, RealityConfig};

/// Reality-authenticated record-preserving TLS, retaining Vision raw IO.
pub type RealityStream<S = TcpStream> = mihomo_tls::TlsRecordStream<S>;

pub async fn connect(socket: TcpStream, config: &RealityConfig) -> io::Result<RealityStream> {
    let (tls, authentication) = auth::connection(config)?;
    let stream = mihomo_tls::connect(socket, tls).await?;
    if !authentication.authenticated.load(Ordering::Acquire)
        || stream.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Reality server was not authenticated",
        ));
    }
    Ok(stream)
}

#[cfg(test)]
#[path = "record_tests.rs"]
mod record_tests;
