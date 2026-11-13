//! Bounded, cancellable TCP read-ahead; the inbound owner replays every byte.
use std::io;
use std::time::Duration;

use mihomo_common::{Destination, FlowMetadata};
use mihomo_core::RuntimeSnapshot;
use mihomo_sniff::{Inspector, Probe, SniffProtocol};
use tokio::io::{AsyncRead, AsyncReadExt};

const MAX_PREFIX: usize = 64 * 1024;
const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(1);
const DETECTION_TIMEOUT: Duration = Duration::from_secs(1);

/// `None` means no inspection: the caller still owns its original prefix.
/// Otherwise the returned bytes replace that prefix, including on sniff failure.
/// The caller retains stream ownership and supervises cancellation throughout.
pub(crate) async fn inspect<S: AsyncRead + Unpin>(
    socket: &mut S,
    initial: &[u8],
    snapshot: &RuntimeSnapshot,
    flow: &mut FlowMetadata,
) -> io::Result<Option<Vec<u8>>> {
    let Some(plan) = snapshot.sniff_plan(flow) else {
        return Ok(None);
    };
    if initial.len() > MAX_PREFIX {
        return Ok(None);
    }
    let mut bytes = initial.to_vec();
    if bytes.is_empty() {
        match tokio::time::timeout(FIRST_BYTE_TIMEOUT, read_more(socket, &mut bytes)).await {
            Ok(Ok(true)) => {}
            // Sniffing is best effort. Even a read failure must leave any
            // consumed prefix available to the ordinary route/relay owner.
            Ok(Err(_)) | Ok(Ok(false)) | Err(_) => return Ok(Some(bytes)),
        }
    }
    let deadline = tokio::time::Instant::now() + DETECTION_TIMEOUT;
    let mut inspector = Inspector::new(plan.http.is_some(), plan.tls.is_some());
    loop {
        match inspector.inspect(&bytes) {
            Probe::Found(found) => {
                if snapshot.sniffer().allows_host(&found.host) {
                    let replace = match found.protocol {
                        SniffProtocol::Http => plan.http,
                        SniffProtocol::Tls => plan.tls,
                    };
                    if replace == Some(true) {
                        flow.destination = Destination::Domain(found.host.clone());
                        flow.dns_host = None;
                    }
                    flow.sniff_host = Some(found.host);
                }
                break;
            }
            Probe::Miss => break,
            Probe::NeedMore if bytes.len() == MAX_PREFIX => break,
            Probe::NeedMore => {
                match tokio::time::timeout_at(deadline, read_more(socket, &mut bytes)).await {
                    Ok(Ok(true)) => {}
                    Ok(Err(_)) | Ok(Ok(false)) | Err(_) => break,
                }
            }
        }
    }
    // In particular, release rustls's buffered ClientHello before dialing.
    drop(inspector);
    Ok(Some(bytes))
}

async fn read_more<S: AsyncRead + Unpin>(socket: &mut S, bytes: &mut Vec<u8>) -> io::Result<bool> {
    let remaining = MAX_PREFIX - bytes.len();
    if bytes.len() == bytes.capacity() {
        let capacity = bytes.capacity().saturating_mul(2).clamp(2048, MAX_PREFIX);
        bytes.reserve_exact(capacity - bytes.len());
    }
    Ok(socket.take(remaining as u64).read_buf(bytes).await? != 0)
}

#[cfg(test)]
#[path = "tcp_sniff_tests.rs"]
mod tests;
