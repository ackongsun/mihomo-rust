//! Narrow Hyper compatibility adapter for Go's unconditional response trailers.
//!
//! Hyper has no public HTTP/1 server switch for sending trailers without a
//! downstream `TE: trailers`. This adapter adds that capability internally to
//! each bounded request head. The existing protocol framer only observes body
//! boundaries; original body bytes are passed through unchanged. Hyper remains
//! responsible for HTTP decoding, encoding and backpressure.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use mihomo_common::BoundedBuffer;
use mihomo_protocol::{Http1BodyDescriptor, Http1BodyFramer, Http1BodyKind};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const RAW_HEAD_BYTES: usize = 8192;
const RAW_FIELDS: usize = 64;
const CAPABILITY: &[u8] = b"TE: trailers\r\n";
pub(crate) const INTERNAL_HEAD_BYTES: usize = RAW_HEAD_BYTES + CAPABILITY.len();
pub(crate) const INTERNAL_FIELDS: usize = RAW_FIELDS + 1;

enum Mode {
    Head,
    Body(Http1BodyFramer),
    Connect,
    Opaque,
    Rejected,
}

pub(crate) struct HttpCompatIo<T> {
    inner: T,
    input: BoundedBuffer,
    head: Vec<u8>,
    sent: usize,
    mode: Mode,
    eof: bool,
}

impl<T> HttpCompatIo<T> {
    pub(crate) fn new(inner: T) -> Self {
        Self {
            inner,
            input: BoundedBuffer::with_capacity(INTERNAL_HEAD_BYTES),
            head: Vec::with_capacity(INTERNAL_HEAD_BYTES + CAPABILITY.len()),
            sent: 0,
            mode: Mode::Head,
            eof: false,
        }
    }

    pub(crate) fn into_inner(self) -> T {
        self.inner
    }

    pub(crate) fn get_ref(&self) -> &T {
        &self.inner
    }

    /// Hyper must finish CONNECT's response before observing a legal FIN.
    /// After OnUpgrade, the tunnel owner resumes reads, including cached EOF.
    pub(crate) fn resume_tunnel_reads(&mut self) {
        if matches!(self.mode, Mode::Connect) {
            self.mode = Mode::Opaque;
        }
    }
}

fn frame_body(headers: &[httparse::Header<'_>]) -> Option<Http1BodyDescriptor> {
    let mut chunked = false;
    for header in headers {
        if header.name.eq_ignore_ascii_case("Transfer-Encoding") {
            if chunked || !header.value.trim_ascii().eq_ignore_ascii_case(b"chunked") {
                return None;
            }
            chunked = true;
        }
    }
    // Go and Hyper accept valid CL plus chunked TE, with chunked winning.
    if chunked {
        return Some(Http1BodyDescriptor {
            kind: Http1BodyKind::Chunked,
            content_length: 0,
        });
    }
    let mut length = None;
    for header in headers {
        if header.name.eq_ignore_ascii_case("Content-Length") {
            for value in std::str::from_utf8(header.value).ok()?.split(',') {
                let text = value.trim();
                if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                    return None;
                }
                let parsed = text.parse::<u64>().ok()?;
                if length.is_some_and(|previous| previous != parsed) {
                    return None;
                }
                length = Some(parsed);
            }
        }
    }
    Some(Http1BodyDescriptor {
        kind: if length.is_some() {
            Http1BodyKind::ContentLength
        } else {
            Http1BodyKind::None
        },
        content_length: length.unwrap_or(0),
    })
}

fn rewrite_head(input: &[u8], output: &mut Vec<u8>) -> Mode {
    let mut fields = [httparse::EMPTY_HEADER; INTERNAL_FIELDS];
    let mut request = httparse::Request::new(&mut fields);
    let parsed = request.parse(input);
    let over_limit = input.len() > RAW_HEAD_BYTES
        || matches!(parsed, Err(httparse::Error::TooManyHeaders))
        || request.headers.len() > RAW_FIELDS;
    if over_limit {
        // Preserve the rejected head and add the internal field without
        // deduplication. This exceeds Hyper's internal field/byte allowance,
        // preserving its normal 431 response instead of an unrelated IO error.
        output.extend_from_slice(&input[..input.len() - 2]);
        output.extend_from_slice(CAPABILITY);
        output.extend_from_slice(b"\r\n");
        return Mode::Rejected;
    }
    if !matches!(parsed, Ok(httparse::Status::Complete(_))) {
        output.extend_from_slice(input);
        return Mode::Opaque; // Hyper produces the malformed-request response.
    }
    let connect = request.method == Some("CONNECT");
    let opaque = request.headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case("Connection")
            && header
                .value
                .split(|byte| *byte == b',')
                .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
    });
    let Some(body) = frame_body(request.headers) else {
        // Do not invent a framing interpretation for an invalid request.
        // Hand it to Hyper unchanged and never scan its payload as headers.
        output.extend_from_slice(input);
        return Mode::Opaque;
    };

    // Filter only TE capability fields. Keep every other header byte unchanged,
    // including CL+TE transfer framing that Hyper itself will disambiguate.
    let mut lines = input.split_inclusive(|byte| *byte == b'\n');
    if let Some(start_line) = lines.next() {
        output.extend_from_slice(start_line);
    }
    for line in lines {
        if line == b"\r\n" {
            break;
        }
        let is_te = line
            .iter()
            .position(|byte| *byte == b':')
            .is_some_and(|colon| line[..colon].eq_ignore_ascii_case(b"TE"));
        if !is_te {
            output.extend_from_slice(line);
        }
    }
    output.extend_from_slice(CAPABILITY);
    output.extend_from_slice(b"\r\n");
    if connect {
        Mode::Connect
    } else if opaque {
        Mode::Opaque
    } else {
        Mode::Body(Http1BodyFramer::new(body))
    }
}

fn poll_input<T: AsyncRead + Unpin>(
    inner: &mut T,
    input: &mut BoundedBuffer,
    eof: &mut bool,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    input.compact();
    if input.writable_tail() == 0 {
        return Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP compatibility buffer exhausted",
        )));
    }
    let mut out = ReadBuf::new(input.tail_mut());
    match Pin::new(inner).poll_read(cx, &mut out) {
        Poll::Ready(Ok(())) => {
            let count = out.filled().len();
            *eof = count == 0;
            input.commit(count).map_err(io::Error::other)?;
            Poll::Ready(Ok(()))
        }
        result => result,
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for HttpCompatIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.sent < this.head.len() {
                let count = out.remaining().min(this.head.len() - this.sent);
                out.put_slice(&this.head[this.sent..this.sent + count]);
                this.sent += count;
                if this.sent == this.head.len() {
                    this.head.clear();
                    this.sent = 0;
                }
                return Poll::Ready(Ok(()));
            }
            let connect = matches!(this.mode, Mode::Connect);
            match &mut this.mode {
                Mode::Rejected => return Poll::Ready(Ok(())),
                Mode::Connect | Mode::Opaque => {
                    if !this.input.is_empty() {
                        let count = out.remaining().min(this.input.len());
                        out.put_slice(&this.input.readable()[..count]);
                        this.input.consume(count).map_err(io::Error::other)?;
                        return Poll::Ready(Ok(()));
                    }
                    // Raw takeover needs no more head/body observation state.
                    if this.input.capacity() != 0 {
                        this.input = BoundedBuffer::with_capacity(0);
                    }
                    if this.head.capacity() != 0 {
                        this.head = Vec::new();
                    }
                    if this.eof {
                        return if connect {
                            Poll::Pending
                        } else {
                            Poll::Ready(Ok(()))
                        };
                    }
                    let before = out.filled().len();
                    match Pin::new(&mut this.inner).poll_read(cx, out) {
                        Poll::Ready(Ok(())) if connect && out.filled().len() == before => {
                            // Hyper's half_close(false) checks EOF before
                            // writing the response. Defer only this FIN until
                            // OnUpgrade; data and read errors pass unchanged.
                            this.eof = true;
                            return Poll::Pending;
                        }
                        result => return result,
                    }
                }
                Mode::Head => {
                    let end = this
                        .input
                        .readable()
                        .windows(4)
                        .position(|part| part == b"\r\n\r\n")
                        .map(|end| end + 4);
                    if let Some(end) = end {
                        this.mode = rewrite_head(&this.input.readable()[..end], &mut this.head);
                        this.input.consume(end).map_err(io::Error::other)?;
                        continue;
                    }
                    if this.input.len() >= RAW_HEAD_BYTES {
                        // A head still incomplete at the original limit cannot
                        // become valid. Fill the internal allowance immediately
                        // so Hyper issues 431 without waiting for another byte.
                        this.head.extend_from_slice(this.input.readable());
                        this.head.extend_from_slice(CAPABILITY);
                        let consumed = this.input.len();
                        this.input.consume(consumed).map_err(io::Error::other)?;
                        this.mode = Mode::Rejected;
                        continue;
                    }
                    if this.eof {
                        this.mode = Mode::Opaque;
                        continue;
                    }
                }
                Mode::Body(framer) => {
                    let progress = framer.observe(this.input.readable());
                    if progress.error {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid HTTP body boundary",
                        )));
                    }
                    if progress.forwardable_bytes != 0 {
                        let count = out.remaining().min(progress.forwardable_bytes);
                        out.put_slice(&this.input.readable()[..count]);
                        if !framer.consume(count) {
                            return Poll::Ready(Err(io::Error::other(
                                "invalid HTTP body consumption",
                            )));
                        }
                        this.input.consume(count).map_err(io::Error::other)?;
                        if progress.complete && count == progress.forwardable_bytes {
                            this.mode = Mode::Head;
                        }
                        return Poll::Ready(Ok(()));
                    }
                    if progress.complete {
                        this.mode = Mode::Head;
                        continue;
                    }
                    if this.eof {
                        return if framer.end_of_input().error {
                            Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated HTTP body",
                            )))
                        } else {
                            Poll::Ready(Ok(()))
                        };
                    }
                }
            }
            match poll_input(&mut this.inner, &mut this.input, &mut this.eof, cx) {
                Poll::Ready(Ok(())) => {}
                result => return result,
            }
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for HttpCompatIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn transform(input: &[u8], capacity: usize) -> Vec<u8> {
        let (mut sender, receiver) = tokio::io::duplex(capacity);
        let input = input.to_vec();
        let write = tokio::spawn(async move {
            sender.write_all(&input).await.unwrap();
            sender.shutdown().await.unwrap();
        });
        let mut io = HttpCompatIo::new(receiver);
        let mut output = Vec::new();
        io.read_to_end(&mut output).await.unwrap();
        write.await.unwrap();
        output
    }

    fn injected(head: &[u8]) -> Vec<u8> {
        let mut output = head[..head.len() - 2].to_vec();
        output.extend_from_slice(CAPABILITY);
        output.extend_from_slice(b"\r\n");
        output
    }

    #[tokio::test]
    async fn injects_each_pipelined_head_without_touching_content_length_payload() {
        let first = b"GET http://one/ HTTP/1.1\r\n\r\n";
        let body = b"\r\n\r\nTE: false\r\nGET /fake HTTP/1.1\r\n\r\n";
        let second = format!(
            "POST http://two/ HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let third = b"GET http://three/ HTTP/1.1\r\n\r\n";
        let mut input = first.to_vec();
        input.extend_from_slice(second.as_bytes());
        input.extend_from_slice(body);
        input.extend_from_slice(third);
        let mut expected = injected(first);
        expected.extend(injected(second.as_bytes()));
        expected.extend_from_slice(body);
        expected.extend(injected(third));
        for capacity in [1, 8192] {
            assert_eq!(transform(&input, capacity).await, expected);
        }
    }

    #[tokio::test]
    async fn chunked_wins_over_content_length_and_payload_remains_verbatim() {
        let head = b"POST http://one/ HTTP/1.1\r\nContent-Length: 999\r\nTransfer-Encoding: chunked\r\n\r\n";
        let body = b"e\r\n\r\nTE: body\r\n\r\n\r\n0\r\nX-End: yes\r\n\r\n";
        let next = b"GET http://two/ HTTP/1.1\r\n\r\n";
        let mut input = head.to_vec();
        input.extend_from_slice(body);
        input.extend_from_slice(next);
        let mut expected = injected(head);
        expected.extend_from_slice(body);
        expected.extend(injected(next));
        for capacity in [1, 8192] {
            assert_eq!(transform(&input, capacity).await, expected);
        }
    }

    #[tokio::test]
    async fn replaces_all_existing_te_capability_fields() {
        let input = b"GET http://one/ HTTP/1.1\r\nTE: gzip\r\nte: deflate\r\nHost: one\r\n\r\n";
        assert_eq!(
            transform(input, 8192).await,
            b"GET http://one/ HTTP/1.1\r\nHost: one\r\nTE: trailers\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn connect_and_upgrade_leave_all_early_tunnel_bytes_opaque() {
        for head in [
            b"CONNECT one:80 HTTP/1.1\r\n\r\n".as_slice(),
            b"GET http://one/ HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n".as_slice(),
        ] {
            let payload = b"GET /not-http HTTP/1.1\r\n\r\nTE: untouched";
            let mut input = head.to_vec();
            input.extend_from_slice(payload);
            let mut expected = injected(head);
            expected.extend_from_slice(payload);
            let (mut sender, receiver) = tokio::io::duplex(1);
            let write = tokio::spawn(async move {
                sender.write_all(&input).await.unwrap();
                sender.shutdown().await.unwrap();
            });
            let mut io = HttpCompatIo::new(receiver);
            let mut output = vec![0; injected(head).len()];
            io.read_exact(&mut output).await.unwrap();
            // Model the owner taking over after the full rewritten head.
            // Standalone transformation must explicitly resume CONNECT EOF.
            io.resume_tunnel_reads();
            tokio::time::timeout(
                std::time::Duration::from_secs(3),
                io.read_to_end(&mut output),
            )
            .await
            .unwrap()
            .unwrap();
            write.await.unwrap();
            assert_eq!(output, expected);
        }
    }

    #[test]
    fn original_field_limit_is_checked_before_internal_te_replacement() {
        for count in [RAW_FIELDS, RAW_FIELDS + 1] {
            let mut input = b"GET / HTTP/1.1\r\nTE: gzip\r\n".to_vec();
            for _ in 1..count {
                input.extend_from_slice(b"X: a\r\n");
            }
            input.extend_from_slice(b"\r\n");
            let mut output = Vec::new();
            let mode = rewrite_head(&input, &mut output);
            assert_eq!(matches!(mode, Mode::Rejected), count > RAW_FIELDS);
            let mut fields = [httparse::EMPTY_HEADER; RAW_FIELDS + 3];
            let mut parsed = httparse::Request::new(&mut fields);
            parsed.parse(&output).unwrap();
            assert_eq!(
                parsed.headers.len(),
                if count > RAW_FIELDS { count + 1 } else { count }
            );
        }
    }

    #[tokio::test]
    async fn original_byte_limit_and_internal_growth_are_bounded() {
        for length in [RAW_HEAD_BYTES, RAW_HEAD_BYTES + 1] {
            let mut input = b"GET / HTTP/1.1\r\nX: ".to_vec();
            input.resize(length - 4, b'a');
            input.extend_from_slice(b"\r\n\r\n");
            let output = transform(&input, INTERNAL_HEAD_BYTES).await;
            assert_eq!(output.len(), length + CAPABILITY.len());
            let mut rewritten = Vec::new();
            let mode = rewrite_head(&input, &mut rewritten);
            assert_eq!(matches!(mode, Mode::Rejected), length > RAW_HEAD_BYTES);
        }
    }
}
