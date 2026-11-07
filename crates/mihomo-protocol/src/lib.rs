//! Protocol wire codecs for mihomo-rust.
//!
//! Value-oriented, allocation-light parsers and encoders for the proxy wire
//! formats, mirroring mihomo-cpp `//src/protocol`. Parsers borrow their input
//! and return a three-state [`Parse`] (`NeedMore` / `Ready` / `Error`) so a
//! caller can drive them incrementally over a stream buffer without copying;
//! encoders write into fixed storage and never allocate on the hot path.
//!
//! This first slice covers SOCKS5 (RFC 1928) address/request/UDP-datagram
//! parsing and reply/UDP-header encoding, SOCKS4/4a CONNECT parsing and reply
//! encoding, the SOCKS5 client-side (outbound) handshake codecs (greeting and
//! RFC 1929 auth-request and UDP ASSOCIATE request encoding plus
//! method/auth/CONNECT reply parsing), the
//! HTTP CONNECT client-side codecs (endpoint host validation, authority
//! building, request head construction, Basic authorization, response head
//! parsing), and the HTTP proxy head/bod framing layer (bounded request and
//! response head parsing with body-descriptor analysis, absolute-form request
//! rewriting to origin-form, response head rewriting, and the incremental body
//! framer). Method negotiation and username password authentication land with
//! the inbound handshake batch.

mod http_client;
mod http_proxy;
mod socks4;
mod socks5;
mod socks5_client;
mod socks_address;

pub use http_client::{
    basic_authorization, connect_authority, encode_connect_request, parse_connect_response,
    valid_endpoint_host, ConnectResponse, MAX_HEADER_BYTES, MAX_HEADER_NAME_BYTES,
    MAX_HEADER_VALUE_BYTES,
};
pub use http_proxy::{
    parse_http1_request_head, parse_http1_response_head, parse_http_proxy_request,
    parse_http_proxy_response, Http1BodyDescriptor, Http1BodyFramer, Http1BodyKind,
    Http1BodyProgress, Http1MethodSemantics, Http1RequestHead, Http1ResponseHead, HttpProxyRequest,
    HttpProxyRequestKind, HttpProxyResponse, MAX_CHUNK_EXCESS_BYTES, MAX_CHUNK_LINE_BYTES,
    MAX_FIELDS, MAX_HEAD_BYTES, MAX_TRAILER_BYTES, MAX_UPGRADE_PROTOCOL_BYTES,
    RESPONSE_REWRITE_HEADROOM_BYTES, REWRITE_HEADROOM_BYTES,
};
pub use socks4::{
    encode_socks4_reply, parse_socks4_connect, Socks4Request, SOCKS4_CONNECT, SOCKS4_GRANTED,
    SOCKS4_REJECTED, SOCKS4_VERSION,
};
pub use socks5::{
    encode_socks5_connect_request, encode_socks5_reply, encode_socks5_udp_associate_request,
    encode_socks5_udp_header, parse_socks5_request, parse_socks5_udp_datagram, Socks5Command,
    Socks5Header, Socks5Request, Socks5Udp, MAX_SOCKS5_HEADER,
};
pub use socks5_client::{
    encode_auth_request, encode_greeting, parse_auth_reply, parse_connect_reply,
    parse_method_reply, ConnectReply, MethodReply, ReplyCode, MAX_AUTH_FIELD_BYTES, SOCKS5_NO_AUTH,
    SOCKS5_PASSWORD,
};
pub use socks_address::{
    parse_socks_address, socks_address_to_destination, SocksAddress, ATYP_DOMAIN, ATYP_IPV4,
    ATYP_IPV6,
};

/// Three-state outcome of an incremental wire parse.
///
/// - [`Parse::NeedMore`]: the input is a valid prefix but truncated; feed more
///   bytes and retry. Outputs are unchanged.
/// - [`Parse::Ready`]: a complete value was parsed; the accompanying `usize` is
///   the number of leading input bytes consumed.
/// - [`Parse::Error`]: the input is structurally invalid and must not be retried
///   with more bytes (the connection should be rejected/closed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parse<T> {
    NeedMore,
    Ready(T),
    Error,
}

impl<T> Parse<T> {
    /// `true` when a complete value was parsed.
    pub fn is_ready(&self) -> bool {
        matches!(self, Parse::Ready(_))
    }
}
