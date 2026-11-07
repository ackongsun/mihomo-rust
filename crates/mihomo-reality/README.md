# mihomo-reality

Reality TLS 1.3 over an existing Tokio TCP socket. The caller controls DNS,
socket creation and the handshake deadline. No runtime, task or log sink is
created by this crate.

`RealityConfig::new(server_name, public_key, short_id, fingerprint)` validates
the URL-safe unpadded base64 X25519 public key, hex short ID (up to eight bytes)
and profile. `connect(socket, &config)` returns only after temporary-certificate
HMAC authentication, real Ed25519 CertificateVerify verification and rustls's
server Finished verification have all succeeded. Ordinary PKI TLS cannot
authenticate a Reality connection. Keys and IDs are excluded from Debug.

`chrome`/`chrome120` select the fixed Chrome 120 profile, and
`firefox`/`firefox120` select Firefox 120, based on metacubex/utls v1.8.7.
Chrome extension ordering, GREASE and ECH cover bytes are randomized. Firefox
offers real independent X25519 and P256 ephemeral shares, with private state
retained for either server selection. These aliases do not claim current
Chrome Auto/PQ behavior. Unsupported advertised historical algorithms cannot
be negotiated: rustls still requires an implemented TLS 1.3 cipher/group.
HRR, TLS 1.2, session resumption, real ECH and post-quantum key exchange are
not enabled. Chrome's advertised Brotli certificate compression is backed by
rustls's bounded decompressor.

Reality's server forces an Ed25519 temporary-certificate handshake signature
even though these two original browser signature lists omit Ed25519. As in
Go Reality, the unchanged browser list is emitted; the actual Ed25519 CV is
cryptographically verified using rustls's ring provider.

The record reader reads a five-byte header, validates the bounded length, then
feeds exactly that record into rustls. It never swallows a raw TCP tail. The
four `poll_*_direct` methods independently transition read/write ownership for
Vision: reads drain remaining decrypted plaintext and any partially read raw
prefix; writes flush all accepted TLS data before accepting raw bytes. A
pending write transition forbids new ordinary TLS writes, and direct shutdown
does not append close_notify. The writer accepts at most 16 KiB plaintext per
call, output is bounded to 64 KiB, records to TLS 1.3's 16 KiB + 256 bytes,
and inbound handshake wire data to 64 KiB.

See `patches/README.md` for the isolated rustls vendor patch and upstream-test
asset limitations. Project test and Go interoperability results are recorded
by the workspace's central validation workflow, not inferred from source.
