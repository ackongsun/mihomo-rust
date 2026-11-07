# VMess protocol source and changes

The client AEAD header layout, nested KDF, and record masking/padding order
are adapted from [shoes](https://github.com/cfal/shoes), release 0.3.2,
commit `11ec08cdca1b8eb21c526a92a39658426a0a2bdb`, primarily
`src/vmess/{sha2.rs,vmess_handler.rs,vmess_stream.rs,nonce.rs}`.
The complete upstream MIT notice is in `LICENSE-shoes`.

This is a client-only extraction, using ring for AES-GCM, ChaCha20-Poly1305
and SHA256, and RustCrypto for AES block encryption, MD5 and SHAKE128.
It does not include upstream server listeners, routing, runtimes, TUN,
Reality, QUIC, mux or its mandatory aws-lc dependency.

Differences from that source:

- One generic caller-owned stream, explicit state machines, reusable bounded
  record buffers, no tasks, queues, DNS or per-connection OS threads.
- Reject body lengths smaller than padding plus tag before subtraction;
  validate authenticated response lengths before allocation.
- Authenticate the encrypted empty TCP terminator before accepting EOF.
  An authenticated empty UDP record remains a valid datagram. Unencrypted
  none/zero UDP length zero is indistinguishable from EOF and cannot be sent
  as an empty datagram.
- Stop after 65536 AEAD body nonces, without wrapping or reusing nonce zero.
  This is stricter than the Go baseline and limits each connection's AEAD
  records; it does not transparently reconnect existing TCP streams.
- Match Go sing-vmess 0.2.5: `none` and `zero` use security 5, raw TCP bodies,
  and plain chunked UDP; `auto` selects AES for x86_64/s390x/aarch64.
- Default UUID parsing falls back to UUIDv5(nil, text), matching Go. Empty
  UUIDs and nonzero alterId are rejected. Configuration debug omits secrets.
- Request headers are written immediately and server response processing is
  deferred to the first read, preserving server-first protocols.
- Write TCP records up to 15000 plaintext bytes. Read wire lengths are
  bounded by u16. UDP payload bounds include tag and maximum padding.
- Authenticated-length, packetaddr, XUDP, mux and legacy headers are outside
  this crate's current public contract. TLS and WebSocket belong to the
  caller's transport layer and require separate runtime integration tests.

The source has been inspected and adapted; centralized Cargo checks and
real Go interoperability are coordinated by the root agent. Do not infer
that those checks passed merely from this source record.
