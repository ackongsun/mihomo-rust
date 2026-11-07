# Protocol boundary and reference pin

Wire semantics were compared with Go mihomo commit
`ac017cdd246ce8bd547653d927e7bf77d7ee73d5`: `transport/vless/conn.go`,
`transport/vless/vision/{conn,padding,filter}.go`, and its pinned
`github.com/metacubex/sing-vmess v0.2.5` XUDP/Mux codecs. CPP's
`BuildRealityAuth`, `VisionDecoder`, `VisionWriter`, and raw-handoff tests were
reviewed through CodeGraph. This crate is an independent bounded Rust state
machine; it does not vendor either implementation or embed its TLS engine.

`uuid` supplies identity parsing and `getrandom` supplies padding length
randomness. `tokio` supplies caller-driven IO traits. No task, socket, DNS
resolver, credential logger, or process-global runtime is introduced.

`connect_tcp` supports ordinary VLESS TCP over any caller-owned async stream.
`connect_vision_tcp` additionally requires an already authenticated TLS1.3
transport implementing `VisionTransport`. Raw methods must preserve decoded
TLS tails and already-read raw bytes and flush pending encrypted writes before
switching; the protocol layer never reaches through a TLS implementation.

`connect_mux` and `connect_vision_mux` open VLESS command3 with no target in the
initial request. `VlessDatagram` owns one session0, two fixed 65811-byte frame
buffers, and the complete progress of pending reads and writes. `send` takes a
resolved IP target; `recv` returns the explicit IP source or the initial target
when the reply omits its source. DNS and per-channel peer authorization remain
caller-owned. Domain response sources are rejected rather than resolved here.
Cancelling `recv` cannot lose a partial frame. Cancelling `send` may leave its
owned packet in flight; a later send drains it before encoding the next packet.

The pure XUDP module provides borrowed frame codecs beneath this connection.
An empty data frame is distinct from a control-only frame or EOF. The fixed Go
server drops empty Mux payloads before its UDP handler; this is a known interop
observation, not a reason to discard valid zero-length data here.

Runtime integration, workspace registration, compilation, full regression,
Go interoperability, and device acceptance are separately tracked by root.
