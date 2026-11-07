# 兼容矩阵（mihomo-rust）

本文件如实记录 mihomo-rust 相对 Go mihomo / mihomo-cpp 的支持与验收状态。所有“对齐”结论必须同时通过：配置语料测试、协议 wire format 测试、Go/Rust 差分或互通测试以及 OpenWrt 目标机资源测试。仅能解析字段不计为功能已完成。

区分四个层级并如实标注：**用例已编写** / **定向验证通过** / **全量回归通过** / **真实 Go 互通通过**。当前处于 0.1 脚手架阶段，绝大多数能力尚未实现。

## 当前状态（2026-11-07）

| 领域 | 能力 | 状态 | 说明 |
|---|---|---|---|
| 运行时/工具链 | Cargo workspace、tokio、tracing 滚动日志、fmt/clippy 门禁 | 🟡 脚手架 | `./build.sh check` 全绿；仅主机 `aarch64-apple-darwin` |
| common | `FlowMetadata`、`Network`、`Destination` | ✅ 定向验证通过 | 11 项单测 |
| common | `BoundedBuffer`（定长、容量检查、zero-copy tail、compact、drain 复位） | ✅ 定向验证通过 | 覆盖 append/commit/consume 越界与紧凑 |
| config | YAML 解析 + 语义校验子集（general/dns/proxies/rules 结构） | ✅ 定向验证通过 | 13 项单测 |
| config | `dns.enhanced-mode` 语义：fake-ip/normal 接受，redir-host 报 Unsupported，其他报 Validation | ✅ 定向验证通过 | 对齐 cpp 拒绝语义 |
| config | 非内建代理节点结构校验（name/type/server/port） | ✅ 定向验证通过 | builtin direct/reject 免 server/port |
| app 入口 | `-d/-t` 参数、配置加载校验、tracing 初始化、SIGINT/SIGTERM 干净关闭 | 🟡 定向验证通过 | `-t` 手测三例（合法/redir-host/缺 server）；数据面未接线 |
| 控制面 | REST/WebSocket 兼容 API | ⬜ 未实现 | 规划 `axum`/`hyper` |
| inbound | SOCKS5 服务端握手状态机：方法协商（no-auth / username-password，服务端有凭据或客户端仅提供 user-pass 时选认证）、RFC1929 认证（复用 `mihomo-auth`）、CONNECT/UDP ASSOCIATE 请求解析（复用 `mihomo-protocol`）；值语义增量、截断返回 `NeedMore`、终态返回 `Reject`、域名去尾点归一化 | ✅ 定向验证通过 | 28 项单测；非 UTF-8 凭据相对 cpp 收紧为拒绝（已在代码注明）；尚未接入 listener/dialer |
| inbound | SOCKS4/4a 服务端握手：CONNECT 请求解析（复用 `mihomo-protocol`）、userid 以空口令认证（复用 `mihomo-auth`）、域名去尾点归一化、8B 应答内联编码（granted 90 / rejected 93，回显请求 endpoint） | ✅ 定向验证通过 | 11 项单测；非 UTF-8 userid 收紧为拒绝；尚未接入 listener/dialer |
| inbound | mixed 端口首字节协议分类（0x05→SOCKS5、0x04→SOCKS4、其余→HTTP） | ✅ 定向验证通过 | 6 项单测；kind 专属拒绝与 HTTP absolute-form forward 待接入 |
| inbound | HTTP CONNECT 服务端握手：`httparse` 解析、8 KiB/64 头上限、authority 先于认证校验（对齐 cpp 解析顺序）、Basic 认证状态（匿名 200 / 缺失或非 Basic 407 challenge / 凭据错误 403）、截断返回 `NeedMore`、终态拒绝；拨号后 200/502 应答由调用方组帧（对齐 cpp `FinalTcpReply`，407/403 内联） | ✅ 定向验证通过 | 29 项单测；HTTP absolute-form forward（body/keep-alive/upgrade 重写）待接入；尚未接入 listener/dialer |
| auth | inbound 用户名/口令 + HTTP Basic 认证（`subtle` 常数时间比较、匿名放行、未知用户假比较、非 UTF-8 拒绝） | ✅ 定向验证通过 | 21 项单测；尚未接入 listener |
| outbound | 注册表骨架：`RouteId` 冻结顺序（内建 DIRECT/REJECT/REJECT-DROP + 配置顺序）、名字校验（非空/≤512B/无 NUL/去重含保留名/≤1024 项/至少一种网络）、`decide`（内建直答、未知/越界 fail-closed REJECT、网络能力缺报 Unsupported）、`describe`、大小写敏感 name 解析 | ✅ 定向验证通过 | 12 项单测；对齐 cpp `outbound_registry`；connect/packet factory 与 `DialPlan` 待 transport 批次 |
| transport | TCP 双向中继（`copy_bidirectional` 半关闭传播、双向上行/下行字节计数）、目标感知拨号（IP 直连、域名经 tokio resolver 解析、禁 port 0）、有界并发 accept 循环（`Semaphore::try_acquire_owned` 满额即关连接、handler panic 不影响 accept 循环） | ✅ 定向验证通过 | 10 项单测（仅 127.0.0.1/localhost 本地端点）；采用 tokio 惯用形态承接 cpp Fiber pump 行为语义（半关闭、有界并发），不逐行翻译 cpp 契约校验；TLS/UDP/TUN/TPROXY 待后续 |
| protocol | HTTP CONNECT 客户端出站编解码：endpoint host 校验（1-253B、控制字符/127 与 `/?#@\[]%` 拒绝、含冒号须为合法 IPv6）、authority 构造（IPv6 加括号、禁 port 0）、请求头组装（默认 `Host`/`Proxy-Connection: Keep-Alive`/`User-Agent: Go-http-client/1.1` 可被自定义头大小写不敏感覆盖且不重复；头名 token/≤128B、头值控制字符/≤4096B 校验；总 ≤8192B）、Basic 凭据（非空、≤4096B、base64）、三态应答头解析（`HTTP/1.0|1.1` + 3 位状态码、仅 200 成功、其他状态携带数值且不校验头行、头行结构校验、8192B 上限） | ✅ 定向验证通过 | 20 项单测（协议 crate 合计 95）；对齐 cpp `http_outbound.cc` wire 语义；尚未接入 dialer |
| protocol | SOCKS5 客户端出站握手编解码：问候（`{5,1,0}`/`{5,1,2}`）、RFC1929 认证请求（字段 ≤255B，越界拒绝）、方法/认证应答解析（仅 0/2 方法、`{1,0}` 成功，0xff/未知/错版本拒绝）、CONNECT 应答解析（REP=0 解析 BND（三态，提前负载不消费）、REP 1-8 语义化 `ReplyCode`、未知 REP/RSV/错版本拒绝）、CONNECT 请求编码（CMD=1、禁 port 0） | ✅ 定向验证通过 | 24 项单测（协议 crate 合计 75）；对齐 cpp `socks5_outbound.cc` wire 语义（errno 映射延至 transport 层）；尚未接入 dialer |
| protocol | SOCKS5 wire 编解码：地址/请求/UDP 数据报解析（三态 `Parse`）、应答/UDP 头固定 262B 无分配编码；对齐 cpp 的 VER/RSV/CMD/ATYP、CONNECT 禁 port 0、UDP 非零 RSV/FRAG 拒绝、域名 `:[]%`/NUL 拒绝 | ✅ 定向验证通过 | 51 项单测；新增 SOCKS4/4a CONNECT 解析（256B 字段上限、空域回退 marker IP、非 UTF-8 域收紧为拒绝）+ 8B 应答编码；方法协商 + RFC1929 认证已在 `mihomo-inbound` 批次落地；SS/VMess/VLESS/Trojan 待接入 |
| rules | 文本规则解析（MATCH/DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/IP-CIDR/IP-CIDR6/SRC-IP-CIDR，含 `no-resolve`）+ 首匹配 matcher | ✅ 定向验证通过 | 29 项单测；GEOIP/GEOSITE/PROCESS/正则/sub-rules 待接入 |
| routing | 组解析、能力过滤、选路 | ⬜ 未实现 | |
| core | `RuntimeSnapshot`：规则编译、内建（DIRECT/REJECT/REJECT-DROP）+代理名称空间去重、折入 sniff 域名的首匹配路由决策 | ✅ 定向验证通过 | 13 项单测；连接跟踪/原子重载/出站注册表待接入 |
| dns | resolver/cache/fake-ip/DoH/DoT/DoQ | ⬜ 未实现 | |
| provider | proxy/rule provider、健康检查、持久化 | ⬜ 未实现 | |
| storage | Fake-IP/selected 持久化、Go cache.db 兼容 | ⬜ 未实现 | |
| sniff | TLS ClientHello SNI + HTTP `Host` 域名嗅探（全边界检查、截断/垃圾输入不 panic） | ✅ 定向验证通过 | 32 项单测；QUIC 待接入 |
| geo | GeoIP/GeoSite 加载与匹配 | ⬜ 未实现 | |
| OpenWrt | musl 交叉构建、设备 RSS/吞吐/长稳验收 | ⬜ 未实现 | |

## 验证记录

- **首批定向验证（2026-11-07，主机 `aarch64-apple-darwin`，Rust 1.92）**：`cargo build --workspace`、`cargo test --workspace`（24 项：common 11 + config 13）、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo fmt --all --check` 全部通过。`mihomo -t` 手测合法/redir-host/缺 server 三例，退出码与错误语义符合预期。
- **第二批并行迁移定向验证（2026-11-07，主机 `aarch64-apple-darwin`）**：新增 `mihomo-rules`（29）、`mihomo-sniff`（32）、`mihomo-auth`（21）三个 crate，一次集中门禁 `./build.sh check`（`cargo fmt --all --check` + `cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace`）全绿，workspace 合计 106 项单测通过。新增依赖 `ipnet`、`base64`、`subtle`（均为稳定生态）；sniff 的 TLS/HTTP 解析为手写、零外部依赖、全边界检查。
- **第三批运行时快照定向验证（2026-11-07，主机 `aarch64-apple-darwin`）**：新增 `mihomo-core`（13 项单测），把 `config`→`rules` 编译为不可变 `RuntimeSnapshot`，冻结内建（DIRECT/REJECT）+ 代理出站名称空间并去重，路由决策折入可选 sniff 域名（对齐 Go：sniff 成功时覆盖用于匹配的 host）。一次集中门禁 `./build.sh check` 全绿，workspace 合计 119 项单测通过；本批无新增外部依赖。
- **第四批协议编解码定向验证（2026-11-07，主机 `aarch64-apple-darwin`）**：新增 `mihomo-protocol`（37 项单测），实现 SOCKS5 wire 编解码（地址/请求/UDP 数据报解析 + 应答/UDP 头编码），三态 `Parse`、固定 262 字节无分配编码，语义对齐 cpp `//src/protocol/socks5`（CONNECT 禁 port 0、UDP 非零 RSV/FRAG 拒绝、域名 `:[]%`/NUL 拒绝；非 UTF-8 域名相对 cpp 收紧为错误，已在代码注明）。一次集中门禁 `./build.sh check` 全绿，workspace 合计 156 项单测通过；本批无新增外部依赖。
- **第五批 SOCKS5 入站握手定向验证（2026-11-07，主机 `aarch64-apple-darwin`）**：新增 `mihomo-inbound`（28 项单测），实现 SOCKS5 服务端握手状态机（方法协商、RFC1929 认证复用 `mihomo-auth`、CONNECT/UDP ASSOCIATE 请求解析复用 `mihomo-protocol`），值语义增量、截断返回 `NeedMore`、终态拒绝；非 UTF-8 凭据相对 cpp 收紧为拒绝（已在代码注明）。一次集中门禁 `./build.sh check` 全绿，workspace 合计 184 项单测通过；本批无新增外部依赖。
- **第六批 SOCKS4 + mixed 检测定向验证（2026-11-07，主机 `aarch64-apple-darwin`）**：`mihomo-protocol` 新增 SOCKS4/4a wire 编解码（14 项，合计 51），`mihomo-inbound` 新增 SOCKS4/4a 服务端握手（11 项）与 mixed 首字节协议分类器（6 项，合计 45）。SOCKS4 语义对齐 cpp `//src/protocol/socks4` 与 inbound 的 SOCKS4 分支：CD 仅 CONNECT、字段 256B 上限、SOCKS4a（DSTIP=0.0.0.x）域名解析、空域回退 marker IP、userid 以空口令认证、应答回显请求 endpoint（granted 90/rejected 93）、域名去尾点归一化；非 UTF-8 域名/userid 相对 cpp 收紧为拒绝（已在代码注明）。mixed 分类器 0x05→SOCKS5、0x04→SOCKS4、其余→HTTP，kind 专属拒绝与 HTTP handler 待后续批次。一次集中门禁 `./build.sh check` 全绿，workspace 合计 215 项单测通过；本批无新增外部依赖。
- **第七批 HTTP CONNECT 握手定向验证（2026-11-07，主机 `aarch64-apple-darwin`）**：`mihomo-inbound` 新增 HTTP CONNECT 服务端握手（29 项，合计 74），新增依赖 `httparse`（稳定生态）。语义对齐 cpp `//src/protocol/http_proxy_request` 与 inbound 的 HTTP 分支：8 KiB 头上限（`kHttp1MaximumHeadBytes`）、64 头上限（`kHttp1MaximumFields`）、仅 HTTP/1.0/1.1、CONNECT authority-form 校验（拒绝 `@`/裸 IPv6/非法 host 文本/port 0/空 port）、authority 先于认证校验、首个 `Proxy-Authorization` 头生效、Basic 认证三态（匿名 200 / 缺失或非 `Basic ` 前缀 407 challenge / base64 解码失败、无冒号或凭据错误 403）、非 CONNECT（absolute-form forward 未接线）无应答关闭；拨号后 200/502 由调用方组帧（对齐 cpp `FinalTcpReply`）。一次集中门禁 `./build.sh check` 全绿，workspace 合计 244 项单测通过。
- **第八批出站基础定向验证（2026-11-07，主机 `aarch64-apple-darwin`）**：三切片一次门禁。`mihomo-core` 内建名称空间对齐 cpp 补入 `REJECT-DROP`（RouteId 2）。`mihomo-protocol` 新增 SOCKS5 客户端出站握手编解码（24 项，合计 75）：问候/RFC1929 认证请求编码（字段 ≤255B）、方法/认证应答解析（仅接受已提供的 0/2 方法、`{1,0}` 成功；0xff/未知方法/错版本拒绝）、CONNECT 应答解析（REP=0 三态解析 BND 且不消费提前负载、REP 1-8 映射语义化 `ReplyCode`（对齐 cpp `ReplyError` 的 errno 表，映射延至 transport 层）、未知 REP/非零 RSV/错版本/非 UTF-8 域拒绝）、CONNECT 请求编码（CMD=1、禁 port 0）。新建 `mihomo-outbound`（12 项）：`RouteId` 冻结顺序、名字校验（非空/≤512B/无 NUL/去重含保留名/≤1024 项/至少一种网络）、`decide`（内建直答、越界 fail-closed REJECT、网络能力缺 Unsupported）、`describe`、大小写敏感 `resolve_name`，对齐 cpp `outbound_registry`。一次集中门禁 `./build.sh check` 全绿，workspace 合计 280 项单测通过；本批无新增外部依赖。
- **第九批 HTTP 出站编解码定向验证（2026-11-07，主机 `aarch64-apple-darwin`）**：`mihomo-protocol` 新增 HTTP CONNECT 客户端出站编解码（20 项，合计 95），对齐 cpp `http_outbound.cc` wire 语义：endpoint host 校验（`ValidHost`/`ValidEndpointHost`：1-253B、控制字符/127 与 `/?#@\[]%` 拒绝、含冒号须为合法 IPv6）、authority 构造（IPv6 加括号、禁 port 0）、请求头组装（默认 `Host`/`Proxy-Connection: Keep-Alive`/`User-Agent: Go-http-client/1.1`，自定义同名头大小写不敏感覆盖且不重复输出；头名 token/≤128B、头值控制字符/≤4096B 校验；总 ≤8192B）、Basic 凭据编码（非空、各 ≤4096B、编码后 ≤4090B）、三态应答头解析（`\r\n\r\n` 定界、`HTTP/1.0|1.1 ` + 3 位状态码、仅 200 成功、其他状态携带数值且不校验头行（对齐 cpp 提前返回）、成功时逐头行结构校验、8192B 上限）。一次集中门禁 `./build.sh check` 全绿，workspace 合计 300 项单测通过；本批无新增外部依赖。
- **第十批 transport 骨架定向验证（2026-11-07，主机 `aarch64-apple-darwin`）**：新建 `mihomo-transport`（10 项单测，仅 127.0.0.1/localhost 本地端点），三个切片：双向中继（`tokio::io::copy_bidirectional`，一侧 EOF 半关闭传播到对端写侧、完成时上报双向字节计数）、目标感知拨号（IP 直连、域名经 tokio resolver 解析、port 0 拒绝 `InvalidInput`）、有界并发 accept 循环（`Semaphore::try_acquire_owned`，满额即关闭新连接不排队、handler panic 不影响 accept 循环、accept 失败向调用方返回错误）。采用 tokio 惯用形态承接 cpp `stream_relay`/`tcp_server` Fiber pump 的行为语义（半关闭传播、有界并发、计数上报），不逐行翻译 cpp 的 Pump 契约校验；修复了 `relay_propagates_upstream_close` 测试在 upstream 关闭后因 `copy_bidirectional` 等待对端 EOF 而挂起的问题（测试侧补齐关闭）。一次集中门禁 `./build.sh check` 全绿，workspace 合计 310 项单测通过；新增依赖 tokio（workspace 已有），无新增第三方。
- 尚未执行：全量 Release 交叉构建、sanitizer（unsafe/FFI 目前无）、任何 Go/Rust 差分或互通、OpenWrt 设备验收。

## 已知约束与后续

- `serde_yaml` 上游标记 deprecated，当前功能正常；若维护状态恶化，迁移到后继 crate（受测的兼容迁移）。
- 配置模型仅覆盖子集，未建模的顶层 section（proxy-groups、tun、rule-providers 等）被容忍但不校验；随各 section 落地逐段严格化。
- VLESS Reality/uTLS 无稳定现成 crate，将在项目内单独建包定制，排在非 Reality 协议之后。
