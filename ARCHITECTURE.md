# 架构与迁移约束（mihomo-rust）

本项目用 Rust 重构 mihomo，追求与 Go mihomo 及既有 mihomo-cpp 的**外部行为兼容**，不逐文件或逐类型翻译。参考实现位于相邻目录 `../mihomo-cpp`（C++ 版）与 `../mihomo-go-reference`（Go 上游）。验证流程参照 mihomo-cpp 标准。

## 设计边界

沿用 mihomo-cpp 已验证的分层：

```text
configuration ──> immutable RuntimeSnapshot <── providers / health checks
                         │
inbounds ──> FlowMetadata ──> rule engine ──> outbound registry ──> transports
                         │
                         └──> tracker / metrics ──> controller (REST/WS)
```

- `FlowMetadata`（`mihomo-common`）是 TCP、UDP、TUN、redir/TPROXY 等入口共享的规范化流描述，路由层不依赖具体 listener。
- `Outbound` 只暴露 connect/packet 能力和元数据；协议握手、TLS、复用与底层 dialer 分层实现，路由不按协议分支。
- 规则编译后生成不可变结构；热路径不解析字符串、不持有 YAML 节点，更新通过原子替换快照完成。
- provider 在后台生成新快照，校验成功后一次发布；失败不污染正在服务的配置。
- 所有队列、buffer、cache、连接表都必须有容量或淘汰策略，不接受隐式无限增长；大块数据在堆上由所有权与预算/背压管理（`BoundedBuffer`）。
- 运行时使用 `tokio` 异步任务，不为每连接新增 OS 线程或常驻任务栈。

## 运行时与技术栈选型（已定）

- 异步运行时：`tokio`（多线程调度器）替代 tRPC Fiber Reactor。
- 控制面：`axum`/`hyper` 提供 REST/WebSocket 兼容 API（controller 批次接入）。
- 日志：`tracing` + `tracing-subscriber` + `tracing-appender`，有界滚动文件，单一日志运行时。
- TLS：常规 TLS 用纯 Rust 的 `rustls`（利于 musl 交叉编译与内存安全）；VLESS Reality/uTLS 指纹在 `crates/` 下单独建包定制（对齐 cpp 的 OpenSSL `reality_hook.patch` 思路），排在非 Reality 协议之后。
- 序列化：`serde` + `serde_yaml`（注意 `serde_yaml` 上游已标记 deprecated，仍广泛使用；若维护状态恶化，切换到 `serde_yml` 等后继 crate，属受测的兼容迁移）。

## 第三方依赖映射（cpp → Rust）

| mihomo-cpp third_party | 用途 | mihomo-rust crate | 状态 |
|---|---|---|---|
| trpc_cpp | Fiber Reactor 运行时 / HTTP 控制面 / 日志 | `tokio` + `axum`/`hyper` + `tracing` | 运行时已接入（app 入口 + transport TCP 切片）；控制面待接入 |
| openssl（+reality_hook.patch） | TLS、加密、Reality/uTLS | `rustls` + `aws-lc-rs`/`ring`；Reality 单独定制包 | 未接入 |
| blake3 | SS2022 密钥派生 | `blake3` | 未接入 |
| cares | 异步 DNS 解析 | `hickory-resolver` | 未接入 |
| maxminddb | GeoIP/GeoSite | `maxminddb` | 未接入 |
| miniz / zlib | 压缩、ZIP（provider/geo 下载） | `flate2`（+ `zip` 如需） | 未接入 |
| re2 | 正则规则 | `regex` | 未接入 |
| picohttpparser / llhttp | HTTP 解析 | `httparse` | 已接入（mihomo-inbound HTTP CONNECT 握手） |

原则：基础工具复用稳定生态，确实需要定制再在项目内单独建包。未接入的依赖随对应模块批次引入，避免未使用的依赖。

## 模块 → crate 映射与迁移顺序

mihomo-cpp 的模块（`src/`）对应到 mihomo-rust 的 crate（`crates/`）。当前仅实现基础切片，其余为规划边界，随批次落地，不预建空壳。

| mihomo-cpp 模块 | 职责 | mihomo-rust crate | 状态 |
|---|---|---|---|
| `common` | FlowMetadata、有界缓冲、通用类型 | `mihomo-common` | ✅ 首批已实现+测试 |
| `config` | YAML schema、默认值、语义校验、快照构建 | `mihomo-config` | 🟡 子集已实现+测试 |
| `app` | 进程入口、启动/关闭编排 | `mihomo`（bin） | 🟡 入口垂直已实现 |
| `transport` | TCP/UDP relay、拨号、listener、TUN | `mihomo-transport` | 🟡 TCP 切片已实现+测试（双向中继 `copy_bidirectional` 半关闭传播+字节计数、目标感知拨号（IP 直连/域名 resolver、禁 port 0）、有界并发 accept 循环（满额即关、handler panic 隔离））；TLS/UDP/TUN/TPROXY 待接入 |
| `transport`（inbound_handshake） | mixed/HTTP/SOCKS/redir/TPROXY/TUN 入口协议握手 | `mihomo-inbound` | 🟡 SOCKS5 + SOCKS4/4a + HTTP CONNECT 服务端握手、mixed 首字节协议分类已实现+测试（认证复用 `mihomo-auth`、wire 解析复用 `mihomo-protocol`、HTTP 解析用 `httparse`，值语义增量状态机；8 KiB/64 头上限、authority 先于认证校验、407/403/200 认证状态对齐 cpp）；HTTP absolute-form forward（body/keep-alive/upgrade 重写）、redir/TPROXY/TUN 待接入 |
| `outbound` | direct/reject 与代理协议 adapter、registry | `mihomo-outbound` | 🟡 注册表骨架已实现+测试（`RouteId` 0/1/2 内建 DIRECT/REJECT/REJECT-DROP + 配置顺序冻结、名字校验（非空/≤512B/无 NUL/去重含保留名/≤1024 项/至少一种网络）、`decide` fail-closed 决策、`describe` 能力描述、大小写敏感 name 解析）；connect/packet factory 与 `DialPlan` 随 transport 批次接入 |
| `protocol` | SS/SS2022/VMess/VLESS/Trojan/SOCKS 编解码 | `mihomo-protocol` | 🟡 SOCKS5 + SOCKS4/4a wire 编解码已实现+测试（三态 `Parse`、地址/请求/UDP 数据报解析、固定 262B 无分配应答/UDP 头编码、SOCKS4 CONNECT 解析 + 8B 应答编码、SOCKS5 客户端出站握手编解码（问候/RFC1929 认证请求编码、方法/认证/CONNECT 应答解析、REP 1-8 语义化 `ReplyCode`、CONNECT 请求编码）、HTTP CONNECT 客户端编解码（endpoint host 校验、authority 构造、请求头组装（默认头可大小写不敏感覆盖）、Basic 凭据、三态应答头解析（仅 200 成功）））；方法协商+RFC1929 认证已在 `mihomo-inbound` 落地，其余协议（SS/VMess/VLESS/Trojan）待接入 |
| `rules` | metadata、规则编译/匹配、sub-rules | `mihomo-rules` | 🟡 文本规则解析+首匹配 matcher 已实现+测试（GEOIP/GEOSITE/PROCESS/正则/sub-rules 待接入） |
| `routing` | 选路、组解析、能力过滤 | `mihomo-routing` | ⬜ 规划 |
| `dns` | resolver、cache、fake-ip、DoH/DoT/DoQ | `mihomo-dns` | ⬜ 规划 |
| `provider` | proxy/rule provider、健康检查、缓存 | `mihomo-provider` | ⬜ 规划 |
| `controller` | REST/WebSocket 兼容 API | `mihomo-controller` | ⬜ 规划 |
| `core` | RuntimeSnapshot、连接跟踪、重载生命周期 | `mihomo-core` | 🟡 RuntimeSnapshot 切片已实现+测试（规则编译、内建（DIRECT/REJECT/REJECT-DROP）+代理名称空间去重、折入 sniff 域名的路由决策）；连接跟踪/原子重载待接入 |
| `sniff` | TLS/HTTP/QUIC 域名嗅探 | `mihomo-sniff` | 🟡 TLS SNI + HTTP Host 已实现+测试（QUIC 待接入） |
| `geo` | GeoIP/GeoSite 加载与匹配 | `mihomo-geo` | ⬜ 规划 |
| `storage`（bbolt） | Fake-IP/selected 持久化，Go cache.db 兼容 | `mihomo-storage` | ⬜ 规划 |
| `auth` | inbound 认证 | `mihomo-auth` | 🟡 用户名/口令 + HTTP Basic（常数时间比较）已实现+测试 |
| `health` | 健康探测策略/执行 | `mihomo-health` | ⬜ 规划 |
| `profile` | 多配置 profile | `mihomo-profile` | ⬜ 规划 |
| `runtime_telemetry` | 指标/遥测 | `mihomo-telemetry` | ⬜ 规划 |

迁移顺序（对齐 cpp）：

1. 配置模型、`FlowMetadata`、运行时快照与差分测试框架。**（进行中：common + config 子集、rules 文本解析/matcher、sniff TLS+HTTP、auth 认证、core 运行时快照（含 REJECT-DROP 内建）、protocol SOCKS5/SOCKS4 编解码 + SOCKS5/HTTP CONNECT 客户端握手编解码、inbound SOCKS5/SOCKS4/HTTP CONNECT 握手 + mixed 首字节检测、outbound 注册表骨架、transport TCP 切片（中继/拨号/有界 accept）已落地）**
2. OpenWrt 必需入口：mixed、redir、TPROXY、TUN，补齐 TCP/UDP 和认证。
3. 常用出站：SOCKS5、HTTP、Shadowsocks、VMess、VLESS、Trojan，并建立协议互操作测试。
4. provider 动态成员、自动组选择持久化、DNS/fake-ip、完整规则与 rule/provider。
5. 对齐控制 API、热更新、连接跟踪、日志/流量 WebSocket。
6. 长尾协议、server listener；在目标路由器执行 RSS、吞吐、延迟和长稳测试。

## 验证标准（参照 cpp）

- 批次门禁：`./build.sh check` = `cargo fmt --all --check` + `cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace`。
- 阶段边界：全量 Release 构建、内存/线程 sanitizer（unsafe/FFI 部分用 ASan/Miri 视风险）、Go 差分/互通集中在功能阶段完成时执行。
- 测试用合成配置、临时密钥和本地端点，不连接真实代理节点，不输出真实凭据。

## 完成定义

一个功能只有满足以下条件才能在 COMPATIBILITY.md 矩阵中标为“完成”：

- 相同配置在 Go/Rust 两端得到一致的接受/拒绝和默认值；
- 成功、超时、取消、错误码及协议 wire format 有自动化测试；
- 控制 API 的状态码、JSON schema 和 WebSocket 事件兼容；
- OpenWrt musl 目标成功构建，并记录空载/压力 RSS 与吞吐回归阈值；
- 不存在无界容器、每连接线程或热路径 YAML/JSON 解析。
