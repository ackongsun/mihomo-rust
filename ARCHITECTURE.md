# 架构与迁移约束（mihomo-rust）

本项目用 Rust 重构 mihomo，追求与 Go mihomo 及既有 mihomo-cpp 的**外部行为兼容**，不逐文件或逐类型翻译。参考实现位于相邻目录 `../mihomo-cpp`（C++ 版）；固定 Go 上游基线当前检出于忽略目录 `target/go-reference`，提交见 COMPATIBILITY.md。验证流程参照 mihomo-cpp 标准。

## 设计边界

沿用 mihomo-cpp 已验证的分层：

```text
configuration ──> immutable RuntimeSnapshot <── providers / health checks
                         │
inbounds ──> FlowMetadata ──> rule engine ──> outbound registry ──> transports
                         │
                         └──> tracker / metrics ──> controller (REST/WS)
```

当前 `mihomo-api` 已接入 HTTP REST、主动探测、规则资源库存/更新，以及 connections/traffic/memory 周期流和限定范围的日志 HTTP/WS 订阅；客户端 TCP/UDP 连接注册表与累计计量由 core 共享。app 的 `reload::Supervisor` 串行接纳 SIGHUP、HTTP PUT/PATCH 与库 handle 请求，监督完整重载的候选准备、发布及旧代回收；rule-provider 内容初载与更新由运行代资源 owner 管理。内部 DNS/资源连接展示及 proxy-provider 动态成员仍未接入；各功能的当前合同与验收范围见下述对应章节。

- `FlowMetadata`（`mihomo-common`）是 TCP、UDP、TUN、redir/TPROXY 等入口共享的规范化流描述，路由层不依赖具体 listener。来源包含 `source_ip` 和可选 `source_port`，透明入口使用 `with_source_addr` 保留内核给出的完整来源。
- `mihomo-outbound::OutboundRegistry` 保存出站名称、RouteId 与 TCP/UDP 能力；core 以 `TcpAdapter` 等编译后枚举保存协议设置，按选中的叶节点调度具体实现。协议握手、TLS 与底层 dialer 在各 crate 中分层，字节流复用共享的异步 IO 与 `TunnelStream`。
- 规则编译后生成不可变结构；热路径不解析字符串、不持有 YAML 节点，更新通过原子替换快照完成。
- rule-provider 在后台生成不可变候选，完成资源预检与容量预占后一次发布；失败保留正在服务的 catalog、资源缓存和更新时间。
- 所有队列、buffer、cache、连接表都必须有容量或淘汰策略，不接受隐式无限增长；大块数据在堆上由所有权与预算/背压管理（`BoundedBuffer`）。
- 运行时使用 `tokio` 异步任务，不为每连接新增 OS 线程或常驻任务栈。

## TCP 运行时切片（2026-11-07）

- `mihomo::ProxyServer` 在启动时编译配置、认证和完整快照，先绑定所有必需端口再运行；`-t` 使用同一编译路径但不绑定端口。
- `RuntimeSnapshot` 同时持有编译规则、对应 RouteId、`OutboundRegistry`、`RouteTable` 和出站连接设置。未知规则目标、错误组边和循环在启动时拒绝；未支持的节点保留独立失败工厂和固定隔离原因，不落回 DIRECT。
- 普通 SOCKS5/HTTP 连接在已有 TCP socket 上完成握手后返回 `TunnelStream`，HTTP 过读数据先重放；`relay_bidirectional` 对 `AsyncRead + AsyncWrite + Unpin` 泛型化，继续复用 Tokio `copy_bidirectional` 的背压和半关闭传播。
- 各 listener 共享一个 256 连接 `Semaphore`，在创建任务前获取配额。每个 listener 用 `JoinSet` 回收任务；显式停机等待全部 handler 清理，取消服务 future 则由所有权取消子任务。
- SOCKS 每连接 8 KiB 握手缓冲，协议探测与 SOCKS 握手共 15 秒。HTTP 每次请求头读取另限 15 秒、原始头 8 KiB/64 字段；HTTP 头观察适配约 16 KiB 堆缓冲，Hyper 自身缓冲也显式受限。10 秒总拨号期限包括按需 DNS 和代理握手；大块数据由有界中继/流式 body 承接，不按 Content-Length 分配或给整个上传强加连接建立时限。
- 规则匹配不分配或解析文本；仅到达允许解析的目标 IP 规则时调用共享异步地址 resolver，`no-resolve` 不触发解析。同角色 DIRECT 复用选路 IP；显式独立 `direct-nameserver` 按该角色重新解析。默认 localhost hosts 在规则前映射为 127.0.0.1，自定义 hosts 明确拒绝；普通 DNS/Fake-IP、DoH/DoT、上游策略及有界应答缓存见下文，GeoSite见文末本地资源合同，DoQ仍未实现。
- 保持单一 Tokio 运行时；HTTP 数据面复用 Hyper，而非翻译 C++ Reactor/pump。`rust-toolchain.toml` 跟随 stable。协议库的 HTTP 编解码接口仍可独立测试，运行时主要由 Hyper 处理 framing，仅边界观察适配复用已有 Http1BodyFramer。
- TCP 成功握手先于上游拨号，SOCKS5 BND 使用入站 socket 地址；HTTP 成功与认证失败均保留请求版本。REJECT 在成功握手后 EOF，REJECT-DROP 延迟 60 秒，普通 HTTP 转发则延迟后 502；服务/控制关闭可取消，内核TCP的明确传输错误现也可提前回收，正常FIN仍保持原等待（详见文末）。已通过固定 Go 基线的相应用例；仍不等于全部差分或设备验收。

## 网络与端口规则（2026-11-13）

- `NETWORK` 仅接受 TCP/UDP，类型与payload按既有大小写规范处理；API payload为小写。`SRC-PORT`/`DST-PORT`/`IN-PORT`共用编译后的 `PortRanges`（最多28对u16闭区间），不展开单个端口、不增加依赖，复用标准整数解析及既有规则执行器。匹配仅读取FlowMetadata，不解析文本、不分配、不触发DNS/GeoIP。原payload保留供 `/rules` 展示。
- 范围支持单值、`/`联合、倒序端点、Go的方括号修剪及空片段行为。超过28个输入片段在分配前拒绝，空片段也计入限制；空联合与`*`拒绝。Go将u64溢出截断到u16，Rust明确拒绝超过65535的端口；非IP规则的额外参数/no-resolve仍严格拒绝，不复制Go忽略这些参数的宽松行为。
- FlowMetadata新增 `inbound_port: Option<u16>`，缺失源/入站端口按0匹配。显式HTTP（含持久请求、CONNECT/101）、SOCKS4/5取真实接受连接的监听端口；TPROXY TCP显式取listener端口，不能把透明socket的原目标local_addr当作入站；透明UDP每张独立FlowTable持有监听端口。Fake-IP/redir-host还原保留源、目标、入站三个端口。
- SOCKS UDP在源IP/已锁定客户端tuple核验后，用真实UDP发送方构造完整source addr；不再丢失源端口。Rust每关联UDP临时端口与Go共享同配置端口的结构不同，逻辑IN-PORT保留原SOCKS/mixed TCP监听端口，便于同一订阅区分入站。没有新增连接/数据报状态机、队列或任务。
- Rust TUN TCP/UDP均没有逻辑代理listener，IN-PORT稳定为0。Go mixed/system TCP经内部动态forwarder，gvisor TCP取原目标port，TUN UDP为0；不伪造某一Go栈的动态/目标端口。内部DNS和显式测速重新构造自身metadata，保持未知来源/入站，不继承客户端身份；显式测速照旧绕过普通规则。

## Linux TUN 选型与实现合同（2026-11-08，私有设备基本路径已验）

本节功能基线为 `dd7f932`，已过主机门禁、Release/musl、sanitizer，以及 miwifi 私有 namespace 的完整 MTU9000 和 MTU1280 矩阵；具体计数及历史失败见 COMPATIBILITY.md。范围为 loopback UID 路由下的 DIRECT/SOCKS、双栈 TCP/UDP、DNS 劫持与本地 ICMP echo，不能外推 LAN/veth、Nikki 生产接管、加密透明路径或负载长稳。Rust 的 MTU1280 过 MTU 回复覆盖通过；Go 的 IPv6 raw 分片存在内核 routing-bypass，不计 Go 用户态分片回复覆盖。设备分片重叠及 IPv6 扩展头仍未验，单元覆盖单独记录。主目录后续 redir 开发改动不计入这份已验基线。

- 新建 `mihomo-tun`，复用 `smoltcp =0.12.0` 的 TCP 状态机、拥塞控制、校验和和异步唤醒，IP 头及有界分片重组复用 `etherparse =0.20.2`；不自行实现 TCP。`ipstack`、`netstack-smoltcp` 的现有高层通道/分配/UDP 边界不满足本项目容量合同，因此只复用底层库。0.14 的 IPv6 AnyIP 接收路径不满足透明目标要求，当前锁定经本批双栈数据包测试的 0.12。只开 IP medium、IPv4/IPv6、TCP/Cubic、UDP 和 async，不开 DHCP、以太网或内置分片重组。
- TUN 文件描述符复用 `tun-rs =2.8.18` 的 Tokio 接口，关闭默认特性、offload、PI 和 multiqueue，不增加运行时或每连接 OS 线程。发布源码保留于 `crates/mihomo-tun/vendor/tun-rs`，唯一功能补丁在 `TUNSETIFF` 原子加入 `IFF_TUN_EXCL`，避免名称检查与创建之间附着他人设备；来源、归档 SHA 和补丁范围见相邻 README。应用先确认 `/dev/net/tun` 已存在且为字符设备，禁止触发依赖的 mknod 回退。
- 配置使用 `stack: mixed` 名称，内部为 Rust 用户态 TCP/UDP 栈，不是 Go 的内核 TCP/gVisor 混合栈。当前默认 mixed、默认本地 ICMP echo，与 Go 默认 gVisor/真实 ICMP 转发有显式差异。auto-route、auto-redirect、auto-detect-interface、strict-route、GSO 和真实 ICMP 转发不支持；仅接受已知的惰性空选项，其他有效未实现选项报错。
- 应用只创建并配置自己的非持久设备；先保持 DOWN，必需监听器绑定成功后才 UP。异常启动和所有权释放会删除自有设备。地址赋值自然产生内核 local/connected 路由；应用不安装默认/策略路由、生产防火墙，不调用 resolvectl。地址默认取 Fake-IP 的主机部分 `/30`，IPv6 开启时加 `fdfe:dcba:9876::1/126`，遵循 Go 的接口 DNS peer 自动劫持语义；显式 `dns-hijack: []` 仍含接口 peer:53。
- TCP 在实际 Established/CloseWait 后才发布到应用；入队容量 1，TCB 与显式/TPROXY TCP 共用全局 256 额度，分配缓冲前准入。每 TCB 收发各 16 KiB，SYN 10 秒超时；已建立且仍被应用拥有的连接不新增空闲/FIN 总期限。应用释放后残留 TCB 最多再留 30 秒。RST、驱动错误与取消能及时唤醒拥有者，正常 FIN 保持半关闭。另有限制应用 handler 数为 256，避免 TCB 先退休后旧 handler 堆积。
- 帧输出 4 槽，UDP 接收载荷 2 槽、发送 1 槽，所有大块 buffer 在堆上循环复用。外层重组最多 4 个 64 KiB 数据报，每条最多 64 个片段、绝对 30 秒到期；冲突重叠或终片长度矛盾丢弃整条，重复片不续期。既有片范围与新终片先校验，再调用生态重组器，避免底层截短后历史范围越界。出站按实际 MTU 分片；不按外部长度无界分配。
- 透明 TCP 复用泛型 relay；TUN 与 TPROXY UDP 复用 `udp_flow::FlowTable`、规则/Fake-IP 恢复、来源授权及同一全局 32 流额度。DNS TCP/UDP 复用 `mihomo-dns::wire`，与独立监听共享 32 个请求和 16 个 TCP 客户端额度；同步解析成拥有数据的 UDP query 后先回收接收槽，再异步解析，避免两个有限接收槽被上游等待占住。DNS 正常 TCP EOF 在 5 秒预算内 shutdown 写侧，保证真实 TunStream 完成 FIN，不因 Drop 变成 RST。
- 验收工具只使用合成端点、私有 network namespace 和 loopback UID 路由。Go 参考构建开启 `with_gvisor`。由于 netns 不隔离系统 D-Bus，目标 PATH 可发现 resolvectl 时工具在任何初始化前拒绝执行，防止 Go 参考调用影响宿主 DNS；这不是产品的生产启动限制。共同语义、Rust 策略和 Go 观察分开计数，不能用 Go 丢弃分片/空包来放宽 Rust 断言。
- miwifi 实测没有 `timeout` 命令及 BusyBox 对应 applet。验收辅助 `fixture_timeout` 复用既有 Tokio signal/time 和安全的进程接口，仅运行同一私有目录内的指定夹具程序；持有并回收自己的子进程，控制端断开也受目标端期限约束。外层 shell 监督器以 PID、完整 argv、启动时间和 namespace 验证身份，状态文件先写完再同目录原子发布；整数 sleep 的等待子进程也纳入 TERM 清理。它不进入产品运行时，不替换系统工具。

## HTTP Controller 与手动选择持久化（2026-11-08）

以下实现合同已过940项Rust门禁、68项Python设施、Release/musl/Linux严格clippy及八包ASan/TSan各476项验证；最终Go1688共同严格、59Rust策略/4Go观察，以及设备私有HTTP实例8组短测通过。范围与保留失败见COMPATIBILITY.md末节；下文历史TPROXY/DNS数字仍属于各自时点，不外推完整Nikki或负载验收。

- `mihomo-api` 依赖 core 的最小公共视图、原子选择/mode 更新和指定节点连接接口，不让 core 依赖控制面。组 `now` 是直接成员，UDP 能力沿选中链计算；规则、普通转发与 probe 共用同一运行时快照。rule/direct/global 在配置和 PATCH 中大小写规范化，单次路由读取一次 mode；隐式 `GLOBAL` 为 DIRECT、REJECT、配置节点、原始配置组的有序手动组，用户自定义 GLOBAL 组保留。新增隐式组使用独立容量，仍允许 256 个用户组。
- 复用 `axum 0.8`、`tower-http 0.6`、`tower 0.5`，均为 MIT 许可，兼容项目 GPL；默认特性关闭，分别只开 HTTP/1/Tokio/matched-path、CORS 和 util。服务复用既有 Hyper 1、hyper-util Tokio IO/计时器和 http-body-util，避免自建 HTTP 解析/路由与第二运行时；不启用 axum WS、HTTP/2，不引入 reqwest。主动 HTTPS 探测沿用现有 rustls 信任和隧道接口，时间戳由 `time` 输出 RFC3339。本批musl/Linux严格clippy与设备私有HTTP基础短测通过；最终主机8,322,160B、musl8,300,168B。设备API实例单样本6336KiB/5threads/12fds，不代表峰值、吞吐或长稳，详见兼容记录。
- controller 独立绑定配置的 literal IP/端口，所有必需监听及资源初始化失败向启动方传播，已绑定端口通过所有权回滚。`secret` 使用脱敏 Debug 和固定解析错误；HTTP 使用精确 Bearer，普通 query token 无效；仅准确 WebSocket Upgrade 的非空 token 优先校验，不由 Bearer 覆盖错误 token。CORS 位于认证之外，默认 `*` 与允许私有网络，预检允许 Content-Type/Authorization 及 GET/POST/PUT/PATCH/DELETE，max-age 300。认证、错误和公共视图不回显凭据。
- REST 接入根/version、proxy map/单项、单数 group 列表/单项、规则/config 视图、手动 PUT 与 mode PATCH；rule-provider 库存与更新见下述规则资源合同，proxy-provider 列表仍为空。非空 proxy-provider、TLS/Unix/pipe controller 等有效未实现配置仍严格拒绝。未知资源 404、方法 405、非法输入 400；已知未实现操作 501。selector 的未知/重复字段或 trailing JSON 严格拒绝，作为与 Go 宽松解码的策略差异；PATCH 整批先校验，unsupported 有效修改不部分发布，`mode:null` 为成功 no-op。本地 UI、客户端连接REST及周期流见后节；该初始controller批次未实现这些后续能力，日志事件见后述批次；reload/restart/upgrade/storage仍不返回伪造成功。
- controller 独立最多 32 个 HTTP 连接；头（含请求行/trailers）限 8 KiB/64 字段，decoded body 累计限 64 KiB。header/body 分别 5 秒，普通 handler 5 秒、health/provider-update handler 31 秒；普通连接绝对寿命 30 秒，health/provider-update 连接 35 秒；后续周期流仅对有效stream延长owner寿命，详见周期流节。停机取消并回收连接任务，不为每连接创建 OS 线程。
- 普通响应限 1 MiB，单节点 `/proxies/{name}/delay` 固定小响应限 4 KiB（组测速仍 1 MiB），规则响应限 4 MiB，全局输出预算 8 MiB。公共大集合以借用视图和 Serde 有界 writer 流式序列化，避免先建立完整 JSON DOM；在构造响应前取得预算，permit 随 Bytes owner 保留到最终发送或丢弃，不能在 Hyper 预取 body frame 时提前释放。预算不含共享配置、协议/TLS、内核内存，不等于 RSS；超额请求返回明确容量错误。
- `/proxies/:name/delay` 和 `/group/:name/delay` 发送真实 HTTP HEAD，不跟随重定向；HTTPS 校验证书。`connect_tcp_via` 强制指定节点或组当前链，忽略普通 rules/mode且不改组选择；未知、隔离或拒绝路径不落回 DIRECT。node timeout 按 signed16、group 按 signed32 解析，重复 query 取首值；非正数立即 504，正值最多采用 30 秒。URL 最多 2048B、仅 HTTP/HTTPS，userinfo/fragment 拒绝属于 Rust 策略。probe 全局 8 并发、group admission 2，总截止内有界推进成员，不创建未跟踪后台工作。
- 延迟历史每节点最多 10 条；额外 URL 状态每节点 LRU 4 项、全局 256 项。HTTP expected mismatch 保留 Go 的两层语义：有效响应仍可 200/delay、global alive/history 保留真实结果，但该 URL 的 alive 为 false、delay 为 0；超时/拨号失败记录失败，delay 0 不伪造成正延迟。组返回成功成员映射，全失败 504。该段描述既有REST主动探测；静态自动组在后续批次共享其协议实现。
- 静态自动组：`mihomo-routing` 持有有界健康状态和组策略，core 将 `url-test/fallback/load-balance` 编译成真实组类型，TCP/UDP/全局模式共享选路。url-test 按延迟及容差稳定选择，fallback 按顺序，load-balance 支持 rendezvous 目的哈希、round-robin 和最多1000项/10分钟的sticky会话。组图每节点最多展开一次；只提交实际选中路径的策略状态，纯查看/非命中规则不消费RR。全部健康失败返回REJECT，避免后续DIRECT泄漏。rendezvous与Go具体节点映射存在算法差异。
- 探测复用 `mihomo-api` 既有 HEAD/TLS 协议实现，不增加HTTP栈。app在监听前 `group_health::Prepared` 校验URL/所需信任资源，`serve` 才由单scheduler启动最多8项在途探测；同组无重叠轮次，interval从整轮结束后计时；关闭取消排空。健康状态不持久化，不支持动态provider或lazy。URL不进入Debug/失败日志；配置校验与探测解析共同使用2048B HTTP(S)边界。
- 进程规则：`FlowMetadata.process_name` 只接收可信平台查询结果；规则编译缓存needs_process，rule模式每次选路最多一次查询。Linux来源tuple→/proc socket inode→PID fd→exe basename，非本机来源不归属本地wildcard socket；最多4个blocking作业，许可随作业持有以抵抗调用者取消，65536 socket行/4096目录项/65536fd预算。未知身份不匹配进程规则；非Linux暂只支持已有可信metadata匹配，ASCII忽略大小写是当前Unicode对齐边界。不引入全系统socket/PID快照依赖或额外OS常驻线程；本机UDP查询缓存与更高效内核接口待后续性能批次。

- `profile.store-selected` 默认 true，仅 controller 开启才初始化运行目录 `selected-cache`；false 不读写该缓存。Rust 独立版本化二进制格式最多 512 KiB、257 条记录、每名最多 512B，不读写 Go bbolt。冷启动严格校验缓存与写权限；暂时缺失的组/成员保留其旧记录，live 使用当前有效默认，恢复配置可恢复旧选择；显式 PUT 覆盖该组旧记录。满额时为活动组优先保留位置，才有界淘汰缺席组的 stale 记录，此容量策略与 Go 无界保留不同。
- 选择更新先实时发布，短锁只维护选择和 generation/dirty；文件 IO 不阻塞请求。单 writer 每 5 秒合并变化，最多一个 blocking IO 作业；同目录 create_new/0600 临时文件、sync、rename、目录 sync，正常停机最终 flush。保存失败保留 live 与 dirty，不回滚 PUT；周期错误限频记录，启动/最终保存错误传播。`-t` 不访问选择缓存，`-v` 直接输出真实 Rust 版本且不读取配置。
- 同批收窄 DNS 校验：Go 在 fallback 缺失或为空时不构造 fallback-filter，本项目只检查已知字段类型，不做 CIDR/GeoIP/GeoSite 资源加载或过滤；后续普通 fallback 实现见下节，策略与加密 DNS 仍另列。

## 本地 UI 资源服务（2026-11-08，私有设备已验）

- 复用既有 axum/tower-http，仅为 tower-http 增加 `fs`，以 ServeDir 承接文件、MIME、范围与修改条件请求。锁文件只新增 http-range-header 0.4.2、mime_guess 2.0.5、tokio-util 0.7.19、unicase 2.9.0；不另建服务器、运行时或全文件缓存。最终主机 Release 9,058,768B、aarch64 musl 9,058,064B，后者较 REDIR 增加356,472B；静态 ELF 构建不代表 RSS。
- UI 的精确路径分支公开访问，REST 继续认证，共用原 CORS、32连接、8KiB/64字段头限制和普通30秒连接寿命。请求体仍限64KiB/5秒，UI 响应直接流式发送，不经过 REST 的整包收集或占用其8MiB输出预算。GET-only、HEAD405、`/ui`307及文件/目录301、非法百分号400由窄适配对齐 Go。
- ServeDir 显式使用16KiB块，共享8个文件操作 owner；容量1帧队列在开始下一次读取前预留位置，满额立即503。取消后仍完成已经开始的库 response/frame future，再丢弃结果，不启动下一次读取；队列及 Hyper 持有的尾部 Bytes 继续持有同一额度。没有额外运行时、每连接 OS 线程、无界工作队列或按文件长度分配。
- 正常停机先关闭 UI 准入、取消并回收 HTTP 连接，再等待文件 owner。已回收任务的失败保留；取消、并发和重复 shutdown 共用同一个完成结果。不能宣称中止 Tokio 已派发的 OS 文件操作，也不为任意卡住的 OS 调用承诺硬墙钟停止期限。
- `-t` 只做三字段类型、纯词法和既有4MiB总输入预算检查，不读资源、绑定或下载。运行时以显式目录解析路径：HTTP 服务 `external-ui` 的基目录；非空 name 只参与 updater 目录。只有 updater 目录可读且非空才跳过自动下载，name-only 不开启 UI 路由；URL在惰性分支原样保留且不解析。即使 controller 关闭也检查所需资源，失败回滚先前监听且不激活 TUN。
- 当前只接入已安装资源。需要自动下载时启动返回固定 Unsupported，手动 `/upgrade/ui` 保持认证并返回501。空文件 Range、文件尾斜线及条件优先级已有适配；multipart416、If-Range始终完整200、无首页目录404为明确子集。ETag条件和 Unix反斜线行为仅记录观察，不计共同严格对齐。
- 文件根是操作员安装的公开资源目录。沿用 Go 的 dotfile 和跟随软链语义；词法路径/遍历检查不等于抵抗本地并发修改的文件系统隔离。路径、URL、认证和原始 IO 错误不进入公共配置视图、Debug或错误日志。
- 本批1113项Rust、246项Python、十包ASan/TSan各660项通过；主机Go每端67条（51共同严格、13Rust策略、16Go观察），设备每端68条（53共同严格、12Rust策略、15Go观察）通过，Go观察含策略对应参考值。设备另过API64、config70、runtime UI7、probe15共156项，包含具体asset inode的断开/停机FD回收；两轮身份清理及宿主网络不变通过。设备TERM只保持1条HTTP流，8条背压准入归主机和确定性单元证据。详细边界及历史失败保留在 COMPATIBILITY.md；旧 controller 段落的 UI 未实现描述属于其历史时点。

## SOCKS5 UDP 运行时与资源边界（2026-11-07）

- UDP 复用现有 `tokio::net::UdpSocket`、SOCKS wire 编解码、Hickory 地址解析和快照路由，不新增依赖或运行时。中继只在 `mihomo` 组装层持有 socket；core 的 `udp_route` 返回 DIRECT 地址、SOCKS5 leaf/目标或静默拒绝；`connect_udp_proxy` 复用已有 SOCKS5 握手，返回同时持有控制 TCP 和连接到 BND 的 UDP socket，无后台 watcher。原 `udp_destination` 保留 direct-only 调用语义。
- mixed/SOCKS 端口完成认证与 ASSOCIATE 解析后，获取与 TPROXY UDP 共用的跨监听 32 关联/流配额，绑定 TCP 本地 IP 的临时 UDP 端口并返回真实 BND。额满/绑定失败先回复失败，不能虚假成功。每个关联仍占现有 256 TCP 连接中的一个名额。
- 真实 TCP 对端 IP 是身份边界；ASSOCIATE 中的客户端提示不触发 DNS。首个合法且目标端口非零的 UDP 报文锁定客户端端口，坏包不锁定；之后拒绝其他 IP/端口。IPv4-mapped 地址规范化后比较，普通 IPv6 保留 scope。
- 单个连接 future 串行处理数据报，外层持续监视 TCP EOF；DNS/send 等待也受空闲截止限制。无逐包任务、额外线程或应用层队列。成功上行或合法下行刷新 60 秒空闲期限；坏包、拒绝、未知来源和控制字节均不刷新。退出/取消由所有权释放所有 socket、缓冲和额度。
- 客户端与按需建立的 IPv4/IPv6 上游各有一个 65536 字节堆缓冲，DIRECT 部分最多 192 KiB/关联；大包原地前移加头，不逐包分配大缓冲。接收填满容量或封装后超出 65535 时丢弃，绝不转发截断内容。系统 UDP 大小限制仍适用，空载荷保留为有效报文。
- 仅成功上行后的完整目标地址可回包；LRU 至多 64 项，60 秒过期；仅成功上行或成功转发合法下行续期，查询/坏包不续期。每数据报重新按规则/select 决策，命中不支持目标保持原身份并失败，不能经过能力过滤静默降为 DIRECT。单报内 DNS 结果/失败复用，下一报可重试；后续 REJECT 可覆盖负答并静默丢弃。
- 开放 DIRECT/REJECT/REJECT-DROP 和显式 `udp: true` 的 SOCKS5/经典 SS AEAD/SS2022/VMess/XUDP 数据路径（SOCKS5 控制连接支持 TLS）；HTTP UDP/其他额外协议语义保持隔离。独立认证关联、源过滤、完整报文和逐报路由是明确的安全/资源策略，不复刻固定 Go 基线的全局无关联 UDP/NAT 行为；详见兼容记录。

## SOCKS5 UDP 代理出站（2026-11-07）

- 继续使用 Tokio 与现有协议编解码，无新增 crate。`socks5_connect` 与 `socks5_udp_associate` 共享方法协商、RFC1929 和 exact-read 应答校验；新增固定 CMD3/0.0.0.0:0 编码。UDP BND port0、错误 REP/RSV/版本/ATYP 均拒绝；配置凭据超出 255B 在写 wire 前失败。保留固定 Go 的 no-auth fallback 行为。
- SOCKS5 UDP 目标在发送前经共享 resolver 固定为 IP，对齐 Go 的 ResolveUDP，复用本报 IP 规则决策，不能绕过规则重解析。BND 使用真实应答端口；unspecified IP 改成已连接 control 的 peer IP，避免重新解析代理主机的竞态。BND 域名经同一有界 resolver 解析（Rust 扩展，Go 不支持域名 BND）。UDP socket 按 BND family 绑定并 connect，内核先过滤其他来源，内层源仍必须在该通道已成功发送的完整目标表中。
- 每入站关联固定 4 个代理通道槽（SOCKS5、SS、VMess 与 VLESS 共用），按成功上/下行活跃时间 LRU 淘汰，先释放旧通道再建新通道，不因 setup 临时突破容量；每槽有 64 KiB 堆缓冲及 64 项来源表；SOCKS5 拥有控制 TCP 和 UDP，其他协议 socket/帧缓冲见各节。通道独立闲置 60 秒回收，控制 TCP EOF/错误只淘汰该槽，后续报文可重连；其他代理和 DIRECT 可保留未完成回复。初始化共 10 秒且受关联空闲截止限制，入站 EOF/取消仍及时中断。
- 四槽通过同一 `select!` 轮询 control 与 UDP，不为通道或报文创建任务/队列。仅计算旧 SOCKS5/SS 的客户端、DIRECT 双栈和四槽接收缓冲时，最坏 7×64 KiB=448 KiB/关联、32 关联约 14 MiB 数据缓冲；此为代码预算，尚非设备 RSS 测量。SOCKS5 代理封装复用客户端缓冲原地搬移，收到代理报文验证后原样传给客户端，容量不符则完整丢弃。
- SOCKS5 本身不支持额外的 UDP-over-TCP 扩展或 HTTP CONNECT-UDP；本批 VMess/XUDP 的 TCP 承载方式见下文。四槽缓存与逐报策略的容量/行为边界单独记录，不能声称与 Go 的无此上限 NAT 生命周期完全相同。

## Linux TPROXY TCP/UDP 入口与选型（2026-11-08，前批验收记录）

- 顶层 `tproxy-port` 同时启用 TCP/UDP，不仅放开配置字段或只实现 TCP。app 先绑定同地址同端口的一对 socket，再启动任何服务；UDP 绑定失败释放已绑定 TCP，后续必需资源失败回收之前的监听。`allow-lan: false` 固定 `127.0.0.1`；允许 LAN 且 `bind-address: "*"` 时分别建立 IPv4 与 IPv6/v6only 监听，显式 IP 只绑定一族。wildcard 仅对 `EAFNOSUPPORT`/`EPROTONOSUPPORT` 降为可用族，全部不可用或权限/地址冲突/选项失败仍终止启动。非 Linux 的真实 bind 固定返回 `Unsupported`；`-t` 保持纯配置编译，不证明平台或权限可用。
- 复用 `socket2 0.6.5` 的 socket/透明选项和 `nix 0.30.1` 的 safe `recvmsg`、control-message 与接口地址枚举；仅 Linux 加入这两个直接依赖，nix 禁默认特性，只开 net/socket/uio。它们使用 MIT/Apache-2.0（socket2）和 MIT（nix）许可，复用 libc/系统调用，不另建运行时、线程或 C 网络库。选择成熟的 syscall 封装避免项目内手写 unsafe ancillary 解析；本批没有新增业务 `unsafe`，生态内部FFI的Linux条件代码已通过cross/clippy和设备namespace平台测试；Mac门禁及主机SAN仍不能代替真实TPROXY内核路径。
- TCP 使用 TPROXY 已接受 socket 的 `local_addr`/getsockname 原始目标，来源使用 `peer_addr`。处理分支先于 mixed 首字节探测，不读取 HTTP/SOCKS/认证前缀、不插入代理成功应答；`authentication` 仍用于显式代理入口。原始来源 IP/端口进入 `FlowMetadata` 后复用 core 的 Fake-IP、规则/select 和出站，10 秒建立期限、60 秒可取消 REJECT-DROP、背压与半关闭沿用现有中继。该TPROXY批次当时尚未实现redir的SO_ORIGINAL_DST与TUN；后续两批分别记录。
- UDP 用 `tokio::net::UdpSocket::from_std` 接管socket2 socket，通过 `async_io(READABLE, ...)` 调用 safe nix recvmsg；需要恰好一条同族 original-destination cmsg。缺失/重复/错误地址族、非零 IPv6 scope/flowinfo、mapped IPv6、MSG_TRUNC/MSG_CTRUNC 及无效来源/目标拒绝，不以本地监听地址补全缺失目标。控制消息存储固定大小并保证头对齐，载荷在有限堆缓冲；坏包可继续读取，socket/就绪失败回到服务调用方。
- 启动读取有界、去重 canonical 的本地 IP 集合（最多256）；TCP/UDP 对指向自身监听的流量拒绝，防直接访问透明监听后重新拨号自身。wildcard 只拦同端口的回环/已知本地 IP；显式绑定只拦该 endpoint，不误封远端同端口。来源与原始目标的完整 SocketAddr 是 UDP flow key；原始目标含 Fake-IP 时先由 core 恢复，未知映射/策略拒绝不会创建回复 socket或回退 DIRECT。
- 普通与透明 TCP 共用全局 256 连接额度；SOCKS UDP 与透明 UDP 共用全局 32 关联/流额度。透明每流一个任务、容量1的 mpsc，串行选路/发送，满额/满队列立即丢弃；成功上行或来源授权且成功交付的下行刷新60秒，坏包不续期，取消排空自有任务并释放额度。每数据报重评路由，route/真实目标改变时先丢旧通道再建立新通道，不复用旧身份或部分帧。
- 共享 `udp_channel.rs` 仅抽出 DIRECT/SOCKS5/经典 SS/SS2022/VMess/XUDP 的 open/send/recv/decode，保留现有协议认证与 framing；SOCKS 的四槽/64来源表、认证和 wire 封装继续由其 relay 持有，透明每流仅一个上游通道。下行须先通过协议认证及真实完整目标匹配，再使用绑定原始目标地址/端口的 transparent UDP socket 发回原始客户端；不以监听地址/无认证数据作为回退来源。
- 回复 socket 采用未 connect、仅 `send_to` 的方式，希望避免 connected socket 的 established lookup 抢走后续入包；Go 则使用 connected 回复 socket 并主动读取其后续客户报文。两种实现不同，未connect本身并不证明不会抢包；本批已用设备私有namespace loopback-uid/NAT路径验证连续包、双客户端、延迟回复及IPv4/IPv6，LAN/veth与其他部署仍待验。本项目不复制 Go 的全局 NAT 生命周期，32 flow/60秒与容量1队列是明确资源策略。
- 每 listener 的载荷缓冲按需分配，最多64个65536B Vec，以有限回收队列复用；获得缓冲和入队均为 try 操作，不等待回收，取消归还分配额度。双 listener 可各保留64个；再加全局最多32个流接收缓冲与2个 listener 接收缓冲，数据预算 **162×65536B=10.125MiB**。这是透明部分的数据容量，不含共享协议/TLS内部缓冲、其他入站、内核 socket 或 RSS；不能把单 listener 的97个缓冲上界称为双栈总预算。
- 该 TPROXY 批次Mac fmt、clippy `-D warnings`及workspace **875项通过**，新增透明UDP12、TCP5、runtime2、common1、config1、非Linux平台1及后加设施example3；Linuxcross与workspace/all-targets严格clippy通过。普通loopback reply-binder注入的单测与设备11项Linux平台单测、6项启动专项分开记录。主机/aarch64 musl Release为7,199,840B/7,206,880B；普通11个Go工具1512严格/47策略通过，VMess本批普通520/32通过但不解释历史失败。Python57项-Werror通过。Mac中间两项process原3秒失败后定向6和完整872重跑通过，后加3设施后的完整875也通过；相同进程断言在中间ASan再失败，根因仍未定位。随后仅在测试失败分支增强有限stderr/状态诊断，原3秒条件不变；最终同命令完整875门禁及六包ASan/TSan各 **388项通过**，无新增豁免或环境调整。通过结果不关闭此前偶发失败根因。
- 最终设备loopback-uid/NAT矩阵 **80项通过**（76共同严格＋2 Rust alias策略＋2 Go基线观察），Go/Rust×DIRECT/SOCKS四lane各10项nftcounter增量、每candidate9项FIB，并按各lane IPv4/IPv6 origin真实来源及精确请求数核对实际出站。Rust延迟回复分别保留`.4/.5`，Go两payload返回首alias`.4`，不复刻该差异。Rust启动单样本DIRECT4020KiB/SOCKS4028KiB、各4threads，不代表峰值；退出0且全部私有namespace/进程/文件清理。此范围不是LAN/veth、Nikki或设备加密透明协议验收。
- 初次Linux cross因AsyncFd::new发出Tokio弃用警告，已改上述UdpSocket标准封装并重建，保留initial log。设备unit runner最初缺stat退出127，改readlink核对namespace身份后11项通过；矩阵preflight缺nohup，改POSIX HUP supervisor后上传成功，但veth创建不支持且没有对应模块文件，setup失败并清理。尚未以替代拓扑宣称LAN/veth接管成功。
- 设备专项6项分别为IPv4 TCP/UDP及IPv6 UDP占用启动回滚、TCP/UDP自身目标拒绝、两条半关闭REJECT-DROP连接TERM回收；无mixed/成对监听残留。TCP ActiveOpens仅+1、UDP入/出仅+1且无反射，DROP TERM后2.483秒退出0、两probe退出0且无数据（<5秒）。初轮DROP夹具误等ESTABLISHED，半关闭实际为CLOSE_WAIT(08)；仅修正状态观察并将诊断probe窗口5→10秒，产品期限和业务断言未改。
- 最终设备矩阵拓扑明确为私有namespace loopback-uid：固定61111/61112 UID以FIB指定源，OUTPUT mark再经PREROUTING TPROXY，真实UDP上游端口DNAT并记录counter；客户端wire源端口/目标保持，9项FIB（含root专表/后端返向源）已验，不等于LAN/veth测试。两次IPv6源失败由kernel local metric0优先导致，夹具增加root UID专表；Go代理Fake TCP的后端normal DNS遗漏也在夹具修正。
- Rust代理空包最初失败的夹具诊断已用nft精确计数作因果对照：Go SOCKS返向prefsrc错误时wrong+1/correct0、客户端5000ms失败；仅修正两条reverse route后correct+1/wrong0且客户端通过。没有修改Rust来源过滤、产品实现或功能断言，证据为`target/tproxy-socks-return-diagnostic-1794083574954769000`；最终矩阵另已完整通过。
- 另一次设备矩阵失败来自origin夹具假设HELD先于RELEASE跨flow到达，实测只先到RELEASE20B；改有限两槽按任意顺序收齐后分别按原peer回复。没有增加sleep、请求、ACK或retry，不放宽原5秒/业务断言；新增3个Rust设施测试覆盖双序、重复/未知载荷和原窗口。失败/修后证据见兼容记录，未改产品源码。
- 两批各6进程、3种输出策略的受控启动诊断均以预期exit1在约4–113ms结束（TLS stderr143B、MMDB127B），原ASan process harness另一次6/6在0.30s通过，未捕到挂起栈，不能据此归因pipe或线程。process测试只在原超时失败分支kill+wait后保留前4096B stderr并escape_debug及状态，未改3秒predicate/断言或产品实现。最终Release/cross重建退出0且hash/体积与已验产物完全相同；详细证据见兼容记录。
- 应用不安装/修改生产防火墙、策略路由或 Nikki 服务。本批没有宣称 IPv4/IPv6 完整劫持、Nikki 可直接替换或路由器负载/长稳验收。

## Linux REDIR TCP 与同端口透明 UDP（2026-11-08）

- `redir-port` 为非零时仅 Linux 接纳，0 保持关闭；配置检查不绑定 socket 或读取 conntrack。TCP 使用普通非阻塞 socket，不设置 `IP_TRANSPARENT`，通过现有 `socket2 0.6.5` 的借用 `SockRef::original_dst_v4/v6` 恢复目标。按 accepted local 的 canonical 地址族选择 getter，保留原始系统错误并严格检查目标族、端口和地址；失败不回退本地监听地址。没有新增生产依赖、业务 unsafe、运行时或每连接 OS 线程。
- TCP 在 peek/代理认证前直接进入共享透明中继，保留来源 IP/端口、Fake-IP 和规则选择。按照固定 Go `ReCreateRedir`，同一配置端口还创建透明 UDP listener，复用现有 cmsg、FlowTable、来源验证与回复路径；独立 `redir_udp_addrs` 不改变 `tproxy_udp_addrs` 的含义。TCP REDIRECT 的 conntrack 与 UDP 的 original-destination cmsg 是两条不同路径，同端口 UDP TPROXY 可用不能推出 UDP NAT REDIRECT 可用。
- 继续共享全局 TCP256、SOCKS/透明 UDP32 配额。所有族与必需服务先绑定后启动，REDIR UDP 失败须释放先前 TCP，后续 DNS/controller 失败同样回滚。Go 对 REDIR UDP 创建失败只警告并保留 TCP，Rust 以必需监听的原子启动失败传播，这是明确策略差异。
- TCP 自目标集合含实际 TCP listener，UDP 集合只含实际 UDP listener（REDIR/TPROXY/DNS），不能因相同 IP/端口存在 TCP-only mixed/controller 而误拒绝正常 UDP。wildcard 按 canonical 地址族匹配；仅原生 IPv6 wildcard 且实 socket `V6ONLY=false` 时添加 IPv4 wildcard 别名，specific/mapped 地址不扩大覆盖。DNS TCP/UDP 分别查询真实 socket，controller 只贡献 TCP；查询失败传播且仅透明入口启用时执行，不改变普通服务的绑定策略。权限、选项或地址占用错误不伪装成地址族缺失。
- 地址族测试继续复用现有 socket2，仅为 DNS/API 的 Linux 测试添加同版本 dev-dependency，以私有构造分别强制 TCP/UDP 相反的 V6ONLY 值；没有新增生态包或生产依赖。测试按绑定后的实际选项验证查询不改变 socket，不把绑定前设置的值视为所有 Linux 绑定完成后的值。
- 每个透明 UDP listener 最多64个65536B载荷缓冲和1个读缓冲，流读缓冲仍全局最多32个。仅一个入口的双栈为 `(2×65+32)×65536B=10.125MiB`；REDIR 与 TPROXY 都启用双栈时最多4个 listener，为 **292×65536B=18.25MiB**。缓冲按需分配并循环使用，这些数字不含协议/TLS、内核、其他服务或 TUN，也不是 RSS 或全进程内存上限。
- 验证分开记录主机门禁、Linux 平台单测、真实 TCP NAT/同端口 UDP TPROXY 内核矩阵、启动回滚与 TERM。最终473输入的1057项Rust/207项Python及ASan/TSan各604项通过；设备完整矩阵76共同严格/13Rust策略/6Go观察，另2项地址族回归通过并清理。设备只在私有namespace使用合成DIRECT/SOCKS端点，范围和完整结果见`COMPATIBILITY.md`；LAN/veth、生产 Nikki、实际加密节点与负载长稳均须独立验收。

## 常规 TLS 传输选型（2026-11-07）

- 锁定版本为 rustls 0.23.46、tokio-rustls 0.26.6、native-certs 0.8.5、webpki-roots 1.0.11、ring 0.17.14（以 Cargo.lock 为准）。使用 `rustls 0.23`（仅 ring/std/tls12）与 `tokio-rustls 0.26`（仅 ring/tls12），不启用默认 aws-lc、PQ、日志或第二运行时；Reality 阶段统一启用 Brotli 解压，但常规 TLS 显式不发送 certificate compression offer；显式 crypto provider，TLS 1.2/1.3，普通 profile 的 ALPN 为空（WSS 专用 HTTP/1 profile 见下文），禁用 early data 与客户端会话缓存，对齐这两个 Go adapter 的默认协议面。`ring` 含 C/汇编，musl/OpenWrt 仍需要相应交叉工具链，不能以主机构建代替目标验收。
- 默认 roots 为 `rustls-native-certs 0.8` 导入的系统信任加 `webpki-roots 1` 内置根，近似 Go 的系统池加内嵌 CA，但根集合及平台策略不完全相同。正常启动只加载一次；纯 `-t` 不读系统资源，全部 TLS 节点都 skip-verify 时也不加载 native roots。native loader 或导入失败按固定原因向启动方传播，不静默丢弃系统自定义根；这比 Go 出错后回退内嵌 CA 更严格。
- `TlsClient` 持有七份共享 `Arc<ClientConfig>`：普通、HTTP/1 ALPN、Vision 各有 verified/skip-verify 两份，另有仅 verified 的 HTTPS profile，声明 `h2`/`http/1.1` 供 DoH 使用；普通、HTTP/1 与 HTTPS 保留 TLS 1.2/1.3，Vision 仅 TLS 1.3 且不声明 ALPN。roots 经 `Arc<RootCertStore>` 共享，skip verifier 也共享，避免逐节点克隆 roots 或逐连接读取系统证书。skip-verify 仅放过链/名称/有效期检查，握手签名仍经 ring 支持算法验证。SNI 使用 HTTP sni 覆盖或 server 默认值；SOCKS5 固定 server，IP 不发送 SNI。mTLS certificate/private-key 与特殊证书链 fingerprint pin 尚不实现，启用时继续隔离。
- `ProxyStream` 在 transport 层统一 plain/TLS 的异步读写和 socket 地址，TLS 变体装箱，plain 不额外堆分配。outbound 的三个现有握手接收该 stream，保留精确读写和 HTTP 预读回放；core 的 TCP 和 SOCKS5 UDP 控制通道共用连接建立路径，原有 10 秒总建立期限、取消和半关闭仍由连接 owner 承接，无额外 watcher。
- TLS 建立前设置 16 KiB 发送缓冲限制；这只是 rustls writer 缓冲上限，不能称为 TLS 总内存。rustls 另有 64 KiB 握手消息上限及记录/解密缓冲边界；最终 RSS 与握手峰值仍需设备测量。系统 roots 信任内容属于启动资源，不随不可信流量增长。
- 运行时依赖许可为 MIT/Apache-2.0/ISC，根证书数据为 CDLA-Permissive-2.0，兼容项目分发要求；测试用 `rcgen 0.14`（ring/pem，MIT/Apache-2.0）临时生成 CA/证书，不提交真实凭据或私钥。Go 互通只使用 loopback TLS bridge 与临时证书，不修改系统信任。

## 经典 Shadowsocks AEAD 选型与边界（2026-11-07）

- 新建 `mihomo-shadowsocks` 隔离生态适配与必要边界逻辑，复用 MIT 的 `shadowsocks =1.24.0`（当时只 aead-cipher/security-replay-attack-detect；SS2022 批次另启 aead-cipher-2022）及 `shadowsocks-crypto 0.6.2`，不逐行翻译 C++。选择该版以复用已有 ring 0.17.14；1.25 改用 aws-lc，而本批使用的 classic TCP/UDP codec 与其版本比较无变更。发布公告所列修复已按启用功能和当前依赖版本核对；这不等于完整依赖安全审计。该经典 AEAD 批次的 runtime tree 无 aws-lc、AEAD2022、QUIC 或第二 DNS resolver/runtime，版本升级需重新评估这些边界。
- 仅开放精确小写的 aes-128-gcm/aes-256-gcm/chacha20-ietf-poly1305；缺失/空密码、未知 cipher 或插件/UOT/smux/TLS 等额外语义保留节点身份并固定原因拒绝。TCP 使用已连接 socket 的 from_stream，服务器地址通过项目共享 Hickory 解析；普通目标域名按现行 Go SS 保留，即使先前 IP 规则已解析。UDP 在逐报计划中解析并固定目标 IP，服务器 UDP socket 直接 connect，无控制 TCP。
- 上游 first-write 会合并目标和用户数据并假定全部消费，因此适配先显式 poll_write([]) 完整发出目标（write_all([]) 不会 poll），然后才移交数据中继。它同时支持 server-first 协议，避免首个大块写入截断。SS 无正向密码 ACK，connect 成功仅表示目标头写出；帧读/写、部分 I/O、背压与半关闭仍由成熟 codec 承担，0x3fff 帧上限不按不可信长度扩容。
- 高层 UDP 解码器的域名端口截短路径存在无检查 get_u16，适配不调用它。UDP 只复用 Cipher 原语，用项目 checked 地址解析，验证完整 MAC 后才登记盐；原地移除盐/地址/tag 并返回受限 payload range，回复只允许 IP/非零 port。发送在固定 65536B 堆缓冲中移动已有 payload，完整 wire 上限 65507B，超限完整丢弃，不逐包分配大块数据。
- 每快照的 OnceLock 懒建一个 Local/Reject context，所有 SS 节点与 TCP/UDP 连接共享两片各 5000 项、误报率 1e-15 的 Bloom filter，合计约 90 KiB；不是无限时间的完整重放历史。不使用 Server context 的约 3.6 MiB 默认；SS2022 的服务端接收 salt 时间缓存不用于本项目出站，不能归因于 outbound nonce 生成。Context 的系统 DNS 仅为未使用的枚举，本项目入口不调用生态 dial/resolve，不新增任务、线程或隐藏系统 DNS。
- `ProxyStream` 移入独立 transport 模块承接 plain/TLS/SS，旧 TLS 路径仍 re-export，Box 只用于加密变体；core 持有 Arc<SsConfig>，避免每 UDP 通道复制密码和主密钥。SS/SOCKS5 共用 4 个 UDP LRU 槽和每槽 64 个已发送目标，外层 connected socket、内层 peer 表、EOF/idle/取消所有权延续既有边界；SS 无控制 TCP，标签错误和重放不续期。
- Go classic 本身不检查盐重放，UDP-disabled 还可能跳过节点最终 DIRECT。本项目保留重放拒绝、未知/禁用 UDP 不回退以及逐报规则恢复策略，作为明确差异；不为复制 Go 缺陷关闭安全边界。AEAD2022 后续接线见下节；插件、其他 cipher 和 SS 入站仍属后续工作。

## SS2022 选型与有界 framing（2026-11-13）

- 继续固定 MIT 的 `shadowsocks =1.24.0` / `shadowsocks-crypto 0.6.2`，启用 `aead-cipher-2022`，在 `mihomo-shadowsocks/ss2022/` 复用公共 `crypto::v2::tcp::TcpCipher` / `udp::UdpCipher`。BLAKE3 派生及 EIH 的 AES block 运算使用现有生态 crate，不自编 AEAD。1.24 沿用既有 ring；最终 runtime tree 按精确 crate 名核对无 aws-lc、async-std 或 smol runtime，唯一Tokio为1.54.1，未接入额外DNS路径。`sha1_smol`是SHA1实现而非异步运行时。ARM64 musl静态构建通过，设备运行/内存仍未验收；升级需重新评估这些边界。
- 使用薄 framing 的依据是上游接口边界：1.24.0 TCP 首响应固定头仅做一次底层 `poll_read`，合法碎片会被当成短头；高层 SS2022 UDP 使用每线程最多102400项、30秒有效的 cipher cache。本项目只承担 framing、checked parsing、状态推进及资源上限。上游 SS2022 TCP 请求 salt 与 ChaCha UDP nonce 的 `generate_nonce(..., false)` 不会插入 nonce 集合，不能将其误述为 outbound `nonce_set` 增长；本实现也不向经典共享 replay context 插入 SS2022 salt。
- 配置精确接受三个小写method：AES-128 PSK必须16B、AES-256/ChaCha必须32B。带padding标准Base64按Go默认decoder接受CR/LF及非零尾部bits，拒绝空格、raw/URL-safe编码；密码字符串上限4096B。AES最多8个总密钥/7个EIH，首身份密钥至末用户密钥；ChaCha只接受单密钥。额外插件/UOT/smux/TLS等未接线语义仍固定原因隔离，malformed配置仍严格拒绝。
- TCP每连接单个串行异步状态机，无额外任务、线程或replay map；首请求提前写出目标与有界padding以允许server-first。响应累积碎片后校验认证、方向、±30秒时间戳和本次request salt绑定。帧明文上限65535B，读/写堆缓冲按实际所需增长复用，分别最多65551B/65569B，读取仅按已认证长度扩容。部分I/O、背压、取消后待发后缀、帧边界EOF、截短和半关闭独立受测；读方向推进或失败会唤醒使用不同waker等待的写方向，shutdown先排空待发数据。
- UDP每关联保留一个客户端SID/packet ID、发送cipher和最多两个已认证服务端SID/cipher；每个服务端replay window为`[u64; 128]`，按Go边界接受最大距离8128（包括counter0），拒绝重复及过旧包。第三SID替换要求previous会话至少60秒quiet，使用`Instant`单调时钟，转为previous时重新开始完整quiet期，仅其合法新包可续期；协议时间戳另以墙钟校验±30秒。认证、方向、客户端绑定、padding、地址/非零端口及replay全部成功后才提交状态，坏包不污染窗口或续期。
- UDP在调用方最多65536B初始化堆缓冲内移动已有payload，wire上限65507B；移动或消耗packet ID前检查容量，超限整报丢弃。请求padding为0，IPv6加7个EIH最大请求开销`16 + 7×16 + 11 + 19 + 16 = 174B`；DNS routed scratch按请求预留192B，不为小请求保留整块最大UDP缓冲。回包仅接受IP/非零端口，继续经connected socket及已发送目标来源授权；关联所有权、四槽/每槽64目标、逐报路由和取消释放沿用既有边界。
- 私有UDP socket只在收发队列小于131072B时请求增大，保留较大默认值，失败向调用方传播；不修改sysctl。内核实际队列计费依平台而异，请求值不等于实际占用或进程RSS。互通工具自有socket和独立Go库fixture同样请求131072B，避免夹具默认队列先拒绝大报文；主机通过不代表OpenWrt设备资源验收。

## VMess AEAD 与 VLESS/Reality 选型（2026-11-07）

- 新建 `mihomo-vmess`，抽取 shoes 0.3.2（提交 `11ec08cdca1b8eb21c526a92a39658426a0a2bdb`）的协议算法，并保留来源记录；不引入其完整应用依赖。完整 crate 的私有模块与强制 QUIC/TUN/AWS-LC 等不符合本项目的复用边界。密码原语复用 ring、RustCrypto AES/MD5/SHA3、UUID 与 CRC32，网络只接收 caller-owned Tokio stream，无隐藏 DNS、线程或运行时。
- VMess 仅 AEAD 请求头，支持 alterId=0、auto/aes-128-gcm/chacha20-poly1305/none/zero、global-padding。TCP 首次数据前发送完整请求，支持 server-first；none/zero TCP 体为原始流，UDP 为两字节长度，空 UDP 与 EOF 无法区分而明确拒绝。加密模式空帧有独立认证标签；AES/ChaCha 每方向 65536 帧后返回错误，禁止 nonce 回绕。读取状态随连接保存，取消后保留半帧；编码后的发送帧由连接持有，取消后的后续发送先排空旧帧；取消不保证旧包尚未送达。TCP 首个 AEAD 明文帧最多消费 4096 字节，之后每帧最多 15000 字节，读帧上限 65535 字节。固定 Go 的 4096 字节 peeker 会将首帧尾部留在 sing ChunkReader.cache，后续 ReadBuffer fast path 却跳过 cache 直读下一帧；合法首帧分片避免丢失该尾部，UDP 保持完整报文。运行时交接早到数据前显式 flush，避免未刷新协议缓冲停等首个响应。
- 新建 `mihomo-vless` 独立实现 VLESS v0、Vision 与 XUDP；不依赖具体 TLS 引擎。`VisionTransport` 显式表示各方向可交接原始流的能力，普通 tokio-rustls 流不能冒充这一能力。响应头先剥离再解析 Vision；结构化探测 TLS ServerHello，限定 16 KiB 检查、8 KiB 待发缓冲和 21 字节帧头。XUDP 使用 Command3，状态化增量读取保留控制帧、空数据和 EOF 的区别；不用 Vision 不允许的 Command2 代替。
- Reality 不能通过标准 rustls API 修改实际 keyshare 对应的 ClientHello/session ID。新建 `mihomo-reality`，基于当前 rustls 0.23.46 隔离维护六文件补丁，提供默认关闭的 ClientHello/Reality 回调；工作区统一使用该版本，普通 TLS 不启用回调。补丁和固定上游来源见 `crates/mihomo-reality/patches/README.md`，不采用旧 TLS 引擎，也不移植 shoes 缺少 Finished 验证的手写实现。新增 x25519-dalek、x509-parser、zeroize，并复用 ring；Brotli 解压用于真实 Chrome120 的 certificate compression offer。没有第二运行时或额外每连接任务。
- Reality 每连接生成真实临时密钥，通过 X25519/HKDF/AES-GCM 绑定最终 ClientHello；验证临时 Ed25519 证书 HMAC、真实 CertificateVerify 和 rustls Finished。不会将普通 PKI 成功作为 Reality 成功，不输出认证数据。支持固定 Chrome120 与 Firefox120；chrome/firefox 别名对应这两个版本，Firefox 的 P256 第二 keyshare 保留真实私钥。未实现 Chrome133/PQ、HRR、真实 ECH、会话恢复，不能宣称当前浏览器 Auto 指纹。
- Reality 从握手起按完整 TLS 记录精确读取，并与普通 PKI Vision 共用下述 `mihomo-tls` 引擎；Reality 的 ClientHello 和认证策略保留在独立包中。
- 通用 `ProxyStream::with_codec` 只擦除 AsyncRead/AsyncWrite 与地址元数据，不创建协议与 transport 的循环依赖。VMess UDP 的认证目标固定在请求头，缓存键必须含 route+target；VLESS XUDP 可在 route 内多目标。它们与既有 SOCKS5/SS 共用四槽 LRU、64 项授权来源表和 60 秒空闲限制，认证/流帧失败丢弃通道，绝不降为 DIRECT。每个 XUDP 槽另有 2×65811 字节固定 codec 缓冲；Vision 另有 8192 字节待发、16384 字节 inspector 和 21 字节读头；普通 PKI Vision/Reality 的外层各有 16645 字节记录及 65536 字节输出缓冲，另加 rustls 内部状态。VMess 另有各不超过 65535/65537 字节的读/写帧缓冲；这些都是代码容量，不能视为 RSS 实测。原有 448 KiB/关联估算仅适用于旧 SOCKS5/SS 数据路径，不是新增协议的总内存预算。

### Reality 惰性选项兼容（2026-11-08）

- 仅 Reality 节点接受顶层 `alpn` 的字符串列表并忽略覆盖，沿用固定 profile 的 `h2`/`http/1.1`；不把单条逗号字符串拆分，也不对从未发出的值增加 TLS 协议名长度拒绝，仍受整个配置 4MiB 输入预算约束。普通 VLESS TLS 的 ALPN 覆盖继续隔离。
- `support-x25519mlkem768` 接受布尔 false/true。当前固定 Chrome120/Firefox120 都没有该组，true 表示保留 profile 能力，不等于新增 PQ；不改 RealityConfig、加密引擎或 vendor，不引新依赖。Chrome_Auto133/PQ 及真实节点可达性仍需单独实现/验收。
- 合成测试从编译配置入口捕获实际 ClientHello，检查 profile ALPN、组和真实 key share；额外正确重封 TLS1.3 AEAD，仅篡改 Finished verify_data，确保有效 Reality HMAC/CertificateVerify 不能绕过 Finished。所有临时密钥仅在内存中保留并清零。

### 可选指纹默认降级（2026-11-08）

- 普通 VLESS TLS/WSS 对类型正确的 `client-fingerprint` 默认关闭浏览器伪装，沿用原生 TLS；未启用 TLS 时该元数据不产生行为。证书验证、SNI、握手前禁止发送身份及 WS 协议限制均保留，不把配置可接受称为浏览器指纹已实现。
- Reality 仍必须执行认证的指纹握手。配置层使用明确的默认降级入口：缺省、空值或未实现的指纹选择既有 Chrome120，已支持的 Chrome120/Firefox120 选择保持不变；底层严格构造入口仍可拒绝不支持的指纹。Safari、iOS、Auto/PQ 等没有新增 profile。可选项降级不产生逐节点 WARN，也不将节点标为不支持。
- `servername`、`reality-opts.public-key`、`reality-opts.short-id`、证书 pinning/mTLS、协议及错误字段类型仍严格校验；失败使用固定字段原因且不输出配置值。此策略只应用于已确认可安全关闭或回退的可选能力，不能把未知关键字段一律忽略。

## 普通 TLS Vision 与共享记录引擎（2026-11-08）

- 新建 `mihomo-tls`，从 Reality 抽取 `TlsRecordStream<S>`，接收 caller-owned IO 和已配置的 rustls `ClientConnection`。它只承接有界记录 IO、完整握手与两个方向的 raw 交接；证书链、名称、CertificateVerify、Finished 仍由 rustls 验证。`mihomo-reality::connect` 保留独立认证入口，在共享握手成功后另确认 Reality 临时证书认证状态和 TLS 1.3。`mihomo-vless` 继续只依赖 `VisionTransport` 能力，不依赖具体 TLS 引擎；core 统一接入普通 PKI 和 Reality，未形成协议与传输循环依赖。
- 普通 `tls: true`＋`flow: xtls-rprx-vision` 仅开放 TCP/空 network，TCP 与 Command3 XUDP 共用同一认证 endpoint。独立 TLS 1.3 profile 在握手阶段拒绝 TLS 1.2；默认无 ALPN，对齐 Go TCP 的默认配置。普通无 flow TLS 和 WSS 继续使用原 tokio-rustls 路径；可选 `client-fingerprint` 默认不启用浏览器伪装，不改变原生 TLS 的证书校验、SNI 或 WebSocket 处理。Vision＋WS、非 TLS Vision和显式 ALPN 仍隔离。
- 共享引擎每次精确读取一个完整记录，记录缓冲 16645 字节（5 字节头＋16 KiB＋256），握手累计最多 64 KiB，输出最多 64 KiB，单次明文写入最多 16 KiB。握手必须先完成 rustls 验证，再排空并 flush 客户端 Finished 输出，才返回可用 stream。取消保留部分记录和待发密文；raw 读取先排空解密尾部与已读原始字节，raw 写入先刷新全部 TLS，原始关闭只发送 TCP FIN。无新运行时、线程或每连接 watcher 任务，既有 owner 承接建立期限与取消。
- 聚合 read/write waker 保护单槽底层 readiness；读侧机会排空输出不覆盖等待中的 writer。首次 write/WriteZero/flush/shutdown 错误保留，普通与 direct 写入口此后均拒绝继续发送；进入底层 shutdown 后不再 flush，取消后的 shutdown 可继续，读取方向保留。测试覆盖部分读写、取消、同读尾部、原始交接、背压、半关闭、错误状态和资源上限；独立负例用有效证书与 CertificateVerify、有效 TLS 记录但错误 Finished verify-data，确认 Finished 不能被证书认证状态绕过。
- `tools/vision_interop.py` 使用原生 Go 普通证书 TLS Vision 后端，以实际内层 TLS 1.3 密文记录匹配证明双向 raw 交接，内层 TLS 1.2 保持外层封装；证书信任、名称、flow mismatch、XUDP 与 TLS 1.3 前置策略分别验收。具体门禁、sanitizer、Release 体积和互通结果见 `COMPATIBILITY.md`，主机结果不代替 OpenWrt 验收或 RSS 测量。

## WebSocket 字节流选型（2026-11-08）

- 复用 `tungstenite 0.30` 的公开 FrameHeader 编解码、opcode/close code 与握手 accept-key 原语；只启用 handshake，不启用 TLS、URL resolver 或第二运行时。0.30 的 MSRV 1.85 满足 workspace 1.88；rand/getrandom 版本可复用已有锁依赖。查询 `?ed=` 的规范化只用小型 form_urlencoded，不为该功能引入另一个完整 URL 栈。
- 比较 tokio-tungstenite 0.28、tungstenite 0.30、fastwebsockets 0.10 与 soketto 0.8.1 源码：前者按完整 message 组装；fastwebsockets 在头解析后按声明 payload reserve 并读整 frame，局部 header 状态不能直接用于反复取消的收包 future；soketto receive 同样按完整 frame 扩容并跨分片组装 message，内部流式方法不公开。这些高层 API 不能直接满足代理流的内存与取消契约。因此仅在 `mihomo-transport::websocket` 中补流式 payload/control 状态机，不自行实现加密或重复建立 Tokio/TLS/DNS。
- WS 包装 caller-owned IO，HTTP Upgrade 与帧进度由该对象持有，无后台任务。请求与响应分别限定 8 KiB/64 字段，始终验证状态、Upgrade/Connection 与 Sec-WebSocket-Accept，不仿照固定 Go 非 DEBUG 构建跳过 accept 校验。响应过读字节先重放；拒绝未请求的压缩扩展，错误不包含请求路径、认证头或用户字段。新增 tungstenite 日志关闭规则，诊断仍由应用边界消费。
- 每 WS 流的发送数据缓冲固定 16384+14 字节，握手过读前缀容量不超过 8192 字节，控制 payload 为固定 125 字节槽，另有 header、UTF-8、双 waker 等有限状态；不包括 TLS/上层 codec 的独立预算。数据面按输入 frame 的剩余字节流式交付，巨帧不按声明长度分配或等待整 message；fragment、text UTF-8 与控制帧分别维护有限状态。写侧分有限 binary frame、使用随机 client mask，并保留部分写入进度；Ping/Pong/Close 用有限控制空间。读侧控制回复不能把应用读永久绑在写背压上，不覆盖另一方向等待者的唤醒。
- Early data 为首个协议写入在 Upgrade 路径/指定 header 中的 base64url 数据，不是 TLS 0-RTT。握手由首次读/写/flush 驱动，future 和已接受数据由流拥有，取消后不会错误确认新的输入。按实际 HTTP 头空间限制首个 early prefix，其余走普通 binary frames；VMess/VLESS 请求仍由各协议 crate 产生，不感知 WS 细节。
- WSS 单独提供只声明 http/1.1 的验证/skip-verify 两份共享 ClientConfig，与普通无 ALPN 的两份配置分离，复用 verifier/roots。服务器身份优先 servername、WS Host、endpoint；HTTP Host 独立于实际拨号地址，所有服务器 DNS 与 TLS 仍经过快照已有入口。普通 TLS 的会话/压缩/写缓冲策略保留。
- WebSocket Close 不是 TCP write-half-close：输出 shutdown 先 flush 全部 binary，再调用底层 TCP/TLS 的写关闭，读取仍可收到尾回复；收到 peer Close 另做 RFC 控制应答。正常 FIN 不能在线上与合法半关闭区分，故不能用其要求立即 abort 尚未完成的上游握手；真正 owner 取消/服务退出按资源释放测试验收。

## Go 本地互通设施与端口隔离（2026-11-08）

- 固定 Go 的 loopback detector 仅按端口记录 DIRECT UDP socket，而 VMess/VLESS 的 UDP 元数据包含底层 TCP 源端口。同机 TCP/UDP 端口空间相互独立，偶合会让有效首包被误拒；这不是远端节点的正常拓扑。已用端口历史与强制 P/Q 对照闭环，不给 Rust 发送路径添加重试或延迟。
- `tools/go_loopback.py` 以一个线程、最多 32 对连接、每方向 16 KiB 缓冲透明转发字节。连接 Go 前同时占用该 TCP 源端口的 wildcard UDP4 和可用的 UDP6/V6ONLY，生命周期随 TCP 对释放，已有占用最多 32 次本地重选；不重发协议请求，不修改 Go 二进制或关闭检测。Go close callback 先删除 detector 表项再关闭 UDP socket，所以成功占用同号 UDP 端口不会遇到残留表项窗口。
- 工具的 `free_port` 同时探测 TCP/UDP4/UDP6，避免把 TCP 空闲而 UDP 已占用的端口交给 Go mixed listener。它仍是探测式分配，返回至 listener 启动存在一般 TOCTOU，完整端到端脚本顺序运行以减少相互争用。
- TCP 工具对 Go 候选显式启用原生 `-post-up` 就绪屏障：固定命令仅在候选私有工作目录写入精确 marker，marker 与可连接监听都满足后才发送功能请求。Go 的监听早于 provider/profile 初载和 `tunnel.OnRunning`，仅 TCP connect 或 `/version` 不能证明数据面就绪。沿用原15秒启动期限及停止回收，不增加功能请求重试或修改协议断言；共享 Candidate 的其他工具仍须各自明确选择就绪方式。
- UDP 客户端只交付该关联 BND 来源的数据。在原有总 deadline 内最多丢弃 16 个外来来源包，有限计数记录；错误来源不能伪装成合法回复，耗尽预算也不能假装已确认沉默。合法 BND 的 malformed 报文继续失败。设施自身分别受端口占用、半关闭、并发、reset、取消、来源过滤及预算测试保护。

## TCP/UDP 连接快照与控制关闭

- core 的每份运行快照拥有一个连接注册表，最多8192条、保留预算8MiB。注册表保存元数据、原子字节计数和watch关闭信号，不保存socket或任务；实际入站owner持有guard，最后一个guard释放才移除记录。计数器的收费随最后一个meter或取消观察者释放，不能因列表移除而提前归还仍在使用的容量。DELETE只发送关闭信号，不提前伪造资源已释放；DELETE全部只作用于调用时的记录，后续仍能接受新连接。
- TCP成功拨号后才登记，虚拟REJECT-DROP登记可取消等待；拨号失败不遗留记录。规则身份与leaf→inner→outer链来自同一次规则/组选择，展示不重新推进RR/sticky或重查DNS。协议握手结束后的meter按成功应用读写计字节，包含预读、部分写入、vectored write与半关闭尾回复；内部资源下载及健康探测保留不追踪的连接接口，主动关闭不作为节点I/O故障。
- UDP按canonical客户端源IP/端口共享guard，IPv4-mapped来源先规范化；首包的恢复后目标、入站身份、规则和实际链保持固定，跨目标/通道累计计数。每个后续数据报仍沿原UDP接口重新选路，展示不追加或重新选择链。`UdpTrackingPlan`在DNS/进程查询前捕获已有来源租约，上游channel成功打开后消费计划登记；被取消的旧计划不能把旧包登记到新代。DROP不建立常驻UDP记录，发送/回复失败或坏包不累计载荷；有效空载荷可建立零字节记录。代理UDP的remoteDestination取实际leaf配置的server host，DIRECT保持空值，不为展示额外解析。
- UDP来源索引与UUID条目共用同一mutex，索引只持`Weak<Lease>`且存储费用计入原8MiB预算。升级得到的Arc在锁外释放，避免最后一次Drop递归加锁；旧租约释放仅移除UUID仍匹配的来源索引，不能删除新代。`ConnectionCancellation`只保留watch/计数存储，不保活租约、socket或owner；残留观察者仍收费，不为跟踪增加常驻任务或OS线程。
- SOCKS DELETE扇出清理该来源的IPv4/IPv6和既有四个代理通道、peer history及guard，但保留认证后的客户端来源锁、SOCKS控制TCP、UDP端点及原空闲截止。没有打开上游的临时借用guard在本轮处理后释放。透明/TUN仍按(source,destination)拥有有界flow和packet，来源共享取消信号覆盖DNS/setup、send和回复背压；dispatch同步识别旧代已取消，容量允许时首个新包可创建新代，不依赖旧owner先poll或退出。满额时仍等待原permit归还，不为立即重建突破flow/packet预算。
- UDP计数在成功发送后按原应用payload上传、验证并成功交回客户端后按解码payload下载，不包含SOCKS/加密封装。SOCKS入站为Socks5/DEFAULT-SOCKS并保留控制连接已认证用户名；透明UDP（含redir的UDP分支）为TProxy/DEFAULT-TPROXY及真实绑定地址，TUN为Tun/DEFAULT-TUN。TCP与UDP共用注册表与累计量；关闭SOCKS控制连接仍由原association owner释放其通道和租约，API删除UDP不通过关闭控制连接实现。
- UUID复用锁定的`uuid 1.29.1`（只直接启用std，关闭默认特性）做UUIDv4构造和解析，随机字节沿用已有`getrandom 0.4`，熵错误向调用方传播，不增加随机运行时。core保留SystemTime，API沿用既有`time`格式化RFC3339；JSON由serde有界写出，不复制成无界Value树。
- SOCKS4/5、HTTP CONNECT、普通HTTP/101以及透明TCP/TUN共用路径持有guard到实际转发结束。HTTP keepalive每请求独立追踪；driver、响应body与升级计划共享租约，既有连接JoinSet监督取消等待，慢读或等待响应头时无需依赖body再次被poll才响应关闭。元数据来自真实入站/恢复后flow和出站socket，端口为十进制字符串；未采集的GeoIP/ASN、进程路径等保持空值，不用协议输入冒充进程身份。
- REST `GET /connections`输出Go字段，空列表为null；DELETE单条/全部和未知ID均204空body。快照复制先检查512KiB容量，输出最多1MiB，并在既有8MiB全局API输出预算中预留2MiB覆盖复制和序列化。超过预算返回503，不截断列表。API只发送关闭信号，实际任务退出和记录移除可稍晚于204。
- 客户端TCP/UDP REST及其累计计数与后述周期流共用同一注册表。内部DNS/资源连接展示仍未接线，累计量不代表完整设备流量；memory初始为0，控制器运行后由唯一RSS采样器更新，未运行采样器时仍为未采样0。主机、Go互通与OpenWrt验收证据分别记录在COMPATIBILITY.md。

## 控制面周期流与RSS采样（2026-11-13）

- `GET /connections`普通HTTP仍返回单次快照并忽略`interval`；精确小写`Upgrade: websocket`请求在升级成功后立即发送首个text JSON快照，默认每1000ms更新，`interval`为毫秒。`/traffic`和`/memory`分别提供HTTP逐行JSON及WS text帧，首条都在订阅一秒后发送；每条JSON末尾换行计入输出上限。普通query token不启用认证，准确WS升级的非空query token仍优先于Bearer；既有CORS和普通方法合同保留。该周期流批次仅对`/connections`、`/connections/`、`/traffic`、`/memory`的HEAD在认证前返回405，避免axum隐式执行GET而建立流或复制未足额保留的快照，不外推其他路由的方法策略。
- 一个由ApiServer所有的采样任务每秒读取core的O(1)原子累计量并计算共享速率窗口，所有订阅者只读同一样本，不复制连接列表或各自差分。`up/down`为上一共享采样窗口的应用字节数，`upTotal/downTotal`在每帧读取实时累计；空闲窗口归零。采样器用watch保存一份当前样本，错过tick按Skip推进，不保留历史或为订阅者建立队列。
- 复用`memory-stats =1.2.0`并只启用`always_use_statm`：Linux/OpenWrt读取固定大小`/proc/self/statm`并按页大小换算字节，Darwin使用Mach的resident_size，不引入sysinfo或进程列表扫描。绑定前验证RSS采集可用，失败传播；采样器运行错误由server监督取消回收并向调用方返回。`/memory`每个订阅的首条`inuse=0`，其后为真实RSS字节，`oslimit=0`；connections.memory是最近一次成功采样的缓存。Go在`Memory()`调用时惰性更新RSS，Rust由全局采样器每秒更新，即使没有memory订阅也可较早出现非零缓存；这是明确的Rust策略，不能要求两个独立进程的RSS数值相等。
- 控制面text WS复用`tokio-tungstenite =0.30.0`，关闭默认特性且只开handshake，不增加TLS运行时，沿用已有`tungstenite 0.30`版本。未开启axum默认WS，避免引入另一版本及`on_upgrade`的脱离owner任务；也不把代理协议的客户端binary-byte WS codec改作控制服务器。Hyper启用owned upgrade，升级后的循环继续持有原controller连接permit；controller仍最多32连接，关闭、accept错误或serve取消均由原JoinSet监督回收。
- 有效HTTP/WS stream可超过普通30秒连接寿命，普通请求30秒、health/provider-update35秒及原header/body/handler期限保留。HTTP流通过明确marker跳过有限响应的to_bytes收集；原socket包装限制连续写阻塞5秒，WS单次send/flush也限5秒。HTTP body和被Hyper持有的frame共享输出permit，不能提前释放容量；没有无限收集、每连接OS线程或额外每订阅者采样任务。
- 全局输出预算仍为8MiB。traffic/memory每条保留16KiB；connections WS每条保留4MiB，覆盖512KiB元数据复制、最多1MiB含换行JSON、tungstenite扩容后近2MiB retained Vec与帧/读缓冲。snapshot WS准入原子借用5MiB再split释放1MiB余量，因而不能同时放入两条4MiB snapshot WS，控制响应不必因两条长流占满8MiB而必然失去容量。但其他有限响应、周期流和背压输出仍共用预算，不能据此保证所有组合下DELETE永不503；容量不足明确拒绝，不扩大预算或隐式排队。
- WS接收frame和聚合message各限4KiB，读缓冲4KiB、写缓冲0并设置显式最大写缓存；Ping及时flush匹配Pong，Close/EOF/坏帧退出释放owner和预算。连接WS输出每次最多一份快照，JSON连同换行不超过1MiB；流量和内存输出各不超过1024B。非法、非正或溢出`interval`在101前返回400，避免Go先upgrade再处理坏间隔的ticker失败行为；这是有意的安全差异。
- 该周期流批次限connections/traffic/memory；日志事件由下述批次接线，配置重载和内部DNS/资源连接展示仍未实现。新增资源边界和升级生命周期按当前产物分别记录主机、Go互通及OpenWrt验收，不用旧产物绿色外推完整控制面或生产接管。

## 有界日志事件桥接与订阅（2026-11-13）

- 新基础crate `mihomo-log`隔离进程日志总线与tracing Layer，只依赖既有Tokio、tracing、tracing-subscriber，不依赖core/API、创建运行时或额外任务。进程全局总线使用256槽broadcast环和`Arc<LogEvent>`共享值，每条payload最多1024B；无receiver时不保留事件，新订阅只接收后续事件，没有历史回放或每订阅者队列。生产者不await，慢订阅者按broadcast lag丢旧事件，不拖住文件写入或数据面。
- 桥接是安全闭集投影：仅可信`mihomo`/`mihomo::`/`mihomo_`目标的DEBUG至ERROR、九个已审计静态message模板和最多八个标量/固定枚举字段可进入流。未知格式化message、任意Debug值、敏感或未知字段及第三方wire诊断不出流；未知字段连格式化也不执行。没有公开任意字符串publish入口，不把任意应用tracing或日志文件内容称为可订阅内容。
- 文件fmt Layer独立使用原EnvFilter，事件Layer独立过滤，因此`log-level: silent`仅关闭文件输出，`/logs?level=debug`仍可收到后续受信DEBUG。文件格式、异步写入、大小轮转和现有配置不变。实际mode更改通过core AtomicU8.swap判断后记录固定DEBUG，成功选择操作记录固定INFO，不包含用户节点名、选择body或凭据；不对每条代理连接或坏包新增日志。
- `GET /logs`提供HTTP逐行JSON和WS text帧；无周期首帧、无伪心跳。查询级别大小写敏感，缺省或空值为info，只接受debug/info/warning/error/silent，非法值在101前400。日志HEAD同样在认证前405。普通格式为`{type,payload}`，warning保持warning；仅精确`format=structured`启用`{time,level,message,fields}`，warning映射warn、fields始终空数组。发送时本地`HH:mm:ss`沿用已锁定`chrono 0.4.45`格式化；不自行解析日志文件或把事件产生时刻冒充发送时刻。
- 最小OpenWrt镜像可能仅有POSIX格式的`/etc/TZ`，没有可读取的`/etc/localtime`或zoneinfo数据库，chrono的Local会回退UTC。因此增加无传递依赖的`tz-rs 0.7.3`（MSRV 1.85），禁用默认features，仅启用alloc，复用其POSIX/DST解析器，不引入完整时区数据库。在Linux上，仅当`TZ`环境变量未设置且`/etc/localtime`不是普通文件时读取`/etc/TZ`，内容最多256B；解析器禁止文件加载，不把文本当路径读取。显式`TZ`（包括空值）或现有`/etc/localtime`普通文件保留chrono优先级，未额外验证该文件的TZif内容；缺失、超长或无效的回退配置同样沿用chrono。规则只在structured订阅建立时读取并缓存，修改回退时区后新订阅取新配置；每条事件按发送时刻计算DST和偏移，不固化初始UTC偏移、不逐事件读文件、不修改进程环境。
- 每条日志流保留64KiB，JSON连末尾LF最多8KiB；复用前批4KiB WS输入、5秒阻塞写/send/flush和32连接准入，原8MiB共享输出预算不增加。订阅在HTTP响应或101对客户端可见前建立；读取已过滤事件和lag有有界批次与协作yield，不能忙循环饿死取消和期限。socket/encoder先于subscription和permit销毁，正常退出与owner abort均保留该顺序，周期统计流同时受益。
- TCP EOF无法区分合法SHUT_WR与full-close，因此HTTP日志不因读EOF误关合法半关闭订阅；无可交付事件60秒后以`Connection: close`结束响应，防止豁免普通30秒寿命的连接被继续复用。只有匹配级别且可交付的事件重置期限，过滤事件和lag不续命；静默HTTP断开最多受此idle期限约束，不声称即时识别full-close。WS静默订阅无60秒强制退出，Ping/Close/EOF和服务shutdown/cancel由原连接owner回收预算与receiver。
- Go在WS101之后才Subscribe且无协议订阅ack。工具使用一次100ms无事件观察后单次触发，明确不把该窗口称为严格ready屏障，不自动重连或重放功能请求。Rust资源测试使用receiver_count及预算作可观察屏障。主机、Go对照、sanitizer和OpenWrt证据分开记录；日志接线不等于配置重载、内部DNS/资源连接展示或完整Nikki接管已完成。

## 配置重载的运行代基础（2026-11-13）

本节及随后缓存隔离、后台所有权、启动取消三节记录各基础批次完成时的状态；其中“尚未接线”属于当时边界。当前生产重载入口与关闭合同见下述“受监督的固定监听资源重载”“HTTP 配置重载与常规 TCP 监听切换”及“独立 DNS 监听的动态重载”。

- core的`RuntimeGenerations`把`RuntimeSnapshot`、编译后的入站认证器及General/runtime/log小型只读视图放在一个`Arc<RuntimeGeneration>`中。复用标准库Arc/Mutex/Weak和既有mihomo-auth，不增加第三方依赖、运行时、后台任务或每读者队列；锁只覆盖Arc复制、比较与发布，不跨await或资源初始化。候选编译不读文件、绑端口或保留整份原始Config，必需资源仍由app初始化。
- `RuntimeSnapshot::from_config_with_connections`允许后续运行代复用进程级ConnectionRegistry；原`from_config`仍创建独立注册表。连接UUID、应用字节累计、采样源和关闭通知不随运行代替换而重置，规则、组选择和mode仍属于各自快照。
- 发布检查expected对象身份，旧expected拒绝；每代的ever_published标记只在成功发布时设置，已发布的旧对象不能再次作为候选，避免A→B→A使旧expected重新生效。容量拒绝和stale不消费候选，也不取消旧连接。最多保留四个仍存活的退休代，独立克隆的Snapshot或Authenticator也通过各自Weak计入，不能释放外层generation后绕过容量；释放旧引用后下一次发布回收弱记录。该限制不等于RSS上界，也不负责初始化、关闭或回滚后台资源。
- 普通TCP接收路径已使用该基础：协议首字节到达后捕获认证器，SOCKS完成握手后再捕获选路代，保留到relay、DROP或半关闭结束。已拨通隧道不会因内部发布重新拨号。真实loopback测试可直接驱动内部发布以验证上述前提；生产入口尚无发布调用。
- **公共`PUT /configs`继续返回501，完整热重载未支持。** HTTP会话仍固定原快照，UDP ASSOCIATE仍在控制握手后固定快照；DNS/TUN/provider/API、自动组及持久化owner仍绑定启动快照，TERM仍只监督启动资源。测试显式清理候选resolver不代表生产退休生命周期已接线。下一阶段必须由app有界协调器统一候选资源预检、监听复用/增删、日志配置、DNS/Fake-IP继承、持久化隔离、取消及退休资源回收后，才能开放接口；不能只替换ApiState或成功返回而保留旧数据面。
- 固定Go的合同另行记录：已dial的TCP保持旧上游；已connect但尚无协议字节不等于认证已固定。HTTP认证在会话开始固定，但路由只在新上游dial时读取当前配置，已有池连接可保留旧路线；UDP NAT按来源固定既有PacketConn；force=false保留普通监听地址但仍更新规则/认证/DNS/TUN。Go-only合同观察、Rust内部发布测试和未来公开reload互通不能混为同一份验收。

## 重载候选的缓存写入隔离（2026-11-13）

- common新增`ResourceEpoch`，复用Arc/Weak、原子位及独立Mutex序列化同一RuntimeGenerations链上的持久化写入与发布。active是独立运行时，candidate共享栅栏但无写权限；未发布/退休写入在调用闭包前返回Interrupted。候选只能发布一次，提交失败不消费权限。is_current仅是无阻塞准备提示，实际写入仍在栅栏内复核。这里不提供跨进程锁、回滚或多文件事务。
- `RuntimeGenerations::try_commit`先短锁校验、释放发布锁，再等IO栅栏并二次校验；成功后一起更新当前代及写权限。先前已经进入栅栏的写入先完成，尚未进入的旧写入拒绝；pin只使用独立短锁，不等待文件IO。提交可能等待阻塞IO，app协调器必须用受监督的blocking任务调用，不能把同步等待放进Tokio连接handler。回调不得递归取得同一栅栏。
- Snapshot默认构造及仅共享ConnectionRegistry的构造仍各自有独立active权限；通过RuntimeGenerations编译候选才共享写入代际。core将权限传给DnsRuntime，候选DNS初始化自动defer，允许读取/校验已保存Fake-IP缓存而不初始flush；初始、周期和最终flush都重新校验权限，拒绝后不清dirty。该读取还不是继承旧代未落盘映射或兼容不同Fake-IP池。
- 选择缓存同样分离准备与写入：候选initialize_selected只读恢复，新增默认记录延后标dirty；真正atomic_replace受栅栏保护，旧代迟到flush拒绝而不改cache或清dirty。active启动保留原先写入预检。候选只读成功不证明最终路径可写，完整协调器仍要做提交前预检。
- rule-provider统一prepare按权限分派：active保留原启动路径，inactive进入prepare_candidate；下载raw source写入0700私有目录，候选catalog只在自身内存更新。复用已有nix的fs/feature及mkdtemp，不新增tempfile或其他crate；作用域Arc所有者使取消中的blocking job仍拥有暂存目录，最后释放时清理。每个source继续受source_limit和catalog预算约束，不把所有raw bytes额外保存在Vec中。正常Download/304/File/Inline的cache替换和catalog提交在同一权限检查内，避免切换后旧操作晚到写入。
- activate_staged只在epoch已激活时逐文件校验hash/长度并保存暂存，成功后清理；未显式激活的候选owner不能serve。它不是事务：中途失败不保证之前已激活文件回滚，损坏暂存拒绝也不恢复已经内部发布的运行代。完整协调器还需全量预检/提交日志/回滚、未落盘Fake-IP继承、所有任务和阻塞工作的关闭排空，再连HTTP/UDP/DNS/TUN/API。公共PUT仍501，不能将缓存隔离测试写成完整热重载验收。
- 本批新增28项测试；1664项workspace、十一包ASan及最终TSan各1145项、现有功能Go/Rust513项严格检查及19项Rust策略、miwifi私有环境67项库测试与9项CLI检查通过。首轮TSan的errno告警已在无项目代码的安全std/nix程序中复现，失败及Darwin ARM64 TLS跟踪限制单独记录；不以一次补跑绿色抹去原始报告。产物、冻结输入及完整边界见COMPATIBILITY.md。

## 运行代后台所有权与活跃 Fake-IP 继承（2026-11-13）

- app的GenerationResources统一启动及候选的GeoIP、DNS、TLS、resolver、provider、健康检查与持久化准备；真实ProxyServer启动使用该路径。后台任务有独立JoinSet及stop，入口/连接另有JoinSet及stop。全进程关闭先同时通知两类任务，排空入口/流后再完成后台、最终保存及resolver关闭；代后台单独stop不关闭旧流仍需要的resolver。
- RunningGenerationResources持有任务句柄，stop等待已开始的后台工作，finish继续执行剩余保存/关闭并保留首个错误。退休代不做最终缓存写入；写权限因退休而拒绝的Interrupted按预期消费，其他IO错误和panic仍传播。后台启动前必须验证当前写权限、完成provider暂存激活并重新验证权限，未发布/退休代不创建周期任务。provider激活仍逐文件执行，不是完整提交事务。
- DNS候选使用inherited_fake_ip_pool直接复用现役Arc<FakeIpPool>，共享有界LRU、双向索引及分配游标，包含准备开始后的迟到分配；不拷贝状态或用磁盘覆盖活跃映射。各代的过滤、TTL、DNS client/resolver仍独立，关闭旧resolver不关闭共享池。池的容量、淘汰和地址绕回策略保持原语义，不承诺映射永久保留。
- CIDR规范化相同才能继承；改变范围、关闭DNS或退出fake-ip模式时明确拒绝该继承路径，等待后续迁移事务。过滤及上游策略变化保留已有反查，同时只影响新代应答策略。写入继续通过同一ResourceEpoch栅栏，延后候选持久化；是否可写仍由完整提交预检负责。
- Core的initialize_dns_with_router_from仅允许未发布候选从当前前驱继承，要求同ConnectionRegistry及同ResourceEpoch栅栏；仅共用连接注册表不能证明写入互斥。已有独立池时拒绝，OnceLock初始化竞争结束后再次核对实际pool身份。prepare/commit由未来协调器串行调度，提示位检查不代替并发事务。
- 本批仍不是完整重载协调器：丢弃prepare/start/serve/finish future不等于异步排空，取消需要独立监督任务及blocking句柄；选择的活跃未落盘状态继承、文件激活事务/回滚、所有监听/HTTP/UDP/DNS/TUN/API与日志切换尚未接线。公共PUT继续501，不将内部owner测试当作公开重载验收。
- 新增23项测试；1687项workspace、十一包ASan1168项、现有Go/Rust513项严格检查及19项Rust策略、miwifi私有环境90项库测试与9项CLI检查通过。TSan全部1168项断言完成，但命令因1项与既有独立复现相同的Darwin errno/TLS告警退出101，未记为全绿，未新增豁免或盲重跑。provider启动暂存漏激活由新增用例明确复现后修复；完整证据及剩余边界见COMPATIBILITY.md。

## 启动准备的合作取消与 IO 回收（2026-11-13）

- ProxyServer新增bind_in_dir_with_shutdown，持有同一binding future；shutdown先到时发送watch停止信号，再等待原准备及清理返回。私有Cancelled错误标记才映射None，真实IO Interrupted、其他初始化失败及panic仍传播。普通bind入口继续保持无取消sender至所有准备结束。
- main在初始化前固定同一个SIGINT/SIGTERM future，传借用给binding，成功后继续用于serve；准备阶段取消正常退出0，不初始化日志。预先Ready的shutdown先于编译/缓存/监听副作用；每个绑定阶段及最终selected工作完成后检查停止，已创建的监听和TUN按原RAII路径释放，resolver显式关闭。
- 运行代GeoIP/DNS/TLS/resolver/选择恢复、provider路径准入/TLS/staging、健康检查信任准备及末尾selected初始化均有受等待的blocking工作；取消不select掉这些句柄。已完成的真实IO错误优先，取消等待当前IO结束后才返回，因此慢/挂起文件系统可延长停止时间，没有硬取消SLA。
- provider初始HTTP fetch用合作取消终止socket，初始取消不被HTTP cache/payload降级吞掉；publish/preflight等待完整工作。true或sender关闭表示取消，false通知不取消；原运行期更新调度保留既有语义。失败的候选不写现役下载cache，已建立的现役pool和写权限不变。
- 本批没有把任意drop future变成异步排空：库调用方仍需保持并等待准备future；完整reload supervisor仍待接线。PreparedUi内部已有timeout可能丢弃Tokio FS future，不纳入本批“全部UI阻塞工作已回收”的保证；TUN/日志/监听提交、文件激活事务、活跃选择继承及完整Go公开重载仍未完成。PUT /configs继续501。
- 本批1706项Rust、404项Python、ASan1186项及现有Go/Rust最终513项严格检查/19项Rust策略通过，设备分阶段108项库测试/11项CLI通过。TSan保留1185通过/1失败与2份errno报告；独立纯std程序复现缺失文件errno污染，不能把项目失败说成实测同一raw code或TSan全绿。工具同窗假设修正、首轮设备端口冲突及设施失败均保留，见COMPATIBILITY.md。

## 受监督的固定监听资源重载（2026-11-13）

本节保留首次接线时的固定资源合同；后续HTTP/DNS与日志章节更新相应能力。连接/测速容量及旧后台排空的当前合同见文末“跨运行代动态容量与探测退休”，不再以本节的容量固定和全部旧后台先排空作为现状。

- app的`reload::Supervisor`现已接入真实`ProxyServer::serve`，持有当前`RunningGenerationResources`、最多四个退休资源owner、当前已接受的解析配置及固定运行目录。`RuntimeGenerations`仍只负责core快照与写权限发布；候选资源准备、阻塞作业、后台停止和resolver关闭由app监督。不新增crate、运行时或每连接线程，复用既有Tokio channel/watch/JoinHandle与标准库Arc/Mutex/原子位。
- `ProxyServer::reload_handle`提供`reload(Config)`及`reload_from_file()`；容量1的channel和贯穿排队、准备、提交、退休的单个semaphore permit共同保证单飞，忙时立即返回`Busy`。确认前先释放permit，避免紧随成功回执的下一次请求误报忙；丢弃`ReloadReceipt`只放弃观察结果，不取消已接纳作业。该限制约束请求数量，不把调用方构造的任意Config大小或全部代资源称为RSS上界。
- main在初始化前注册SIGHUP，运行时只通过同一handle重读固定`-d`运行目录的`config.yaml`，资源相对路径也保持该根，不接受重载请求自带的文件路径。main继续poll原`serve` future并观察最多一个pending receipt；重复HUP返回`Busy`。成功与拒绝分别记录固定message `runtime configuration reloaded`、`runtime configuration reload rejected`，拒绝reason来自不含配置、路径和凭据的`ReloadError`固定枚举。SIGINT/SIGTERM仍沿用初始化前建立的同一shutdown future；等待重载回执不会丢弃服务future。
- `reload_policy`仅允许复用已绑定资源：代理监听地址/端口及其他固定General选项、controller整份配置、实际DNS监听地址、日志解析路径/级别/大小/备份数必须保持一致；端口0与未设置按同一关闭语义比较。runtime参数除健康检查interval外仍固定，TCP/UDP连接容量、测速并发等预算变化返回`RequiresRestart`。启用TUN时还要求TUN配置、实际地址和DNS劫持目标一致；双方均未启用TUN时不创建栈。mode、认证、规则、节点/组、provider和兼容的DNS策略可进入新代准备，现役Fake-IP池的CIDR/模式兼容限制继续独立生效。监听增删/重绑、TUN栈重建、日志重配置及预算动态调整均未实现，不能将拒绝改动写成已应用。
- `IDLE/PREPARING/COMMITTING/CANCELLED`原子gate给停机与提交提供明确分界。关闭准入同时关闭semaphore并置gate为CANCELLED，无需等待supervisor下次被poll；准备完成后必须经停止检查及PREPARING→COMMITTING的CAS才能进入提交。停止先赢时等待准备结束并`discard`未发布候选，关闭候选resolver、释放私有staging；提交先赢时不abort其阻塞作业，必须等待完整结果。已接纳提交在关闭中成功，supervisor仍采用其新owner；`with_background_stop`使提交完成时已观察到全局停止的owner不创建新周期任务。
- `GenerationResources::prepare_until`按前驱继承活跃选择与兼容Fake-IP池，准备GeoIP、DNS/TLS/resolver、provider及健康检查。下载仍写0700私有staging，选路catalog只属于候选。最终`start(Some(GenerationCommit))`的一个受等待blocking owner通过core `try_commit_with`在同一ResourceEpoch栅栏内取得最新selected镜像、预检全部待激活源并准备同父目录临时文件，再统一激活provider缓存与selected-cache，随后发布新快照和写权限。普通active provider的read/compile/preflight/cache/catalog也整体受此栅栏保护，不能读出失败激活的中间文件后晚到发布。
- 文件事务使用已有nix与流式8KiB缓冲，不整批复制raw source入内存；provider最多64份、每份4MiB，另有最多512KiB借用的selected镜像。旧文件同父目录rename为备份，后续激活失败在返回前逆序恢复原内容、inode、mode、mtime及存在/不存在状态；rename可能改变ctime。不支持跨进程互斥或崩溃原子性。回滚失败明确返回`RecoveryRequired`，保留私有journal/备份并阻断该epoch链后续写入和发布；提交后的备份清理失败只记录待清理，不撤销已发布代或伪报普通提交失败。
- 长期监听现在持generation source，接纳业务时再pin：DNS UDP逐个合法查询、DNS TCP逐条完整查询取得lease，包含snapshot与DNS runtime并保留到应答/超时/取消，空闲TCP会话不常驻旧resolver；TUN与透明UDP的新flow获取当前snapshot，既有flow继续持其旧代。API按请求取得一致代，探测状态以弱身份缓存；普通TCP仍在协议开始捕获认证、SOCKS握手后捕获选路代，该阶段已有HTTP会话与SOCKS UDP association保留原业务lease；普通HTTP逐请求选代现由文末新合同更新。共享ConnectionRegistry、连接标识和累计计量不随发布重置，启动专用snapshot引用在serve中显式释放。
- 提交成功后先采用新owner，再通知并排空旧后台，避免失败候选让仍现役的旧代失去更新任务。旧资源owner继续保留snapshot/resolver，供已有流使用；退休代不再最终写缓存。core的Snapshot/Authenticator Weak容量检查与app退休列表均限制为四个旧代，满时返回`RetainedLimit`，不关闭旧流腾位。新请求到来和100ms间隔（跳过错过tick）尝试回收：只有stop已请求、任务JoinSet为空且epoch非current，才能消耗式`Arc::try_unwrap`快照；失败重组原owner，成功取得独占snapshot后才关闭resolver。该原子步骤避免先读strong_count再关闭时被Weak升级抢入，也不会把owner自身持有的Arc误当作永不结束的业务pin。
- 无效配置、资源准备失败、stale、容量拒绝或已成功回滚的激活失败保留旧代；失败候选不启动后台。`RecoveryRequired`、内部不可用、activation worker panic以及真正的当前后台失败触发服务停止，不继续接纳重载。成功发布后旧后台退休失败返回`CommittedButStopped`，仍保留新current与旧owner供清理，不把已发生的发布当作可回退失败。worker异常用固定typed错误分类；未发布候选可立即清理，可能已经发布的resolver延后到全局流排空，不能在未知post-publication panic时先关现役resolver。
- 全局关闭先关重载准入、通知listener/flow和后台停止，并持有supervisor等待所有已接纳prepare/commit；它返回的`SupervisorExit`保留current及全部尚未回收的退休owner。`ProxyServer`继续join所有入口、连接、TUN/UDP及DNS请求，再调用Exit的`finish`完成当前最终保存、所有resolver关闭，并保留首个失败。最后还pin实际core current作兜底关闭，覆盖未知worker异常导致“已发布但没有返回后台owner”的情况；不能只清理supervisor先前认知的current。普通旧流存在时仅stop后台，不提前finish其resolver。
- **公共HTTP `PUT /configs`仍返回501。** 当前公开运行入口是SIGHUP与Rust嵌入式handle，范围为上述固定绑定重载，不承诺Go force变更端口、完整HTTP PUT语义或设备透明接管。所有权保证依赖服务继续持有并等待prepare/start/serve/finish及已接纳blocking句柄；任意drop这些future不等于异步排空，慢或挂起文件系统仍可能延长停止时间。真实进程测试覆盖连续HUP、认证/规则切换、旧隧道半关闭、坏配置/重绑拒绝和准备中TERM；本地Go/Rust SIGHUP工具以独立health端口、新认证和nonce区分readiness与功能请求，不把API组marker误作Go executor完成ACK。具体主机、sanitizer、互通与设备证据分别见COMPATIBILITY.md。

## HTTP 配置重载与常规 TCP 监听切换（2026-11-13）

本节记录生产HTTP入口首次接线时的合同。前述SIGHUP批次及文末运行代基础批次中的“PUT仍501”“监听仍固定”等描述保留各自完成时点，不表示本批接线后的状态；本批SIGHUP与Rust嵌入式`reload(Config)`仍采用原固定绑定策略。后续DNS监听放开范围见下一节，常规TCP监听仍由HTTP force控制。历史固定容量及旧后台排空说明由文末“跨运行代动态容量与探测退休”更新。

- `mihomo-api`定义中性的`ConfigReloader`、请求、固定错误枚举及只观察结果的receipt；app为`ReloadHandle`实现该trait，经`ApiServer::with_config_reloader`注入运行时controller。依赖方向保持app→API，API不反向依赖app。已接线的`PUT /configs`及`/configs/`通过原认证、64KiB body与5秒body读取期限后进入同一单飞supervisor；重载操作期限31秒，实际HTTP连接可延至35秒，未安装回调的静态API仍返回501。HTTP断开、超时或丢弃receipt不取消已接纳的事务。
- body接受JSON object或null，`path`/`payload`字段名按ASCII忽略大小写，未知字段跳过，重复字符串字段以后值覆盖，null不覆盖已有字符串。查询参数仅第一个`force`值严格等于`true`时启用强制模式；JSON尾随内容拒绝，较Go单次Decode更严格。成功204，坏配置/路径400，要求重启、忙或stale返回409，准备/激活/容量/停止/恢复等失败503；回复使用固定消息，不返回提交的YAML、路径或凭据。
- 非空payload优先，不验证或读取path；否则读取指定path，path为空时读取固定运行目录的`config.yaml`。请求不改变运行目录、默认配置文件，也不写回提交YAML。HTTP始终保留现役整份controller配置，包括实际绑定地址、secret、CORS与UI，对齐Go的HTTP ApplyConfig不重新应用ExternalController；视图不会宣称已应用未生效的新secret。`force=false`另保留现役所有传统端口（HTTP、SOCKS、Mixed、redir、tproxy）、allow-lan及bind-address，其余配置仍执行准备与兼容检查。
- path读取复用`provider_store::read`的目录fd、openat、`O_NOFOLLOW`/`O_NONBLOCK`、普通文件检查及读前后fd元数据校验，不新增路径抽象或依赖。显式路径必须为固定运行目录内的绝对路径，最多4096B，无控制字符或`..`，拒绝symlink、FIFO、目录及路径逃逸；文件最多4MiB，独立于HTTP body的64KiB限制，随后验证UTF-8与YAML。不支持Go的外部SAFE_PATHS扩展。
- HTTP `force=true`允许变更常规HTTP、SOCKS、Mixed三种TCP监听。资源准备前，`tcp_listeners::Control::prepare`先复制现役socket计划及revision，再异步预绑定新增地址；按有效`SocketAddr`复用`Arc<TcpListener>`，同一socket也可交换协议类型。预绑定时内核可完成TCP连接并将其留在有界backlog中，但应用在安装前不accept或处理候选端口流量；失败或丢弃Prepared只释放候选socket，保留现役计划。Prepared绑定manager身份与revision，拒绝跨manager或过期安装。
- 单个manager任务持最多三个监听槽和唯一有界handler JoinSet，通过容量1更新通道接收安装。外层优先处理停止、更新与handler回收，accept内层使用Tokio非biased三路选择，避免持续Mixed流量固定饿死HTTP/SOCKS。安装同步替换manager与共享控制视图后才ACK，不等待或取消已有handler。关闭全部端口仍保留manager以便再启用；最后一个Control丢弃只关闭更新入口，不停止现役accept。
- 所有新accept在spawn前取得原进程级TCP semaphore permit，预算满即关闭新socket；复用既有keepalive/TCP_USER_TIMEOUT配置，无每监听accept worker、每连接OS线程或额外常驻队列。handler完成或panic由同一JoinSet及时回收，端口关闭、迁移或协议交换只影响后续accept，已有流继续持自己的运行代。全局停止优先拒绝排队安装，释放监听并abort/join全部handler，回收预算。
- supervisor在Core与缓存事务成功发布后先接管新资源owner，再安装已准备的socket计划并等待manager ACK，随后排空旧后台并回复。Core发布与监听安装不是同一个原子操作；发布后安装真正失败返回`CommittedButStopped`并停止服务，不能声称旧配置已回滚。全局停止已先到时不提交新accept计划；停止与ACK交错导致manager正常关闭时按正常停机收敛，保留已提交owner供最终排空，manager自身故障仍由serve任务传播。
- 实际DNS监听、TUN配置/派生地址/MTU/DNS hijack、TCP/UDP/测速容量及有效日志路径/级别/大小/备份数仍固定，变化返回`RequiresRestart`。redir/tproxy未支持动态切换；透明入口的自环guard仍基于初始socket计划，启用时也拒绝改变常规端点。相同端口从wildcard改为重叠显式IP等无法与旧socket同时预绑定的迁移会准备失败并保留旧监听，不通过先停旧口再冒险重绑来放开。
- 本批限上述HTTP合同与常规TCP监听切换，不宣称完整Go reload、崩溃/断电原子性、任意future abort安全或OpenWrt/Nikki实机验收。文件IO仍可能延长准备和停止时间；主机、真实Go互通、sanitizer与设备证据分别记录于COMPATIBILITY.md，不由实现合同推导通过结论。

## 独立 DNS 监听的动态重载（2026-11-13）

本节更新前两批的“DNS监听固定”边界。生产`PUT /configs`可新增、迁移或关闭独立DNS UDP/TCP监听，无需`force=true`；SIGHUP与Rust嵌入式重载使用同一DNS监听能力。HTTP的force仍只决定是否放开常规HTTP/SOCKS/Mixed监听，SIGHUP与嵌入式入口的这些常规端点继续固定。DNS策略及Fake-IP状态的兼容准备仍独立执行，开放监听不代表可任意迁移DNS语义。本节的日志/容量固定说明属于当时边界，日志由后续专节更新，容量及探测退休见文末“跨运行代动态容量与探测退休”。

- `mihomo-dns::DnsListenerManager<S: DnsRuntimeSource>`持一个可关闭的UDP/TCP绑定计划和一个owned JoinSet，`DnsListenerControl`提供地址查询、prepare及install回执。复用Tokio socket/channel/watch与标准库Arc/Mutex，无新crate、运行时、每监听accept worker或每查询后台协调任务；关闭全部DNS监听仍保留manager以便以后启用，丢弃最后一个Control只结束更新入口，不停止现役收包。
- prepare按有效`SocketAddr`复用同址UDP/TCP的Arc；新地址先绑定UDP，再绑定相同端口的TCP，任一失败释放尚未发布的socket并保留现役计划。嵌入测试的端口0由UDP分配，TCP绑定同一实际端口。Prepared携带owner弱身份与revision，拒绝跨manager或过期安装；预绑定可进入内核缓冲/backlog，安装前不处理候选流量，不承诺预绑定阶段对外不可见。
- 单任务外层优先处理全局停止、已排空ACK及更新，内层公平选择UDP receive与TCP accept，及时reap完成任务并传播handler panic及监听receive/accept错误。所有绑定代共用原32个DNS工作permit、16个TCP client permit及最多48个owned任务；这些预算也与TUN等DNS入口共享，不因新增或迁移监听再分配一套容量。wire校验、应答、分帧与原有5秒查询/写回期限继续复用，预算满时拒绝新增工作。
- 同地址更新保留现有TCP会话，每条完整合法query仍独立从source pin当前运行代。更换地址或关闭监听时，先停止旧receive/accept并通知旧TCP绑定退休；idle及尚未读完帧的会话立即结束，已完整准入的TCP query继续持原lease完成有界应答后关闭，不再处理下一条query。旧UDP query只持自己的原UdpSocket Arc及lease，仍从原端口完成应答；TCP任务只持source与退休receiver，不持旧TCP监听socket。
- install先安装新接收计划，再等旧绑定全部已准入任务真正结束才成功ACK。manager以JoinSet task Id和最多48项`(Id, Arc<()>绑定身份)`关联任务，元数据不保活socket；仅在join/reap确认旧身份任务全部退出、旧UDP/TCP资源已释放后回复。因此成功HTTP 204或DNS安装回执后可立即复用旧端口，不能把“已切换accept计划”冒充排空完成。单个pending ACK加容量1更新通道保持有界，排空中额外更新明确返回忙；观察者断开或丢弃receipt不取消已安装计划或旧查询的排空。
- 全局停止优先于已就绪的成功ACK，关闭更新入口及当前监听，使pending与排队回执返回停止错误，再abort/join全部owned任务并回收permit。manager不关闭调用方持有的工作/client semaphore，也不关闭source引用的resolver；运行代资源仍由app在全局业务排空后统一清理。HTTP断开不能替代该清理过程，任意丢弃serve future也不等于异步排空。
- app在Core及缓存事务发布前准备所需DNS和常规TCP socket，成功发布后先接管新资源owner，再依次安装常规TCP及DNS计划并等待对应ACK。Core发布与两种监听ACK并非同一个原子操作；真正的发布后安装失败触发`CommittedButStopped`及服务停止，保留新旧owner供最终清理，不能声称回滚了已发布代。正常全局停止先到时跳过尚未安装的计划，安装ACK与正常停止交错也按关闭路径收敛，不提前销毁已提交owner。
- `reload_policy::validate_bindings`只放开有manager支持的绑定变化，不克隆整份Config并用候选DNS覆盖现役DNS来掩盖检查。controller、有效日志配置、连接及测速预算保持原守卫；TUN配置、地址及DNS hijack派生值分别依据原始现役/候选DNS计算并比较。透明redir/tproxy的自环guard仍固定，启用时拒绝改变DNS或常规端点；完整TUN重建、日志/预算动态调整及跨Fake-IP池语义迁移仍未实现。
- 同端口跨监听交换、wildcard与重叠显式地址等无法在旧socket仍存活时预绑定的变更继续准备失败：HTTP返回503，现役监听与未发布配置保持原状态；不先停现役socket再冒险重绑。本节只陈述运行时合同，不改写历史验收数字，也不宣称完整Go reload、断电原子性或OpenWrt/Nikki设备已验，分层证据由COMPATIBILITY.md另行记录。

## HTTP 生态选型与兼容边界（2026-11-07）

- 采用 `hyper`（仅 `client/server/http1`）、`hyper-util`（仅 `tokio`）和 `http-body-util`，均为 MIT 许可生态组件，兼容项目 GPL；不启用 HTTP/2、TLS、legacy client pool 或第二运行时。当前锁定版本分别为 1.12.0、0.1.21、0.1.5；以 Cargo.lock 为准。
- 请求与响应 body 直接流式映射 `Incoming`，禁止 collect。每连接上游 driver 配额与提交队列均为 1，连接 owner 的 JoinSet 回收 driver，取消/返回时清理，无 detached 网络任务或无界连接池。每次转发重新按目标生成 flow，手动组/规则统一经快照解析。
- Hyper 公共 API 会丢弃未声明 `TE: trailers` 的响应 trailers，而固定 Go 会转发。`http_compat_io` 因此仅在有界原始首部中替换内部 TE 能力，复用现有 Http1BodyFramer 观察消息边界，body 原字节透传，不能盲扫正文；每次 keep-alive 首部均适配，CONNECT/Upgrade 后转 opaque 并释放暂存。原始上限 8192 字节/64 字段，Hyper 内部额外预留 14 字节/1 字段，内部 TE 在转发前剥离，不泄漏到 origin。不修改或 vendoring Hyper。
- 普通 HTTP 客户端 FIN 按 Go 的背景 EOF 取消语义终止上游；CONNECT/101 接管后用 Tokio 双向中继传播半关闭。认证按连接缓存 trusted，代理认证及 hop-by-hop 字段不转发到 origin；非法 Host 不允许静默回退 URI 目标。
- 已识别并单独记录的策略差异：Rust 原始头上限 8 KiB、正确剥离混合 close 的 Connection 命名字段、升级后的完整半关闭。无需复刻 Go 已观察到的头泄漏或半关闭缺陷；它们不计为差分相同。

## GeoIP 规则与本地数据库选型（2026-11-08）

- 新建 `mihomo-geodata` 隔离数据库 schema 与资源边界，复用 `maxminddb 0.29`（关闭默认功能）和已有 serde。`Reader<Vec<u8>>` 持有最多 64 MiB 的只读文件数据，读取按有限块增长，不按不可信文件声明长度预分配；快照内共享一次，不逐节点/连接复制。没有 mmap、自动下载、额外线程、任务或运行时。这是数据库输入预算，不是进程 RSS 上限，目标设备仍需测量。
- 选型审查确认原版解码器另有资源风险：metadata 的 owned String 经 MMDB 指针重复引用时可反复复制，未知字段的指针 DAG 可在跳过时反复展开；文件大小上限、指针深度和业务层借用字段都不能独立约束这两条路径。因此在 `mihomo-geodata/vendor/` 隔离维护小补丁，对每次 decode 设置 65536 次 header/pointer/skip 操作和累计 1 MiB 字符串/bytes 处理预算，继续复用上游 MMDB 树查找和 serde 解码接口。补丁只有 decoder.rs 的生产代码变更，上游哈希与完整 diff 保留；精确预算边界及重复指针放大的定向验证见兼容记录，不将生态默认行为视为全部内存/工作量保证；Meta 256 标签限制仍为独立业务边界。
- 按 Go metadata 类型分支：`sing-geoip` 解码字符串，`Meta-geoip0` 解码字符串或字符串数组，其余类型按 GeoIP2 的 `country.iso_code` 读取，包含 Country/City 兼容库；不回退到 `registered_country`。规则国家/标签统一转小写且不限定两字母 ISO；GeoIP2 返回值转小写，Meta/sing 保留库内大小写。Meta 多标签任一相等即匹配，但仍校验全部元素；最多 256 个借用字符串引用，不按声明数组长度分配标签 Vec/String。
- `GEOIP,LAN,target[,no-resolve]` 直接匹配 Go 的私有、未指定、回环、组播和链路本地分类，免数据库；CGNAT、文档、benchmark 等特殊地址不自动归 LAN。`PRIVATE` 没有特殊分支，作为普通数据库标签查询。IPv4/IPv6、已有解析 IP、大小写和多标签均由合成数据受测，不读取真实订阅或国家库。
- `Rule::needs_geoip` 与 `RuleSet::needs_geoip` 只扫描配置。进程入口使用 `ProxyServer::bind_in_dir`，在监听绑定前按 `-d` 目录初始化所需数据库一次；LAN-only 不读目录或文件。`Country.mmdb`、`geoip.db`、`geoip.metadb` 按大小写不敏感别名匹配，多个候选按实际目录文件名称词典序选择，对齐 Go；没有候选时采用 `geoip.metadb` 路径并报告缺失。`-t` 保留纯配置编译，不检查库是否存在或有效；`geodata-mode: true` 与 GeoIP.dat 模式明确拒绝。
- 初始化校验 metadata/布局，不声称遍历校验整库；查找时发现坏记录、错误 schema 或超出标签预算必须返回错误，未知地址/标签才是不匹配。`Rule::matches_with_geoip` 通过 caller-owned fallible callback 查询，core 的 `resolve_route` 返回 `io::Result<Option<&str>>`，TCP/UDP 按序首匹配与域名 lazy DNS 接线保留；不得吞错后继续后续 MATCH/DIRECT。旧 `Rule::matches`、`RuleSet::resolve` 等纯 bool/Option 接口不访问数据库，非 LAN GEOIP 在这些接口中不匹配，生产路由必须使用可传播错误的接口。
- `tools/geoip_interop.py` 复制合成 MMDB 到临时运行目录，以两个 loopback SOCKS marker 端点核对 TCP/UDP 路由。文档/私有 IP 只作为协议中的目标元数据，端点不解析或拨号请求目标；数据库损坏和资源边界另有定向测试。该阶段不涵盖GeoSite、规则资源和透明入口；RULE-SET/MRS现行实现见后节，DNS服务/Fake-IP的后续实现见下节。验证结果统一记录在 `COMPATIBILITY.md`。aarch64 musl 静态构建和 miwifi 隔离实例的合成 GEOIP/认证/HTTP/SOCKS/CONNECT 基础运行已验证；真实数据库、透明入口与完整设备负载验收仍待后续批次。

## 普通 DNS 服务与 IPv4 Fake-IP（2026-11-08）

- 新建 `mihomo-dns`，以 Hickory 0.26.3 的消息/记录/EDNS 编解码和 `Hosts` 承接 DNS 语义；Tokio 承接普通 UDP/TCP socket、截止时间和服务生命周期。网络交换隔离在 `mihomo-transport::dns_exchange`，core 只依赖最小运行时/解析接口；DNS 不依赖 core/app，不新增运行时。`lru` 当前锁定 0.18.5（manifest 最低 0.18.2），关闭默认 hashbrown 特性，使用 std HashMap，无额外运行时/系统库依赖；MIT、MSRV 1.85 满足 workspace 1.88，musl 构建与设备验收分别记录于兼容文件。
- 配置显式提供至少一个上游；普通 DNS 支持 IP 字面量的无 scheme/`udp://`/`tcp://`，新增 HTTPS 端点与域名引导见下述 DoH 合同；每角色最多 8 个端点。主上游用于服务和规则解析，proxy-server 上游用于代理节点域名，direct 上游用于 DIRECT；省略角色沿既有继承语义共享 client/resolver，显式角色即使端点相同也保留独立缓存。独立 direct 角色会重新解析域名，不复用主角色为 IP 规则取得的地址；同角色保留原有固定结果。可识别的自身监听回环在配置阶段拒绝，不自动回退系统/公共 DNS；Fake-IP 范围内的真实解析结果过滤后报错或使用其余真实地址，避免重新解析回合成地址。
- 全消息交换保留正/负答、CNAME、authority/additional、TTL 和 EDNS；普通 UDP/TCP 上游 ID 使用随机值，响应核对来源端点、ID、opcode 和完整问题；DoH 的 ID=0 与恢复语义见后节。UDP TC 后在同一总截止内转 TCP；每端点接收异常响应至多 16 次，每次交换限 65535B/1024 条记录。普通应答缓存、stale 刷新及角色共享边界见后述有界缓存合同。每 client 最多 16 个 owned miss/refresh jobs，三角色共用 16 个实际网络尝试；父查询内有界轮询多端点，不为每个上游新增任务，取消不能绕过额度。
- 服务编码继续复用 Hickory。截断 RR 时 BinEncoder rollback 仅恢复 offset，应用在输出前调用公开 `trim()` 裁去 Vec 中的旧尾部；跨 TXT 长度及 EDNS/512/1232/4096/65535 完整 wire 消费用例先复现失败、修复后通过，不为这一边界自建 codec 或 vendor。
- 服务同时绑定 UDP/TCP，同端口第二次绑定失败会释放第一次绑定；app 启动失败也释放已有监听。单问题 IN/QUERY 子集，消息计数先检查再由 Hickory 解码，非 IN/签名/其他 opcode 拒绝；最多 32 个请求和 16 个 TCP 客户端，任务集有硬上限且及时回收完成项。查询/写响应 5 秒、TCP 每帧读取 15 秒，完整消息使用固定上限缓冲；TCP 分片/多帧、半关闭和 UDP 应答截断由相应有界路径承接。系统 hosts 在监听前最多读取 1MiB，失败向启动方传播；自定义顶层 hosts 仍未开放。
- DNS 合成与 core 共享同一 `Arc<FakeIpPool>`。仅 IPv4 A，默认 `198.18.0.1/16` 掩码后保留 base..base+3 和最后地址，从 base+4 顺序分配/循环；容量为 `min(1000,可用地址数)`，单域名至多 253B，正查/反查刷新同一 LRU。一个短时 Mutex 原子维护 domain→IP LRU、IP→共享字符串及 cursor，逐出同步删除反向条目，不立即复用其 IP。DNS TTL 不控制映射寿命。整个配置 CIDR 内未知地址均失败，包括 Go 另作处理的 gateway/broadcast；这是明确的拒绝策略差异。
- `fake-ip-filter` 支持精确域名、整标签 `*`、前导 `.` 与 `+.`，blacklist/whitelist 在启动时编译；最多 1024 条、每条 253B。hosts/排除域名优先，需合成的 AAAA/HTTPS/SVCB 返回空 NOERROR，其余类型走上游，PTR 不因已有映射自动生成。`dns.ipv6` 控制真实地址解析的 AAAA 回退，不代表 IPv6 Fake-IP 或透明接管；DNSSEC 验证未实现，DO 标志可透传。普通 fallback 见下节；DoH/DoT、字面根 bootstrap、nameserver-policy 及规则资源选择见新增合同，DoQ和未列选项仍拒绝；本地GeoSite见文末新增合同。
- core 在纯路由查询、TCP 和 UDP 规则前恢复 Fake-IP 域名，保留来源和端口，去掉作为 resolved IP 的合成地址；DIRECT、SOCKS/HTTP、SS、VMess、VLESS 的实际目标使用恢复后的 flow。数字 IP 即使通过 SOCKS ATYP_DOMAIN 传入，也与 IP 地址字段执行相同的映射/拒绝策略，包含尾点和 IPv4-mapped IPv6，不能经域名分支绕过。UDP 先按真实完整目标授权，再改客户端回复别名；通道缓存键包含 response alias，DIRECT Fake-IP 使用独立 connected socket，并与代理通道共用四槽限制，避免两个域名解析到同一真实 endpoint 后互串回复。正常非 Fake-IP DIRECT 仍使用原有双栈 socket；四槽/64 来源/60 秒限制继续适用。
- `profile.store-fake-ip` 仍使用同一有界内存池，运行目录 `fake-ip-cache` 是 Rust 版本化二进制快照，不是 Go bbolt 文件兼容。输入/输出≤512KiB，校验版本、CIDR、cursor、count、域名、重复 host/IP 与保留地址；缺失文件可新建，其余错误不静默清空。快照保存 MRU→LRU 次序，IO 期间只持有有限 Arc 克隆，状态锁释放；成功保存仅在 generation 未变化时清 dirty。
- app 在监听前加载并执行一次原子保存以验证写权限；唯一 writer 每 5 秒合并 dirty 状态，最多一个 blocking IO 作业，同目录 create_new/Unix0600 临时文件→sync→rename→目录 sync，没有逐请求写盘或无界队列。正常停机先排空 DNS/连接/周期 writer，再最终保存，最后关闭 resolver。`-t` 仅校验配置，不读 hosts/缓存或验证文件权限；任意强杀/取消不承诺最终保存。修后主机门禁850项、Python设施34项、Release/musl、Go DNS190/190及ASan/TSan各352项通过；后者覆盖config/dns/transport/core/app，nightly重建std、匹配编译/doc flags且不加豁免。miwifi完成TCP DNS/Fake-IP/70001B/重启持久化短测，设备UDP DNS/透明/IPv6/负载长稳未验收。普通10工具992严格/15策略通过；VMess520严格/32策略仅为增加debug日志/采样后的诊断结果，调度条件不同，初轮失败根因未解，不合并成1512/47普通整轮通过。

## 普通 DNS fallback（2026-11-08）

- 复用已锁定的 Hickory 完整消息/UDP-TCP codec、Tokio、futures-util、ipnet 和 maxminddb；没有新增外部 crate、TLS/HTTP 栈或运行时。`mihomo-dns` 只新增对已有 common/geodata 的单向依赖。配置、DNS服务、内部角色、共享资源与应用启动均已接线；对应主机与私有设备证据单列于兼容记录。
- 在既有 `DnsClient` owned job 内编排 main/fallback，公开服务与 Hickory Raw provider 共用策略入口。main 具备非空且全部合格的 Answer IP 时保留整包；domain强制、无IP、任一IP拒绝或主查询失败时选择备答整包。lazy控制备查询启动时机，先到的备答不能抢过合格主答。两组各至多8端点，仍共用16个实际网络尝试及原始5秒总截止，不逐attempt新增任务。
- DNS过滤通过最小纯匹配trait与transport分离，国家/CIDR/domain编译留在DNS层。Hickory的域名显示转义与固定Go不同，因此只从已解析Name生成有界Go匹配key，不自行解析DNS wire。规则和DNS共享同一 `Arc<CountryMatcher>`；按规则或活动fallback的需求在监听前准备一次，不复制64MiB数据库。LAN判断复用common，DNS先canonicalize映射地址而规则保留原raw分类。
- fallback为空时不解析过滤语义、不新增GeoIP资源；默认活动GeoIP为CN，LAN国家特例免数据库。显式proxy/direct上游即使与main相同也不得继承其fallback；省略时才继承。core/app入口的disabled-inert和服务IN-only仍是明确Rust策略，坏数据库记录传播错误也不伪装成Go的unknown-country结果。公共低层构造器直接接收disabled配置的既有行为不在这一惰性承诺内。该 fallback 批次未扩展协议与策略；后续 DoH/bootstrap/policy 与普通应答缓存见各自合同，GeoSite 与 Nikki 接管仍另列。
- YAML别名展开可超过原始文档大小，因此fallback字段在复制字符串前累计解码后预算：端点与过滤元数据合计4MiB，固定默认CN计2B；未知filter只保留key与Null占位，值由Serde忽略，程序化非Null额外值拒绝。禁用/空fallback也执行存储预算，但不执行活动1024条限制或CIDR/domain语义。domain模式单份归一化字符串加常量元数据，借用分段匹配，避免宽模式逐标签分配。

## DNS redir-host 真实地址映射（2026-11-08）

- `EnhancedMode::RedirHost` 保留真实 DNS 应答，不创建 `FakeIpPool`。`mihomo-dns::RedirHostCache` 复用现有 `lru` crate，以短时 Mutex 管理最多4096项 IP→共享域名条目，无新增任务、队列、依赖或持久化文件。IN A/AAAA/CNAME 问题的 answer-section A/AAAA 地址映射到原查询域名，包含 CNAME 别名；域名最多253字节，地址归一化 IPv4-mapped IPv6，碰撞由后写覆盖并刷新有效期。此 IP→域名映射与后述普通 DNS 应答缓存各自维护容量和生命周期。
- 只有面向客户端的 `DnsRuntime::answer` 写映射，UDP/TCP监听与TUN DNS wire共用该入口。上游地址采用 Go 的 global-unicast 分类，排除未指定、回环、组播、链路本地及 IPv4 broadcast，允许私有/文档地址；本地 hosts 应答沿用十秒 TTL并绕过该上游地址过滤。内部主/引导/direct 地址解析器不写映射；`respect-rules` 的内部连接走预处理后的选路接口，保留配置中的 DNS 上游 IP，不做域名映射恢复。
- core 在纯规则查询和客户端 TCP/UDP 选路前查询映射，将恢复域名放入 `FlowMetadata.dns_host`，同时保留原始真实 IP。域名规则与自动组目的哈希使用恢复域名，IP/GEOIP规则继续看到真实 IP；纯查询中的 sniffed-host 覆盖也保留该 IP。DIRECT和UDP沿原地址拨号/发送，TCP代理编解码器使用恢复域名；缓存未命中继续按IP处理，不采用Fake-IP未知地址的拒绝策略。显式IP测速保留URL指定的地址，只保留既有Fake-IP恢复保护，不读取redir-host映射。
- 映射按每条地址记录的TTL过期，TTL0按一秒处理，读取只刷新LRU顺序，不延长TTL。固定Go参考 `ac017cdd246ce8bd547653d927e7bf77d7ee73d5` 虽写入过期时间，其mapping LRU的maxAge为0，实际保留到LRU逐出；Rust采用TTL新鲜度是明确差异，不声称缓存寿命严格相同。本批只为redir-host新增真实地址映射，没有扩展fake-ip模式下过滤域名的真实应答映射；既有Fake-IP池和持久化语义保持独立。

## DNS 规则驱动上游连接（2026-11-08）

- `dns.respect-rules` 默认 false。开启后，主上游及 fallback 的网络连接使用 core 的现有选路与出站实现；普通端点的匹配元数据为上游 IP/端口及 TCP/UDP，而非 DNS 问题域名；HTTPS 域名端点的原始主机身份和惰性引导见下节。DNS 内部连接没有入站客户端 source tuple 或 process identity，因此来源/进程规则不会借用发起 DNS 请求的客户端身份。规则、direct/global 模式、自动组和拒绝路径沿用既有数据面语义；UDP 路径无可用代理能力时失败或拒绝，不回退直连。
- 开启时必须配置非空 `proxy-server-nameserver`。该角色始终使用直连 DNS client，为代理服务器域名和 SOCKS BND 域名引导；即使端点与主上游完全相同，也不复用规则驱动 client。显式 `direct-nameserver` 保持直连且独立于主角色，省略时才继承主角色。显式 direct 和 proxy 分别保留直连 client/resolver 与缓存。
- `mihomo-transport::dns_exchange` 定义对象安全的 `DnsDialer`、`DnsStream`、`DnsDatagram`，仍由 Hickory 处理 DNS wire、随机 ID、来源/问题核验、65535B/1024记录及16次丢弃上限。core 的 dialer 只持 `Weak<RuntimeSnapshot>`，DNS 不依赖 core/app，避免 snapshot→DNS→dialer 的强引用环。core 与 app 共用 UDP 通道实现，不新增协议编解码器、外部 crate 或运行时。UDP TC 在原有5秒总截止内重新调用 TCP dialer，允许按 TCP 能力和规则选择不同的路径。
- 仍共享16项实际网络尝试预算，每 client 最多16个owned parent jobs；规则驱动尝试额外共享8项上限，许可随整个尝试持有，避免所有16项同时被等待代理域名引导的连接占满。引导和其他直连角色共用剩余总额度，满额立即 WouldBlock，无额外等待队列。取消、超时、关闭和失败回收沿用现有 DNS 作业/尝试生命周期。
- app 在监听前通过 `initialize_dns_with_router` 注入弱引用 dialer；无路由器的低层初始化遇到开启的 respect-rules 必须失败。`-t` 只校验配置、上游边界和所需引导配置，不拨号。原有 UDP/TCP 行为保持；DoH、域名 bootstrap 与 nameserver-policy 接线及预算见下节，DoT见后续合同，DoQ仍未支持。

## DNS HTTPS、独立引导与有序上游策略（2026-11-13）

- `mihomo-config` 拥有端点与有序策略的类型、解码预算和静态校验；`mihomo-dns::policy` 编译策略并通过最小 `PolicyRuleSets` trait 读取规则资源；`mihomo-transport::dns_endpoint`、`dns_exchange`、`doh` 拥有网络身份、准入、TLS/HTTP 与完整消息交换。core 注入弱引用 `DnsDialer` 和只持注册表 Reader 的 policy backend，DNS 不依赖 core/app，不新增运行时或反向强引用环。`DnsEndpoint` 是可克隆的 Plain/HTTPS/TLS 枚举，加密端点计划共享 `Arc`；域名与实际 IP 分离，不用占位 IP 表示待引导地址。
- DoH 复用已有 Hyper HTTP/1、Tokio、rustls，并直接使用 `h2 =0.4.16` 的低层 client。未直接采用 Hickory 0.26.3 的 DoH client：它只支持 HTTP/2，连接内部 `tokio::spawn` driver，且不能通过其公开 builder 完整配置本项目的头部和窗口预算；其 65535B body 限制本身可复用，但不足以满足连接所有权合同。Hyper HTTP/2 即使由调用者轮询公开 Connection，也会通过 executor 派生内部 driver/发送任务；直接使用 `TokioExecutor` 不能保证查询取消后全部回收。此处使用成熟 HTTP codec，补齐的是查询生命周期与容量编排，不自行实现 HTTP/2 或 TLS。
- DoH使用 `https://`，默认端口443，保留路径（空路径归一为 `/`）、原 authority 和 TLS 身份。配置 URL 最多4096B，域名最多253B，拒绝零端口、坏 URL、userinfo、原 query、非空 fragment 及其他未支持选项；错误和 Debug 不输出主机、路径或 URL 原文。DoT见后续合同；`http://`、DoQ与HTTP/3继续拒绝，GeoSite selector见文末新增合同，不将认证、协议或 DNS 路由字段静默忽略。
- 请求采用固定 Go 一致的 GET：`path?dns=<URL_SAFE_NO_PAD(wire)>`，空 body，Accept 为 `application/dns-message`；发送前将 DNS ID 置0，完成完整 header/opcode/question 核验后恢复调用者 ID。HTTP 必须返回200，无重定向或压缩；响应 Content-Type 不作额外门禁，仍以严格 DNS 解码、完整问题和无 TC 为准。连接复用及旧流的一次有限恢复见文末 DoH 合同。HTTP/TLS 失败不隐式降为明文或 DIRECT；正常 main/fallback 只有按用户显式配置的既有 fallback 语义才可选择另一组端点。
- TLS 使用 verified-only HTTPS profile，ALPN 提供 `h2` 与 `http/1.1`；协商 h2 时进入低层 h2，http/1.1 或未声明 ALPN 时使用 HTTP/1，未知协议失败。CA、名称、有效期和握手签名仍由 rustls 验证，DNS 入口没有 skip-verify profile。Session 独占 H1/H2 sender 与 driver，活动查询内协同轮询，空闲时由共用池维护任务轮询；没有游离或每连接 driver 任务。错误、总期限或关闭时按所有权释放，不等待无界的池或 graceful close。
- 请求与累计响应 DNS wire 各最多65535B。GET URI 构造前检查最多128KiB，单一有界 String 直接追加 base64，再转为 HTTP URI；临时 URI 是独立于正文和 TLS 状态的有限内存，不能省略于容量估算。响应头加 trailers 合计最多8KiB/32字段，Content-Length 先检查但不据此预分配，正文逐块检查实际累计长度。H1 显式设置读缓冲、头部字节和字段上限；H2 禁用 push，header list 8KiB、HPACK table 4KiB、frame 16KiB、stream/connection 接收窗口各65535B、发送缓冲16KiB，并限制 reset 状态。消费 DATA 后及时 release_capacity；GET 没有请求 DATA 队列。引导、路由、TCP、TLS、HTTP、消息校验共用原始5秒总截止，不给每阶段重置一份期限。
- HTTPS 主机为域名时，必须显式配置非空 `default-nameserver`：最多8个字面 IP UDP/TCP 根端点，与其余角色共享全局预算，但不继承 policy、respect-rules、hosts 或 Fake-IP 合成，也不回退系统 resolver 或公共 DNS。启用 Fake-IP 时，该根的真实解析结果同样禁止落入合成 IPv4 范围。HTTPS 字面 IP 端点无需引导，证书按 IP SAN 验证并遵循 rustls 不发送 IP SNI 的行为。
- `nameserver-policy` 同时作用于公开服务和内部 main 地址解析；`proxy-server-nameserver-policy` 只作用于显式 proxy 角色；显式 direct 角色默认不跟随 main policy，`direct-nameserver-follow-policy` 开启后才采用它。省略 proxy/direct 时按既有继承语义复用 main；显式角色即使端点、fallback、policy 与路由语义一致也独立维护缓存，不能因地址相同而抹掉角色差异。显式 proxy 与 direct 保持直连连接语义，respect-rules 的 main/fallback 仍使用 core 路由。
- 策略保持 YAML 输入顺序：连续普通域名条目编成一个 block，块内按 Go DomainTrie 的 literal、整标签 `*`、递归 suffix 分支优先级选择，可表达精确、前导 `.`、`+.` 及逗号别名；相同优先级后写覆盖。`rule-set:` 与本批新增的 `geosite:` 各形成独立 block，普通域名与classifier block依次求值，首个匹配且非空的端点组替换该次 main/fallback；匹配空组继续，选择或资源错误向上返回，不因错误掉回 main。每份策略最多256条、键1024B、每组8端点、每端点4096B，解码后源预算1MiB、编译保留预算4MiB；别名展开和共享 Arc 的容量分别计入，不依赖不可信 size_hint。
- DNS policy 资源绑定仅接受已有 domain/classical provider，不接受 IPCIDR provider 或未知名称。一条查询跨所有资源 block 固定同一 catalog；匹配使用 Go host-only 元数据（TCP、端口0、无源 IP），不继承客户端/上游连接身份，不触发二次 DNS、进程查询或 GeoIP 加载。普通查询必须使用 ready catalog；仅私有 proxy/冷资源角色可先用已有 seed，并把尚未加载的资源暂作不命中，避免 provider 下载依赖自身 policy。该例外不开放普通监听流量。
- `RuleDnsDialer` 对 HTTPS 域名先升级 Weak 快照并固定 catalog，再以原 hostname 惰性匹配规则。较早 DOMAIN REJECT、未知或已关闭的快照在发任何引导包前失败；只有实际到达需要 IP 的规则或最终需要拨号时，才通过 `DnsBootstrap` 查询独立根。同一端点尝试内的成功或失败结果保持一致，后续匹配与拨号不重新查询；新查询可重新尝试。最终实际 socket/代理目标使用引导得到的字面 IP，移除仅供选路的 hostname hint，TLS SNI 和 HTTP authority 仍保留原身份，既避免普通 DNS 递归，也不让代理自行重解析而偏离本地引导结果。
- `DnsBudget` 继续限制所有角色共16个实际网络尝试；规则驱动外层最多8个，待解析的 HTTPS 域名中层另限4个，给嵌套链路的字面根留下4个额度。hostname slot 在引导完成（含失败）后释放，再进入可能还要引导代理节点的拨号器，不跨整条 HTTPS 连接占用；网络许可仍随实际尝试持有。满额立即失败，无无界等待队列。每 client 最多16个 owned parent jobs，父查询内轮询最多8端点；赢家确定、超时或停止会释放其余尝试，取消不能提前绕过仍在运行的 owned 作业额度。
- 纯 `-t` 仅编译配置/静态端点与策略边界，检查所需显式根，不读取 native CA、hosts、缓存或文件资源，不拨号或绑定端口。实际 DNS 初始化绑定 policy 资源 backend、准备共享信任及独立根，必需资源失败向启动方传播。应用先完成 provider 初载和所有必需监听准备再开始服务；正常停止先结束连接、DNS 服务和资源所有者，再排空 main/proxy/direct resolver 与 client，最后关闭独立 bootstrap resolver/client，不能提前关闭其他角色仍依赖的根。传统 UDP/TCP、fallback、Fake-IP、redir-host 与持久化合同保持；本节描述实现与边界，最终主机、互通及设备证据分别记录于 COMPATIBILITY.md。

## 普通 DNS 有界应答缓存与代际刷新（2026-11-13）

- `mihomo-transport::dns_cache` 在 `DnsClient` 中缓存最终选定的完整上游应答，公开服务与同角色 Raw 地址解析走同一入口；Hickory 继续承担消息编解码，不另造 DNS codec。复用既有 `lru`（manifest 最低0.18.2），不直接使用 Hickory 的 `ResponseCache`：后者公开 key 仅含 Query，不能表达这里的完整请求与 policy 代际隔离，其容量接口也不足以提供本项目的严格跨角色保留字节预算。不新增运行时、缓存维护线程或后台 driver。
- `cache-max-size` 为0时采用4096项默认值，不表示关闭缓存；每角色最多配置65536项，按需分配，不按不可信配置数预分配整个索引。`cache-algorithm` 是有界字符串，`arc` 及其他算法值安全回退到实际 LRU，不宣称实现 ARC。cache 按各自 client 隔离；省略 proxy/direct 时沿既有隐式继承共享（私有冷引导例外沿前节规则）；显式角色即使端点等配置完全一致也保留独立 client/resolver 与条目。独立 bootstrap 具有自己的 cache。
- 同一 `DnsRuntime` 的所有角色共用8MiB保留存储预算，条目数与字节预算同时生效；不足时有界淘汰本 cache 的 LRU 条目，不能得到新额度则跳过留存，不改变已经得到的 DNS 结果。预算保守计入 cache 基座、key/wire、条目及 Arc 元数据和索引余量。索引按高水位持续收费，逐出条目不提前退回仍保留的 map 分配，clear/drop 才释放；`Stored` 保留已收费的原 key 与字节许可，刷新 guard 持有其强 Arc，逐出不能提前归还仍在刷新的旧存储。8MiB不含在途 query、解码后的临时消息、TLS/HTTP 状态及 job 临时内存，也不是进程 RSS 上限。
- key 为 Hickory 序列化后的完整 query wire，仅归零 DNS ID，再附加实际 policy pin 的 publication generation；请求中的 class、大小写、RD/CD、DO、EDNS 及选项均隔离，不能把不同请求的结果串用。签名、含非问题普通记录的请求和 `_acme-challenge.` TXT 绕过缓存与冷查询合并。应答仅留存非 TC、无签名的 NOERROR/NXDOMAIN；其他响应、交换错误及零 TTL 不留存。OPT 不存入应答副本，客户端 EDNS 由现有响应适配恢复。此 key 比固定 Go 的 question key 更严格，不宣称命中率或全部 Go 缓存语义一致。
- 条目期限取 answer/authority/additional 中普通 RR 头 TTL 的最小值，不取 SOA.MINIMUM；各 section 命中时按该段最小 TTL 与条目剩余秒数的差统一衰减，保留段内 TTL 差值并保持至少1秒。过期条目在逐出前可立即返回，各段记录 TTL 统一为1，并至多启动一个对应旧条目的刷新；失败保留旧答，后续请求可再次尝试。hosts、Fake-IP 合成及 IPv6 抑制仍在上游入口前处理；面向客户端的缓存命中应答照常进入 redir-host 映射观察，内部地址解析不写该映射。
- 每个 client 的 miss 与 refresh 共用最多16个 owned jobs；Raw 地址解析另有每 resolver 16个 owned jobs，其 miss 直接在原任务中执行，不嵌套新增交换 job。冷查询以同一 key 合并，每 client 最多32个 pending leaders；watch 仅共享有限响应 wire 或错误 kind，RAII guard 在 leader 完成或取消时移除对应项并结束等待。公开调用者取消只丢弃接收端，owned 作业与许可保留到完成、总期限或停止；Raw leader 随其地址任务取消，followers 收到关闭或错误，不能卡在残留 pending 上。热答与 stale 答复不占 owned-work slot，满额只跳过刷新；关闭仍拒绝返回已有条目。网络尝试继续受原有全局16、routed 8、hostname 4及5秒总截止限制。
- Catalog publication generation 在单个注册表内唯一单调；候选准备、丢弃、失败更新及 ready no-op 不改变已发布代，成功更新和首次 ready 发布推进代号。policy 在真正到达首个 rule-set block 时才 pin，同一查询跨 block 使用同一 snapshot；缓存代号来自该次实际 pin，即使资源不命中而落到后续普通 block/main 也保持这一代。较早静态命中使用代号0。cache 只存数值代号，不持 Catalog pin；新发布后的同名查询不能复用旧代缓存或 cold singleflight，已经在途的查询继续返回其原选择。
- 地址层保持 Hickory `cache_size=0`，全消息缓存由上述入口统一承担。由于 Hickory pool 即使关闭缓存仍合并并发同名请求，Raw `AddressResolver` 按 Reader publication generation 轮换 pool；新 lookup 使用新 pool，旧 pool 仅由现有至多16个 owned jobs 的 clone 保留。native 系统解析路径不轮换。shutdown 关闭准入、发送 stop、清理缓存/pending 并取消排空 owned jobs，Raw 地址任务和其旧 pool 一并回收；bootstrap 仍在依赖它的角色结束后关闭。缓存不持久化，与 Fake-IP 快照及 provider HTTP 文件缓存相互独立。

## 系统地址解析与拨号资源预算（2026-11-07）

以下是 `dns.enable: false` 的原有系统解析路径；启用显式 DNS 后由上节角色和网络预算接管。

- 采用 `hickory-resolver 0.26.3`（Cargo 最低 0.26.1），仅启用 `tokio/system-config`，许可为 MIT/Apache-2.0，兼容项目 GPL；不启用 DNSSEC、TLS、DoH/DoQ，也不增加第二运行时。使用该纯 Rust 客户端是为避免 Tokio 域名解析进入不可取消的 getaddrinfo 阻塞任务和无背压等待队列；不是开放 mihomo DNS 服务。
- 配置编译保持纯计算。正常 `ProxyServer::bind_in_dir` 在绑定监听前显式初始化所需 GeoIP、TLS 资源及 resolver，读取系统 DNS 与 hosts 的失败向启动方返回，不回退公共 DNS。快照以 OnceLock 共享此实例，IP/GEOIP 规则、DIRECT、代理服务器域名都走同一入口；socket connect 只接收 SocketAddr，不再有隐藏的 Tokio 域名解析。
- 查询工作额度固定 16，满额立即 WouldBlock，没有额外 admission 队列。额度随自有查询任务保留至完成或 5 秒总截止；连接调用者取消只丢结果，不能借此提前释放工作额度。此系统路径的 Hickory `cache_size=0`，单查询 nameserver 并发和重试均为 1，每次返回去重后最多 64 个地址；显式 DNS 的 Raw 地址路径与全消息缓存另按上述合同处理。系统配置限 16 个 nameserver 协议记录（最多 8 对 UDP/TCP）和 6 个 search 域。
- 查询任务集保留在 resolver 本体的异步锁中。shutdown 先关 admission，再释放内部 Hickory handle 并取消/排空查询；并发关闭串行，中途取消关闭后下一次关闭仍能排空，不能把任务集取到局部后丢失所有权。服务先回收连接任务，再关闭 resolver；第三方 DNS 的逐包日志关闭，错误通过有界应用边界返回，避免坏包日志放大。
- 0.26 升级移除 RUSTSEC-2026-0119 的受影响版本（DNS 消息编码名称压缩 CPU 放大）。新 `hickory-net` 的 UDP 默认内层并发重发由 42 行 `DnsConnectionProvider` 限制为一次；其他协议委托生态实现。保留系统 nameserver 的负答回退，EDNS 显式关闭，TCP driver 活动请求数设 16；系统配置仍限总共 16 个 UDP/TCP 连接配置，不能误按新版的 IP 分组数放宽一倍。
- Hickory 0.26 的 TCP pool 可在冷启动并发时保留多个同 nameserver 连接。在 16 活动查询、最多 8 对 nameserver 的配置下，保守估计最多 128 个已建立 TCP pool socket；并发本地回归验证关闭后所有已接受连接均 EOF。该值是代码路径推导，非设备 RSS；原有 16 查询工作额度不等于最多 16 个 idle TCP socket。
- 普通域名拨号最多同时 2 个临时 socket，间隔 250ms，单尝试最多 3 秒；失败立即补位，成功取消并等待其他尝试，整个连接建立仍受上层 10 秒期限限制。IP 规则已经选定的 IP 不重解析或跨地址重选，以免拨号偏离规则决策。
- `Ipv4thenIpv6` 在 A 成功时不查 AAAA，地址回退不声称完整 IPv6 Happy Eyeballs。Hickory 特殊用途域名语义与完整 OS NSS/mDNS 不同；显式 DNS 上游策略和普通缓存按前述独立合同处理，不能据此扩大系统解析或设备验收范围。

## 运行时与技术栈选型（已定）

- 异步运行时：`tokio`（多线程调度器）替代 tRPC Fiber Reactor。
- 控制面：`axum`/`tower-http`/`tower` 复用既有 Hyper 1，HTTP REST与主动HEAD已有分批验收；控制面周期流复用tokio-tungstenite，RSS复用memory-stats，接线及当前验收边界见周期流节。
- 日志：保留 `tracing` + `tracing-subscriber` + `tracing-appender`，后者提供 1024 条 lossy 有界队列和单一后台 writer。复用 `file-rotate =0.8.0` 的 `FileRotate<AppendCount>`，以文末所述最小 fallible fork 接入，使用 `ContentLimit::Bytes` 和 `Compression::None`，不自行实现队列、格式器、轮转或健康状态机。默认 `<运行目录>/mihomo.log`、1 MiB、两个数字备份（`.log.1`、`.log.2`）。`log` 段统一承载日志级别、路径、切分大小和备份数量，编译到 `Config.log`；兼容旧顶层同名选项，嵌套非 null 字段逐项优先。`log.log-file` 相对路径按运行目录解析，合并后路径为空/null 使用默认，路径最多 4096 字节并拒绝控制字符；`log.log-max-size` 为 64 KiB..1 MiB，`log.log-max-backups` 为 0..32，零备份由库直接处理。正常 I/O 下按字节切分，记录/UTF-8 可跨文件；同名旧数字备份在轮转时按当前数量清理，不迁移旧日文件，不协调多进程或外部 logrotate。
- 滚动库选型：`file-rotate` 为 MIT 许可、纯 Rust，依赖 `chrono`、`flate2`；禁用实际压缩，无额外运行时或后台线程。它原生支持字节切分及零备份，避免维护自定义轮转适配。`tracing-appender` 内置轮转仅按时间；`rolling-file` 零备份语义不符且自动轮转失败会继续追加；`flexi_logger` 也采用大小阈值及失败回退；`log4rs 1.4.0` 固定窗口失败分支会向 stdout 输出路径，均未采用。原版 `file-rotate` 构造器会吞文件打开错误并对部分目录操作 panic；初始接入仅做标准文件 API 预检，当前改为 vendor 内的 `try_new` 与 fallible 扫描、打开及重建目录路径，并由共享 sink 完成普通文件和备份家族预检，错误固定脱敏，详见文末完整日志重载合同。`-t` 不读写日志文件，普通日志初始化失败阻止启动。
- 日志故障边界：rotator 将运行期 I/O 错误返回既有异步 worker，worker 仍按上游能力消费失败，可能丢日志，部分写后计数不保证准确；本批不承诺故障恢复、自动停机或异常 I/O 后的严格大小上限。队列按条数有界，不宣称格式化内存或全进程内存有严格字节上限；正常退出由 guard 请求上游有限时排空，卡死存储不承诺完整排空。本批验证范围见兼容记录。
- Linux 透明入口：`socket2` + `nix` safe socket/recvmsg，与 Tokio UdpSocket/async_io 配合；`nix` 仅 Linux，`socket2` 同时用于跨平台 TCP 内核保活。理由和验收边界见 TPROXY 节。
- TLS：常规 TLS 用纯 Rust 的 `rustls`（利于 musl 交叉编译与内存安全）；VLESS Reality/uTLS 指纹在 `crates/` 下单独建包定制（对齐 cpp 的 OpenSSL `reality_hook.patch` 思路），本阶段实现的边界见上文。
- 序列化：`serde` + `serde_yaml`（注意 `serde_yaml` 上游已标记 deprecated，仍广泛使用；若维护状态恶化，切换到 `serde_yml` 等后继 crate，属受测的兼容迁移）。

## 长时间运行后的恢复与预算（2026-11-10）

- `runtime` 是 Rust 扩展配置段：`tcp-max-connections` 默认/最大 256（1..256），`udp-max-connections` 默认/最大 64（1..64），`health-check-concurrency` 默认/最大 8（1..8）。生产完整 PUT/SIGHUP 可在原范围内调整三项容量，所有对应入口和运行代共享唯一可调整预算；缩小只限制新准入，存量工作保留。TUN TCP 的 TCB/handler 及其内部固定边界另行保留，不随额度扩大。`health-check-interval` 可选 30..86400 秒，设置时覆盖自动组周期；缺省保留各组显式周期。`/configs` 公开配置额度，启动 INFO 记录预算；准确提交与退休合同见文末，不将本扩展当作 Go 原生等价。
- 自动组每条边保留单调时间戳。超过有效周期两倍加探测超时的成功记录按 Unknown 排序，新鲜 Alive 优先，已知 Dead 必须经成功探测恢复。普通代理建连或流 IO 的 30 秒内五次网络失败（连接拒绝立即）请求祖先组复测，不直接将节点判死。请求按组以一个 pending 位合并、交付间隔至少 30 秒；冷却期的子组恢复请求保留到下次交付。显式测速及内部 DNS 不回灌失败，防止探测反馈循环。控制面组视图公开 `health-stale` 和最近一次探测年龄 `last-probe-age-ms`，不暴露地址或凭据。
- 后台与控制面测速跨 Snapshot/运行代共享 `mihomo-budget::Budget`，候选编译不创建第二套额度或提前调整现役限额。调度器按组串行轮次，合并相同成员、URL 和超时的在途探测，使用现有 `lru` crate 保留最多 512 个结果、5 秒跨组共享窗口；同组后续轮次必须重新测量。每 5 秒扫描空闲过期组，先取得全局额度再启动网络超时，容量等待不污染节点健康。旧代退休停止新探测但按原期限排空已准入工作，全局停机取消并 join；无新增线程或运行时。
- UDP 成功发送不再无限延长同一通道的寿命。持续 60 秒无授权回复，在下一包前重建；不重放已发送包、不因无回复将节点判死。SOCKS 每关联四槽通道应用相同规则，保留来源核验。每监听器包缓冲预算固定 64，先取得缓冲再准入流；加大全局流额度不会同比加大回收池。四透明监听器加 64 全局流的载荷缓冲上界估算为 `(4×(64+1)+64)×65536 = 20.25 MiB`，不包括协议/TUN状态、分配器和其他资源，不是进程 RSS 上界。
- 复用 `socket2` 设置 TCP keepalive：空闲 60 秒、间隔 15 秒、支持平台四次重试；Linux 额外设置 90 秒 `TCP_USER_TIMEOUT`。保活探测正常获 ACK 的长连接可持续空闲；不设置应用层固定空闲断开时间。TUN 入站复用 smoltcp 的 60 秒保活、120 秒无有效入站响应超时；定时关闭触发既有 owner 取消和额度回收，包括存在未读数据的情况。正常 FIN/ACK、TIME-WAIT 和写半关闭保持原生命周期。内核出口保活不能单独验证已离开 Wi-Fi 的 LAN 客户端。

## 第三方依赖映射（cpp → Rust）

| mihomo-cpp third_party | 用途 | mihomo-rust crate | 状态 |
|---|---|---|---|
| trpc_cpp | Fiber Reactor 运行时 / HTTP 控制面 / 日志 | `tokio` + `axum`/`tower-http`/`hyper` + `tracing` | Tokio与Hyper HTTP/1数据面、REST/主动探测及统计WS已验子集；日志事件HTTP/WS已验限定范围，见兼容记录 |
| openssl（+reality_hook.patch） | TLS、加密、Reality/uTLS | `rustls` + `tokio-rustls` + `ring`；Reality 单独定制包 | 常规 TLS 已接入；Reality 为独立包与受限指纹，验收范围见兼容记录 |
| blake3 | 内容散列、SS2022 密钥派生 | `blake3 1.8.7` | rule-provider 内容身份及 SS2022 密钥派生已接线 |
| Linux socket/recvmsg | TPROXY、REDIR与原始目标 | `socket2 0.6.5` + `nix 0.30.1` | 既有safe API；TPROXY旧11/80项及REDIR本批私有内核对照通过，具体范围见兼容记录；LAN/veth/Nikki待验 |
| cares | 异步 DNS 解析 | `hickory-resolver` + `mihomo-dns` + `hyper`/`h2`/`rustls` | 普通 UDP/TCP、IPv4 Fake-IP/redir-host、角色、DoH/DoT、字面根引导与上游策略已接线；普通应答缓存按有界存储与代际刷新合同处理；本地GeoSite policy/fallback已接线，DoQ未实现，验证范围见兼容记录 |
| maxminddb | GeoIP MMDB | `maxminddb 0.29` + `mihomo-geodata`，隔离 vendor 解码预算补丁 | 本地 GeoIP2/sing/Meta 库及 GEOIP 规则已接线；MRS 规则资源由独立内容 crate 承接，本地GeoSite见protobuf/re2行，GeoIP.dat待实现 |
| miniz / zlib / zstd | 压缩、ZIP（provider/geo 下载） | `zstd 0.13.3`；其他压缩沿用既有 crate 或按需选型 | MRS 有界 Zstd 解码已接入；ZIP/geo 下载待实现 |
| protobuf / re2 | GeoSite protobuf 与受限 Go 正则 | `prost =0.14.3`（lock中derive0.14.6）、`regex-automata =0.4.18`、`regex-syntax =0.8.11` | 仅本地GeoSite使用；先审计AST，再显式PikeVM与单cache，无新增运行时；通用正则规则未开放 |
| picohttpparser / llhttp | HTTP 解析 | `httparse` + `hyper` | 已接入（值握手、HTTP/1 数据面与窄兼容适配） |

原则：基础工具复用稳定生态，确实需要定制再在项目内单独建包。未接入的依赖随对应模块批次引入，避免未使用的依赖。

## 模块 → crate 映射与迁移顺序

mihomo-cpp 的模块（`src/`）对应到 mihomo-rust 的 crate（`crates/`）。当前仅实现基础切片，其余为规划边界，随批次落地，不预建空壳。

| mihomo-cpp 模块 | 职责 | mihomo-rust crate | 状态 |
|---|---|---|---|
| `common` | FlowMetadata、有界缓冲、通用类型 | `mihomo-common` | ✅ 首批已实现+测试 |
| `config` | YAML schema、默认值、语义校验、快照构建 | `mihomo-config` | 🟡 子集已实现+测试 |
| `app` | 进程入口、启动/关闭编排 | `mihomo`（bin + lib） | 🟡 TCP 监听、TCP-owned SOCKS5 UDP、Linux TPROXY/REDIR TCP/UDP、TUN及统一快照/认证/选路/停机已接线，私有loopback-uid路径已验，LAN/Nikki待验 |
| `transport` | TCP/UDP relay、拨号、listener、TUN | `mihomo-transport` | 🟡 TCP 切片已实现+测试（双向中继 `copy_bidirectional` 半关闭传播+字节计数、目标感知拨号（IP 直连/域名 resolver、禁 port 0）、有界并发 accept 循环（满额即关、handler panic 隔离））；常规 TLS 与请求所有的 DoH HTTP/1、HTTP/2 已接入；SOCKS5 DIRECT/代理 UDP 在 app/core 组装；Linux TPROXY/REDIR socket边界已接线并验私有内核路径；TUN由独立crate承接，生产接管待验 |
| `transport`（TUN） | IP 包、TCP 状态机、有界收发与分片 | `mihomo-tun` | 🟡 复用 smoltcp/etherparse，app复用TCP中继、UDP FlowTable与DNS wire；私有设备MTU9000/1280基本路径通过，生产接管未验 |
| `transport`（记录 TLS） | 精确 TLS 记录、认证握手、Vision 双向 raw 交接 | `mihomo-tls` | 🟡 普通 PKI Vision 与 Reality 共用有界引擎；认证策略由 transport/Reality 配置，TLS 验证保留 rustls；未新增运行时 |
| `transport`（inbound_handshake） | mixed/HTTP/SOCKS/redir/TPROXY/TUN 入口协议握手 | `mihomo-inbound` | 🟡 SOCKS5 + SOCKS4/4a + HTTP CONNECT 服务端握手、mixed 首字节协议分类已实现+测试（认证复用 `mihomo-auth`、wire 解析复用 `mihomo-protocol`、HTTP 解析用 `httparse`，值语义增量状态机；8 KiB/64 头上限、authority 先于认证校验、407/403/200 认证状态对齐 cpp）；运行时 HTTP forward/CONNECT 由 Hyper 接管，Linux TPROXY/REDIR在app/transport直接接入原始流，无代理握手；TUN在app/mihomo-tun从包层进入，三者私有验收范围单列 |
| `outbound` | direct/reject 与代理协议 adapter、registry | `mihomo-outbound` | 🟡 注册表、普通 SOCKS5/HTTP CONNECT 异步握手与 TunnelStream 已受测；TCP 工厂、UDP 计划及 SOCKS5 BND 初始化在 core 统一装配，普通 HTTP/SOCKS5 TLS 已接入；经典 SS/SS2022、VMess、VLESS及Trojan的TCP/UDP已接线，范围见各批合同；其他加密协议待接入 |
| `protocol` | SS/SS2022/VMess/VLESS/Trojan/SOCKS 编解码 | `mihomo-protocol` | 🟡 SOCKS5 + SOCKS4/4a wire 编解码已实现+测试（三态 `Parse`、地址/请求/UDP 数据报解析、固定 262B 无分配应答/UDP 头编码、SOCKS4 CONNECT 解析 + 8B 应答编码、SOCKS5 客户端出站握手编解码（问候/RFC1929 认证请求编码、方法/认证/CONNECT 应答解析、REP 1-8 语义化 `ReplyCode`、CONNECT 请求编码）、HTTP CONNECT 客户端编解码（endpoint host 校验、authority 构造、请求头组装（默认头可大小写不敏感覆盖）、Basic 凭据、三态应答头解析（2xx 成功、受限信息响应处理见文末）））；方法协商+RFC1929 认证已在 `mihomo-inbound` 落地，经典SS/SS2022、VMess、VLESS及Trojan分别由独立crate承接 |
| `outbound`（Trojan） | SHA224请求、UDP分帧与TLS/WSS适配 | `mihomo-trojan` + core/transport | 有界编解码、TCP及显式UDP已接线；默认证书验证，RustCrypto摘要，验证与差异见文末 |
| `outbound`（SS 适配） | 经典 AEAD/SS2022 TCP、UDP、密钥与重放边界 | `mihomo-shadowsocks` | 🟡 复用成熟生态六种 method；SS2022薄framing、EIH及有界关联状态独立受测，Go CLI/库互通范围分列；插件及SS入站未接入 |
| `rules` | metadata、规则编译/匹配、sub-rules | `mihomo-rules` + core/provider 内容接口 | 🟡 基础规则、GEOIP/LAN、PROCESS-NAME、RULE-SET 已接线；资源规则保留外层身份与内部顺序，顶层GEOSITE已接线，classical provider GEOSITE/其他PROCESS规则/通用正则/sub-rules待接入 |
| `routing` | 选路、组解析、能力过滤 | `mihomo-routing` | 🟡 有界组图、手动 select、静态 url-test/fallback/load-balance 与能力过滤已接线并定向受测；proxy-provider动态成员未接入 |
| `dns` | resolver、cache、fake-ip、DoH/DoT/DoQ | `mihomo-dns` + transport 上游交换 | 🟡 普通 UDP/TCP、显式角色、IPv4 Fake-IP/filter/快照及 redir-host 已接线；DoH/DoT/字面根 bootstrap/有序 policy 与 RULE-SET 选择已接线；普通缓存采用有界存储、owned 刷新及代际隔离，本地GeoSite policy/fallback已接线，DoQ未实现，分平台证据见兼容记录 |
| `provider` | proxy/rule provider、健康检查、缓存 | `mihomo-rule-provider` 内容/注册表；core 选路；app 文件/HTTP/调度 | 🟡 file/http/inline rule-provider、MRS、初载/刷新/原子缓存发布及控制 API 已接线；proxy-provider 动态成员待实现 |
| `controller` | HTTP REST、认证/CORS、公共视图与选择 | `mihomo-api` | 🟡 REST/本地UI与规则资源库存/更新已接线；connections WS及traffic/memory周期流已验限定范围；日志HTTP/WS已验限定范围；HTTP配置重载、常规TCP/独立DNS监听和文件日志重载已接线，范围见各批合同 |
| `core` | RuntimeSnapshot、连接跟踪、重载生命周期 | `mihomo-core` | 🟡 统一规则/注册表/组图快照，DIRECT/REJECT/SOCKS5/HTTP TCP 连接、DIRECT/REJECT/SOCKS5 UDP 决策与节点隔离已接线；客户端TCP/UDP连接REST跟踪已接线，运行代发布/共享连接基础已接入；内部DNS/资源连接及完整原子重载待接入 |
| `sniff` | TCP TLS SNI、HTTP/1与HTTP/2 authority 嗅探 | `mihomo-sniff`（`rustls::server::Acceptor` + `httparse` + `hpack`） | 有界增量解析及TCP接线；H2仅明文prior-knowledge，UDP/QUIC未接入，Go与设备验收分列 |
| `geo` | GeoIP/GeoSite 加载与匹配 | `mihomo-geodata` | 🟡 有界只读 GeoIP2/sing/Meta MMDB 已接线；资源启动前加载、坏记录错误传播；本地GeoSite默认succinct子集已接线；GeoIP.dat/地理资源下载更新待实现；MRS 规则资源由 provider 承接 |
| `storage`（bbolt） | Fake-IP/selected 持久化，Go cache.db 兼容 | Fake-IP 在 `mihomo-dns`；selected 在 `mihomo-core`/app writer | 🟡 Fake-IP 原子快照前批已验；独立 selected-cache 本批重启短测通过，Go bbolt 文件兼容未实现 |
| `auth` | inbound 认证 | `mihomo-auth` | 🟡 用户名/口令 + HTTP Basic（常数时间比较）已实现+测试 |
| `health` | 主动探测执行与自动组策略 | HEAD 在 `mihomo-api::health`；调度在 app，策略在 routing | 🟡 静态自动组共享 HEAD，8项有界调度及关闭回收已定向受测；proxy-provider/lazy 未接入 |
| `profile` | 多配置 profile | `mihomo-profile` | ⬜ 规划 |
| `runtime_telemetry` | 指标/遥测 | `mihomo-telemetry` | ⬜ 规划 |

迁移顺序（对齐 cpp）：

1. 配置模型、`FlowMetadata`、运行时快照与差分测试框架。**（进行中：首个 mixed/HTTP CONNECT/SOCKS4/5 → 规则/select → DIRECT/普通 SOCKS5/HTTP 的 TCP 运行时已接线；基础模块和本地端到端测试已集中回归）**
2. OpenWrt 必需入口：mixed、redir、TPROXY、TUN，补齐 TCP/UDP 和认证。
3. 常用出站：SOCKS5、HTTP、Shadowsocks、VMess、VLESS、Trojan，并建立协议互操作测试。
4. 根据 miwifi 已下载订阅，在当前 REST/手动选择持久化/主动探测已验子集上继续补 UI/重载与Nikki集成、实际DNS/IPv6接管、DoH/DoT/策略的后续兼容范围与DoQ、proxy-provider 动态成员、自动组/规则资源的后续兼容范围与其他进程规则。TPROXY/REDIR与基本TUN已验各自私有loopback-uid路径，LAN/Nikki仍需单独验收；gRPC/H2 代理传输因实际订阅未使用而后排。
5. 在已接线的受监督 HTTP PUT/SIGHUP、常规 TCP/独立 DNS 监听及文件日志重载基础上，继续补内部连接展示、其他资源的动态切换与 Nikki 服务集成；已实现范围与设备验收分别按批次记录。
6. 长尾协议、server listener；在目标路由器执行 RSS、吞吐、延迟和长稳测试。

## 规则资源与 RULE-SET 运行时（2026-11-13）

- `mihomo-rule-provider` 只拥有内容解码、不可变匹配数据与版本注册表；`mihomo-core` 绑定外层规则、DNS/PROCESS/GEOIP 需求及下载选路，app 的 `rule_providers`/`provider_http`/`provider_store` 拥有初载、网络、文件与调度。控制面只调用 core 的公共接口，不反向进入数据面；非空 `rule-providers` 和 `RULE-SET` 已接入实际运行时。
- 支持 file/http/inline 三种来源，domain/ipcidr/classical 三种 behavior；文件和 HTTP 支持 YAML/text，MRS 仅 domain/ipcidr。inline 及外部来源的 fallback payload 都直接编译字符串条目，不按 format 解码，因此 inline classical 的 `format: mrs` 不启用 classical MRS。格式默认 YAML、HTTP interval 默认 0；未知选项、坏类型及坏条目严格拒绝，不静默缩小规则集合。proxy-provider、GEOSITE、嵌套 RULE-SET、SUB-RULE 和资源内终结 MATCH 仍不支持；空 `path-in-bundle` 为关闭，非空拒绝。
- 顶层配置使用有界 serde Visitor/Seed：最多64个 provider，名称1..256B且无控制字符；每个candidate在复制payload/header前检查本地预算，忽略外部size_hint并计入alias展开，拒绝重复字段；写入provider map前再检查合计预算。所有inline/fallback payload合计最多262144条、4MiB，每条最多4096B，单candidate临时解码也遵守相同上限；HTTP headers 每来源最多64对/16KiB，配置全局最多1MiB，框架拥有的头字段拒绝。URL最多4096B、proxy最多256B、相对路径最多1024B；HTTP允许URL userinfo与Authorization，Debug/error及公共视图不暴露URL、headers或payload内容。下载 `size-limit: 0` 使用4MiB默认值，非零只能调低；非HTTP不能启用该下载限额。
- 内容层复用既有 `serde`/`serde_yaml`、`ipnet` 和规则编译器；MRS使用固定 `zstd 0.13.3`、关闭默认特性，复用成熟Zstd与现有musl C工具链，不新增运行时或解码线程。未采用存在窗口限制绕过漏洞的旧 `ruzstd`，也不以纯Rust标签替代资源边界验证。默认源内容4MiB、解压结果16MiB、编译存储16MiB、262144条、单条4096B，调用方只能调低；Zstd窗口最大8MiB，首读前设置，完整读取串接帧至EOF检查尾部/checksum。二进制长度、LOUDS连通性与padding在按声明分配前检查。
- MRS domain直接保留紧凑LOUDS bitmap/label/rank及 `.suffix` 与 `+.suffix` 的apex区别；通用trie无法直接承接该格式。匹配无堆分配、无递归，借助父边恢复通配符回溯，Unicode按rune倒序和简单小写处理。IP按family保留排序合并闭区间并二分查询；文本mapped IPv6仍为IPv6，MRS端点按Go Unmap。内容 `memory_bytes` 是保留存储额度，不含原始源字节、解压窗口、临时解析状态及allocator，不能作为RSS上界。
- 注册表复用std `RwLock<Arc<Catalog>>`，单Writer、可克隆Reader；ready/versions/PROCESS/GEOIP需求同代发布。默认当前代存储16MiB、所有保留代及候选32MiB，计入catalog/slot及Arc保守开销；最后pin释放后RAII回收，容量不足拒绝候选并保留旧版本/时间。`prepare_update` 先完成容量预占与分配，`commit` 不再分配且不可失败；`mark_ready` 仍可能失败，必须向启动方传播。
- RULE-SET保持外层规则顺序、provider名、目标及 `src`/`no-resolve` 身份，资源条目不展开成顶层规则。每次TCP/UDP选路先pin一个catalog，跨内部规则和DNS await不混代；已建链路不因内容更新迁移。classical逐条执行，只有实际到达允许解析的IP子规则才调用正常DNS角色，较早domain/port/process命中不泄漏DNS；`no-resolve`仅禁止新增解析，已知IP仍可匹配。`src`交换源/目的地址和端口，保留RuleHost，自动禁止解析。PROCESS需求随所pin版本参与平台查询；候选GEOIP先预检共享MMDB，失败不发布且不毒化后续重试。
- 纯 `-t` 编译配置及inline/fallback条目，不读取文件、缓存、MMDB或选择存储，也不下载或绑定端口。实际启动先编译inline/fallback seed，普通data-plane在全部provider就绪前返回not-ready，不能在direct/global模式绕过。app先载入所有有效file/HTTP缓存，再处理缺失或失效的HTTP来源；只有明确配置且可编译、资源可用的fallback才可接替失败来源。MMDB需求按最终有效内容预检，有效文件/缓存/下载替换掉的旧fallback不触发多余加载。
- 冷下载使用私有bootstrap入口：可见显式seed，缺失集合仅在该入口暂作不命中，地址解析走独立proxy bootstrap resolver，避免普通DNS respect-rules与未ready集合循环。显式下载proxy沿已恢复的selector选路，无proxy时遵循bootstrap规则/模式；拒绝、未知或不可用路径不回退DIRECT。保存的selector在下载前只恢复，选择存储的写权限/提交阶段仍待必需监听准备成功后执行；初载成功的资源缓存可能在后续监听失败前已落盘，但调度器只在 `serve` 启动。
- HTTP下载复用既有Hyper HTTP/1、Tokio隧道与rustls信任，不引入reqwest、连接池或游离connection driver。按请求拥有连接，20秒总期限、最多10次redirect；响应头/累计trailers限16KiB/64字段，body逐块受来源限额约束，生成请求头另有32KiB/72字段余量。HTTPS验证证书和主机身份，HTTP跳HTTPS时惰性初始化同一信任资源；跨origin重定向剥离Authorization/Cookie/Proxy-Authorization及userinfo，显式Authorization优先URL BasicAuth。条件更新只有实际发送已保存ETag时接受304，并以BLAKE3核对当前cache仍等于已发布内容；validator和body hash仅在成功发布后更新。
- 文件与缓存路径从运行目录解析，HTTP默认 `rules/<raw URL的32个十六进制字符小写MD5>` 对齐Go，MD5只作兼容文件名；已发布body身份使用固定 `blake3 1.8.7`。file只读，HTTP可用自定义相对cache路径；写入不得覆盖另一可写来源、配置/选择/Fake-IP/GeoIP资源或当前日志。复用 `nix 0.30.1` 的安全openat/mkdirat/fstatat/renameat/unlinkat接口：持有目录fd逐层拒绝parent symlink、`..`和绝对路径，leaf以O_NOFOLLOW/O_NONBLOCK打开并仅接受regular file，避免FIFO等待和leaf替换逃逸。root先canonicalize；不宣称抵御能任意移动运行目录的本地管理员。
- 文件读取用8192B工作块及显式容量增长，最多保留来源限额加1字节，不按文件声明长度预分配；内容及modified/len/dev/inode/ctime/ctime_nsec取自同一opened fd，读前后变化即拒绝。HTTP cache在同目录创建唯一0600临时文件，write_all、sync_all、取metadata后rename；rename是最后可失败步骤，之后使用预取stamp并立即执行预留的catalog commit。同一个blocking所有者持有Writer与候选，调用者取消不能把改名和发布拆开；失败保留旧cache/catalog/updatedAt。返回write stamp的ctime可能早于rename，file watcher使用read/inspect的稳定stamp。元数据轮询不能检测同inode/长度且全部时间戳碰撞的覆写；ctime补充mtime仅在底层时间戳推进后有效，写方可原子替换文件或手动PUT强制重读。此合同是进程内原子替换，不承诺断电后的目录项持久性。
- 一个scheduler串行拥有所有来源的blocking解析/文件提交及网络更新，manual请求通道和待应答者各最多32项，同一来源在途请求合并，完成窗口为 `[start, finish)`。每轮最多取32项，provider轮转选择，循环顶部按1秒检查file stamp和HTTP到期，持续manual负载不能饿死轮询；1秒是检查周期，不是慢HTTP或文件IO期间的发布SLA。HTTP interval为0关闭定时下载，非零按成功缓存mtime计算初次到期，后续从整轮完成后计时。坏file记录observed stamp，仅源stamp改变或手动请求时重试；外部MMDB后补齐时需PUT或重新改动源文件。
- 正常停机先拒绝/结束调度，取消在途网络下载，等待已开始的blocking解析、cache改名和发布完成，再由runtime继续排空DNS及共享resolver；不以task abort割裂提交。慢文件系统可能延长该排空过程，合成本地快IO的停机期限不能外推成所有部署的硬SLA。普通更新错误只在统一owner边界按失败周期记录一次provider索引与错误kind，成功后允许下一失败周期记录，不输出URL、路径或资源原文。
- `/providers/rules` 返回真实库存、behavior/format/vehicle/count/updatedAt，`/rules`仅展示外层RULE-SET身份；不返回inline payload、URL或headers。`PUT /providers/rules/:name`等待owner结果，成功204、未知404，其余不可用/容量/更新失败503；core等待最多30秒，handler采用独立于普通5秒请求的31秒更新期限。调用者超时/断开不撤销已入队或已开始的提交，503/408不等价于资源未更新，应再查库存时间确认；下载、解析、预检或缓存写入自身失败才保留旧发布状态。proxy-provider查询仍为空，有效未支持配置继续拒绝。
- 保留的Go差异包括：Rust坏条目整份拒绝，失败不覆盖cache或推进时间；固定Go可能跳过条目并接受缩小后的集合。Rust保留完整wildcard回溯，固定Go压缩DomainSet在精确前缀恰好耗尽时可能丢失候选。Rust配置/headers/资源/版本保留均有固定预算，未知和重复字段更严格，file/cache路径拒绝symlink；公共库存不返回Go的inline payload。具体差分、sanitizer、musl和设备验收证据统一记录于COMPATIBILITY.md，不由实现合同推导验证结论。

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

## 活跃选择继承与缓存激活事务（2026-11-13）

- `SelectedHandoff` 在共享资源写栅栏内取得最后一份手动选择，短暂拒绝选择变更，磁盘 IO 期间不持选择状态锁。候选准备先继承现役尚未落盘的选择供 provider 下载选路；最终提交再次同步，保留准备期间的 PUT。按组名和直接成员名继承，不继承旧 RouteId；新图缺少成员时使用新图默认值，仍保留旧期望名称供以后恢复。关闭存储不读取新缓存；从开启切到关闭时仍保存旧代尚未落盘的选择。
- `RuntimeGenerations::try_commit_with` 在激活前复查前驱、候选身份和退休容量。缓存回调成功后只执行内存发布与选择交接；失败不消耗候选或发布权限，并恢复旧代选择写入。回调必须自行恢复所有改动；恢复失败用 `RecoveryRequired` 阻断共享栅栏后的持久写入与发布，保留旧快照和已建连接供诊断，不通过忽略错误继续覆盖磁盘。
- app 的 `GenerationResources::start` 支持内部提交请求：同一个 owned blocking job 在 Core 回调内准备、激活 staged provider 文件及最终 selected-cache，更新候选 owner 状态后发布快照，再清理备份并启动后台任务。普通启动沿用相同激活边界；没有需要替换的文件时不要求目录可写。清理已提交备份失败只报告待清理，不撤销已成功的运行代。
- 文件事务复用 `std::fs`、既有 `nix` 和 `blake3`：最多64个 provider、每个最多4MiB，加一份最多512KiB的选择缓存；每次流式核验使用固定缓冲，不把全部源复制进内存。先校验全部源，再在目标目录写独占临时文件；通过目录 fd 和 no-follow 检查目标，拒绝别名、符号链接和非普通文件。原目标 inode 重命名为备份，后续失败按逆序恢复；原先不存在的目标及本事务建立的空父目录一并清理。回滚保留原 inode、内容、权限与 mtime，rename 会改变 ctime。
- 激活日志和备份仅供失败诊断及人工恢复，不是已实现的崩溃后自动恢复协调器，也不宣称多文件在文件系统层面原子可见。活跃 provider 的读取、解码、缓存写入和 catalog 发布均进入同一栅栏，避免读取失败事务的中间文件后迟到发布；普通数据流 pin 不等待该磁盘栅栏。磁盘准备和激活可能耗时，选择 PUT 在交接期间返回409，而不是等待 IO。
- 这些是内部 owner 和提交边界。调用方必须保留并等待 start future，不能用 abort/drop 代替排空；公开重载的受监督协调器、监听/HTTP/UDP/DNS/TUN/API/日志切换仍待接线，`PUT /configs` 保持501。内部用例不代表公开 Go 重载互通或 OpenWrt/Nikki 验收。

## 按请求与新流取得运行代（2026-11-13）

- 普通DNS监听复用原UDP/TCP sockets和共享32请求/16 TCP client预算。`DnsRuntimeSource`是无Core依赖的泛型接口，关联Lease只要求`AsRef<DnsRuntime> + Send`，无需Sync；原`Arc<DnsRuntime>`构造保留为静态适配。每条完整合法query独立pin，Lease保留至响应写入/flush结束、超时或取消，空闲DNS TCP连接不保留旧代；FORMERR/忽略报文不取得运行代。source不可用时拒绝请求，不回退系统解析或直连。
- app的`SnapshotSource`支持既有静态fixture及进程`RuntimeGenerations`。DNS Lease同时持有snapshot与raw DNS runtime：仅持后者不能保护其Weak路由dialer，也不能让旧owner准确判断业务pin是否结束。TUN DNS使用相同wire/source接口，TCP每帧、UDP每条查询独立取得Lease，原数据报slab、work/client预算与取消路径保持。
- TUN数据TCP在处理流时pin；透明/TUN UDP在dispatch新flow、启动任务前同步pin，既有flow继续持自己的snapshot。长期FlowTable和listener不再固定启动snapshot。普通TCP既有认证/路由pin合同保持；所有入口复用原连接任务、预算与背压，不增加运行时或每请求后台任务。`ProxyServer::serve`显式释放启动时的冗余snapshot引用。
- controller新增`bind_with_generations`，保留静态`bind`供既有嵌入。单次构造路由表，外层middleware每请求pin并注入request state，自定义extractor复用该pin；视图、选择、mode、provider更新和health均使用同一代。配置视图的general/runtime/log取自该代；secret、CORS、controller地址与UI继续沿用绑定时设置，对齐Go HTTP PUT并不重新Apply ExternalController的合同。
- controller TLS信任只在bind准备一次，Statistics、日志总线和8MiB输出预算跨代共享。health历史缓存最多5代，缓存只有Weak snapshot身份及有界历史/额度，真正health请求持强pin至结束。traffic/connections流只持共享registry/statistics及原输出permit，活动流不因长寿命保留旧snapshot；不为每请求创建路由表、采样任务或重读native CA。
- 上述接线只解决已绑定入口的运行代读取与业务Lease，不改变端口、TUN地址/MTU/hijack目标、实际信号量容量或日志过滤器。受监督reload请求协调器、准备/提交取消、旧后台退休和最终resolver排空、需要重绑的入口切换仍待实现，公开`PUT /configs`继续501。未来退休必须先停止旧后台并释放协调器多余pin，再用消耗式`Arc::try_unwrap`确定没有业务pin；单独观察strong_count后关闭存在Weak升级竞态，不能作为所有权屏障。

后续协调器的所有权约束：单个监督任务持当前owner、至多4个已停止后台的旧owner、容量1的请求通道和至多1个在途准备/提交。响应断开只丢回复，不丢已接纳的事务；准备阶段停止时发watch后继续等待原future，提交开始后完整等待apply/rollback并接管成功返回的新owner。成功后才停止旧后台，失败不让旧代失去后台。服务停止时先拒绝新重载并排空在途工作，再停止/join全部监听与流，最后finish当前/旧owner；共享ConnectionRegistry数量不能代替按代业务pin判定。上述是待实现约束，不是本批已有的监督保证。

## 文件日志级别接入受监督重载（2026-11-13）

本节保留仅开放文件日志级别时的历史合同；路径、大小及备份数的当前能力由下一节更新。

- 日志初始化从二进制私有模块移至 app library 的 `logging`，仍复用既有 `file-rotate`、`tracing-appender` 和唯一容量1024的有损异步worker。不引入依赖或新日志队列。main保留worker guard至服务退出，并通过 `ProxyServer::with_logging` 附上弱引用式filter control。
- 使用既有 `tracing-subscriber::reload::Layer<EnvFilter, Registry>` 作为fmt文件层的独立filter；每次替换完整保留vendor OFF指令。文件silent不影响有独立filter的LogBus或 `/logs` DEBUG订阅，也不重新过滤已入worker队列的记录。文件输出可能在修改后仍排空此前准入的旧级别记录，不宣称日志事件与Core快照同时切换。
- HTTP完整 `PUT /configs`、SIGHUP及库handle共用同一supervisor。仅有附加control时允许改变有效 `log.log-level`；`None`与`info`等价，无变化不调用control。库嵌入未附加control时仍返回 `RequiresRestart`，避免GET展示从未应用的级别。该级别批次未扩展 PATCH；当前轻量 PATCH 合同见文末。
- 级别更新进入 `GenerationResources::activate` 的同一ResourceEpoch提交回调：先apply provider/selected文件批次并mark_activated，再调用filter reload作为最后一个可失败步骤，最后由Core不可失败地发布新代。subscriber失活时先逆序回滚文件批次，再返回固定无敏感值错误；回滚失败继续沿既有RecoveryRequired路径保留journal并停止服务。纯级别、无文件批次同样执行filter更新。准备失败、资源拒绝或提交前取消均不更新filter。
- 本批保持日志解析路径、最大文件字节数及备份数的restart守卫，不并行构造第二个rotator、不借级别接线放开未验收的sink替换。日志路径族冲突保护、可失败的rotator构造及动态路径/轮转配置仍需后续独立事务设计；既有worker关闭和文件IO的上游能力限制没有因此消失。本节覆盖上述历史批次中“有效日志级别固定”的现状说明，验证范围另见COMPATIBILITY.md。

## 文件日志路径与轮转配置的受监督重载（2026-11-13）

本节更新前述批次中“日志路径/大小/备份数固定”的历史边界。附加生产 `logging::Control` 后，HTTP `PUT /configs`、SIGHUP 与库重载入口均可更新有效 `log.log-file`、`log.log-max-size`、`log.log-max-backups` 及级别，无需 HTTP force。未附加 control 的嵌入方式继续拒绝日志变更；仅有 filter control 而没有文件 sink 时，只开放级别。本节记录完整重载的 sink 合同；当前 PATCH 另支持文末所述 mode/级别轻量修改，不修改路径或轮转参数。其他监听与TUN守卫继续独立生效；连接预算的当前动态能力见文末“跨运行代动态容量与探测退休”。

- 继续复用 `tracing`、`tracing-subscriber` 的 per-layer reload filter、`tracing-appender` 与 `file-rotate 0.8.0`。唯一异步文件 worker 和容量1024的 lossy 队列不重建，不增加 worker、队列、记录封装或运行时。`logging_sink::Writer` 的 clone 共享 `Arc<Mutex<State>>`，State 持一个现役 `FileRotate<AppendCount>` 及路径/轮转设置；worker 写入与 sink 替换由同一互斥锁串行化。独立 LogBus 的 filter 和 DEBUG 订阅不受文件 silent 影响。
- 在 `crates/mihomo-log/vendor/file-rotate` 保留上游源码、原测试与 LICENSE，通过 Cargo patch 维护最小 fallible fork，不重写轮转算法。保留兼容 `new`，生产改用 `try_new`；目录/后缀扫描、打开、重新打开及运行期目录重建返回 I/O 错误，打开后确认普通文件，数字后缀递增使用 checked addition。默认 open options 添加 `O_NOFOLLOW | O_NONBLOCK`，调用者传入的 custom flags 原样保留；应用 sink 自己明确提供安全打开标志。仍使用 `ContentLimit::Bytes`、`Compression::None`，依赖原有 chrono/flate2 与 Unix libc，无额外后台任务。
- `prepare` 在 sink 锁内只预检设置并保存规范化路径，不构造第二个 rotator，不轮转或截断数据。允许 OpenWrt `/var/log` 等父目录别名，解析真实父目录及已存在 base 的实际名称；base 与全部数字备份拒绝 symlink、FIFO、目录、其他非普通文件和多硬链接。数字家族同时包含 `.N` 与 `.N.gz`，最多256项，拒绝0、usize最大值、溢出、前导零/加号以及同一数字的压缩/非压缩重复。先完整检查已有备份，再 no-follow 打开或创建 base 并复核 fd/路径 inode；后续阶段失败可能留下已预检创建的空文件或目录，但不删除、轮转或截断已有日志。
- 路径比较复用标准文件 API、目录规范化与 Unix dev/inode。仅 macOS 增加 `caseless =0.2.2`，用生态实现的规范分解、完整 case folding、再规范分解识别大小写和 Unicode 等价名称；Linux/OpenWrt 保持原始字节比较，避免把大小写不同的普通文件混为一体。macOS 对属于同一家族、但前缀字节或压缩扩展名并非库扫描器实际识别拼写的现有备份直接拒绝，防止预检成功后库漏扫别名、下一轮转才发生目标碰撞。正常由库生成的备份继续使用实际 base 前缀和小写 `.gz`。
- `log_resources` 在资源初始化前只读保护日志 base、所有未来数字备份及其文件/父目录冲突：同时检查现役实际 sink 和候选日志路径，对照旧/新 provider 文件及缓存路径、固定 config.yaml、cache.db、selected-cache、fake-ip-cache 与 GeoIP 文件。GeoIP 加载器在 Linux 也按 ASCII 忽略大小写识别其三个别名，因此该保护单独保留这些未来文件名，并流式检查运行目录中加载器实际识别的现有名称；不把 Linux 普通路径全面改为大小写无关。保护不受当前备份数量限制，不扫描日志备份目录或创建资源。库附加的实际 sink 与 Config 不一致时，`serve` 的启动检查及后续 reload 仍使用实际 bound path。
- 显式 HTTP 文件配置源也属于受保护文件：准备时同时检查旧 current 与候选的有效 source，成功发布后再更新 current 的 source；非空 payload 优先时不保留未使用的请求 path。固定运行目录 config.yaml 始终受保护。不能用日志 base、备份或父目录占用这些配置源；拒绝在预检中追加或覆盖提交文件。
- 事务继续由单一 supervisor 和 owned blocking 提交任务承接。先完成日志资源冲突检查与 sink prepare，再准备候选 DNS、provider、selected 等资源；提交持 ResourceEpoch 栅栏，先 apply provider/selected 批次并 mark_activated，随后获取 sink 锁、重新预检并构造替换 rotator。filter reload 是最后一个可失败激活步骤，成功后才不可失败地交换 sink 并由 Core 发布新代；相同规范化设置只更新 filter。日志准备、重建或 filter 失败保留旧 sink/filter，并逆序回滚已激活文件；回滚失败沿既有 RecoveryRequired 停止路径保留恢复材料。锁序为 epoch → sink → filter，锁内不递归记录 tracing 日志。
- 已入队记录按 worker 实际写入时的 sink 归属，切换前排队的记录可能写入新文件；不承诺以事件生成时刻或入队时刻划分文件，也不重新过滤已入队记录。成功回执表示新设置已安装，不等待整个日志队列排空，不表示磁盘同步完成。调小 size 不立即截断现有文件；已有内容超过新上限时，在下一次非空写入触发轮转。调小 backups 在后续实际轮转时清理，不在提交时立即删除旧备份。正常写入仍按字节切分，单条记录或 UTF-8 可跨文件。
- 保证范围是进程内受监督的准备、回滚与发布。可失败构造消除了该路径的吞错/panic，不把 worker I/O 失败升级为自动服务停机或承诺异常存储下严格大小、完整日志及有限时排空。队列按条数有界，不代表全进程格式化内存的字节上限。不协调其他进程、外部 logrotate 或可任意并发移动/替换目录的本地管理员；不提供跨文件系统原子提交、崩溃/断电恢复或 fsync 后的持久性承诺。具体主机、Go互通、sanitizer、musl 与 OpenWrt 验收仍分别记录于 COMPATIBILITY.md。

## mode 与日志级别的轻量 PATCH（2026-11-13）

生产 `PATCH /configs` 在原 mode 基础上增加 `log-level`，单个请求可同时更新二者。该入口复用已有 API 解析边界、`ConfigReloader` receipt、Tokio 容量1请求通道/单 permit/停止 gate，以及 `tracing-subscriber` 的文件 filter reload；不增加依赖、任务、日志 worker 或队列。完整 PUT/SIGHUP 的路径与轮转事务保持上节合同。

- `mihomo-config::LogLevel` 是 Debug/Info/Warning/Error/Silent 的轻量 typed enum，公开 `parse`/`as_str`；`parse` 只接受五个规范小写值，现有 Config 的可选 String 存储及 YAML 结构不变，配置校验复用该解析。HTTP 对已知 mode、log-level 的字符串值按 ASCII 小写规范化后再转换，字段名仍精确匹配。不引入任意 tracing directive 字符串。
- Rust PATCH 继续整批先校验：仅识别 `mode`、`log-level`，未知字段返回501，重复字段、非法类型/值与 trailing JSON 返回400，不部分应用有效字段。`{}` 或支持字段均为 null 时直接204 no-op；null 字段表示保持当前值，不重置默认，不将顶层 JSON null 或空 body 当作有效对象。上述严格未知/重复/trailing 策略保留与 Go 宽松解析的差异。
- 非空生产 PATCH（包括 mode-only）经同一个 supervisor 串行接纳，与完整 PUT/SIGHUP 共用单 permit；在途完整重载期间返回忙，不另外排队或并行更新旧快照。轻量分支先以 IDLE→COMMITTING CAS 与关闭竞争：关闭先赢则拒绝且不修改状态，已开始的同步提交完成后才释放 permit 与回复；复位 gate 不覆盖已经写入的停止状态。客户端断开、超时或丢 receipt 不取消已接纳操作。
- core 将原 mode `AtomicU8` 扩为同一个 packed control：mode 占低2位、日志级别占其余位。`control_state()` 单次 load 同时取得两个字段；`patch_control` 以显式 `compare_exchange_weak` 循环合并指定字段，返回是否发生变化，原 mode setter 委托该接口并保留日志级别。typed 输入使元数据发布无需再次解析，也不因并发部分更新丢失另一个字段；不使用仅新工具链可用的替代原子接口或提高 MSRV。
- supervisor 先取得当前 control；请求的有效级别变化时，先让真实文件 filter reload 成功，再以一次 packed CAS 发布 mode/级别，最后同步内存 `CurrentConfig` 中的对应字符串，供后续完整 PUT/HUP 的差异比较使用。filter 更新是此路径唯一可失败的修改；失败保留原 mode、级别及完整重载基线，不因为混合请求中的 mode 有效就提前应用。相同级别不重复 reload filter。GET `/configs` 用同一次 `control_state` load 覆盖两个公共字段，不从不可变 generation.log_config 读取已过期的级别。
- 缺少实际 `logging::Control` 时，非 null 的级别请求返回501，即使请求值与当前相同；同一混合请求的 mode 也不改变。生产服务仍允许 mode-only，已有 control 仅持 filter 而没有文件 sink 时也可修改级别。没有 reloader 的静态 API 保留 mode-only 的原地更新方式，日志级别仍返回501；reload-only trait 实现的默认 patch 也明确返回501。空/null字段 no-op 不要求日志能力或占用 supervisor 准入。
- 轻量 PATCH 不编译或发布新 generation，不初始化 provider/DNS、读写配置源、准备缓存批次或创建退休 owner；现役 generation、DNS owner 与 provider 状态保持原身份，因此四个退休槽均被 pin 也不阻止 PATCH。它不修改磁盘 YAML、日志路径、大小或备份数，不预检/打开日志文件或替换 sink；正常异步写入与轮转仍可继续，原文件输出、vendor OFF 指令、独立 LogBus 与排队日志的合同继续有效。
- packed mode/级别的元数据是一次原子发布，但真实 filter 与 core 不是跨组件的瞬时原子事务：filter 已切换而元数据尚未发布的短暂窗口内，并发观察可见旧 control，已排队记录仍按既有 worker 语义处理。成功回执确认本次 filter、control 与 CurrentConfig 均已应用，不代表日志队列排空、磁盘同步、配置持久化或任意请求观察同一全局时刻。完整重载及停机仍由原 supervisor 所有权合同承接，本PATCH入口不修改 TUN、监听或连接预算；后续完整重载的容量能力见下节，验收证据单独记录于 COMPATIBILITY.md。


## 跨运行代动态容量与探测退休（2026-11-13）

生产完整 `PUT /configs`、SIGHUP 与库重载入口可在原校验范围内调整 `runtime.tcp-max-connections`、`udp-max-connections` 和 `health-check-concurrency`，无需 HTTP force。`runtime` 是 Rust 扩展，不宣称是 Go 原生配置或资源策略的等价实现。本节更新前述批次中“容量固定”及“回复前排空全部旧后台”的历史说明；不扩大默认值或最大值，也不放开 TUN 重建、透明自环 guard 迁移、配置派生地址或其他资源边界。

- 新增独立的 `mihomo-budget` crate，复用 Tokio `Semaphore` 的 FIFO 等待和 RAII 许可，在其上只承接可调整额度；不把 Tokio 引入保持纯类型/配置职责的 common、config。每个 `Budget` 只有一个共享 semaphore，以及保存 `limit`、已准入 `active`、原生许可总数 `total` 和永久关闭位的 `Mutex`，没有新增运行时、任务、线程或队列。缩小时先回收空闲 token，未能立即回收的 `total - limit` 形成收缩欠额，随已有许可释放逐步归还；不撤销已返回的 `Permit`。
- 已分给 Tokio 等待者、但其 future 尚未 poll 到返回的原生 token，必须再在状态锁下检查当前额度才算准入。缩小后不允许这类迟到 token 绕过新上限；没有剩余额度时回收 token 后继续 FIFO 等待。`try_acquire_owned` 同样检查关闭位及当前 active/limit。增长与许可释放可能触发 waker，唤醒均在预算状态锁外完成；`close` 永久拒绝新准入并唤醒等待者，`set_limit` 不会重新打开已关闭预算。已经返回或被调度器预留的 `Permit` 都属于已准入工作，即使持有者尚未开始网络 IO，也不被缩容撤销。
- app 持有唯一 TCP 和 UDP 数据面预算。普通 HTTP/SOCKS/Mixed、redir/TPROXY 与 TUN TCP 均使用同一 TCP 预算；SOCKS UDP association、透明及 TUN UDP flow 均使用同一 UDP 预算。发布候选不会为新 listener 或新 flow 另建一套容量，旧连接/association/flow 继续持自己的许可和运行代。调小至低于现有占用时，新准入等待或按入口原策略拒绝，直到占用低于新额度；放大只增加后续可准入数量。TUN 内部额外 TCB/handler 上界、包队列、每监听器缓冲池、DNS work/client 及 API 输出等独立限制保持原值。
- `RuntimeGenerations::Shared` 持有唯一健康探测预算，初代、候选及所有退休 snapshot 共享同一个 `Arc<Budget>`。API 单节点/组测速、`HealthProbe` 与自动组调度全部通过它准入；每代健康历史及 API 组请求的额外门禁仍按原合同保留。候选编译仅携带目标配置，不改变当前额度；独立创建的 `RuntimeSnapshot` 自建预算，不意外跨独立服务共享状态。自动组仍先取得许可再开始原网络期限，容量等待不标记节点失败，不把一次探测重放为重试。
- 数据面预算由 `capacity::Control`（数据预算 control）的 `apply` 安装：同一 owned blocking 激活事务先完成 provider/selected 文件批次及全部可失败日志提交，成功后才调整 TCP/UDP 额度。Core 在 `try_commit_with` 的激活回调成功后，于同一 ResourceEpoch 写栅栏内调整健康额度，再发布候选；健康 `set_limit` 在取得 published 锁之前执行，避免增长时同步唤醒者调用 `pin` 重入该锁。配置校验、准备、stale、退休容量或激活失败不改变实际额度；没有增加额度变化后仍可能正常失败的步骤。合同只覆盖既有 Tokio 任务唤醒，不扩展为任意自定义 waker 重入同一 epoch 写栅栏的保证。
- 各预算、配置元数据、日志 filter 和快照发布是有序安装，不是跨组件的瞬时原子操作。ACK 前的旧 pin 可短暂看到新的共享额度，TCP/UDP 与健康额度也不是同一条原子指令更新；成功回执确认本次有效额度和配置视图均已安装。缩容不取消存量工作或强行腾位，也不承诺 ACK 时所有占用已经降到新限额；原连接期限、背压、空闲回收及半关闭继续生效。
- `RunningGenerationResources` 分别持退休与全局停止两个 watch bool，并记录旧健康任务的 JoinSet ID 和一次性退休 ACK。退休先停止 provider/selected/DNS persistence 等周期工作，等待已开始的文件提交结束；健康调度器先停止新调度、丢弃预算等待 future 与未使用的预留许可，再发送准入已停的 oneshot ACK。owner 只等待这些屏障，不等待已入网健康探测结束，因此原网络期限不会被退休重置或延长。已知调度失败不发送成功 ACK，owner 会 join 并传播原错误。
- 已准入健康 tasks 留在旧 owner 的 JoinSet 中继续完成原探测并更新旧代结果，不启动下一轮。supervisor 的退休列表和 reaper 保持拥有并收割这些任务，不以收到退休 ACK 代替任务完成。全局停止则同时通知所有当前/退休 owner，取消并 join 尚在途的探测和其他后台；观察者丢回执不取消已接纳重载。旧 resolver 只有在后台全部结束、该代不再 current，且消耗式 `Arc::try_unwrap` 确认无业务 pin 后才关闭，不因容量变化或退休 ACK 提前销毁。

本节只陈述实现合同，主机门禁、sanitizer、Go 差分、ARM64 构建与设备运行证据仍分别记录于 COMPATIBILITY.md；不能据此宣称设备接管、负载长稳或整体迁移完成。


## TCP 嗅探策略、增量解析与字节重放（2026-11-13）

本批将可选 `sniffer` 接到 SOCKS4/5 TCP、HTTP CONNECT 隧道以及透明/TUN TCP 的共同选路前阶段。仅支持 HTTP/1 authority 与 TLS ClientHello SNI；普通 HTTP forward 继续由现有 HTTP 解析路径处理，不把外层代理请求当作隧道载荷再次嗅探。UDP/QUIC、HTTP/2 与跨连接嗅探失败缓存不在本批实现范围，不能由字段可解析或当前入口接线推导完整 Go 嗅探等价、真实代理或设备接管通过。

- `mihomo-sniff` 继续作为无 socket、计时器和运行时依赖的独立解析 crate。HTTP 复用既有 `httparse`，TLS 改用已有 `rustls::server::Acceptor` 接受增量 ClientHello；不另造 TLS 状态机，不加载系统 CA、建立 TLS 会话、解密应用流量或发送 AcceptedAlert。`Inspector` 仅返回 Found/NeedMore/Miss，调用方保留单调增长的原始字节；多个 TLS record、TCP 分片及不完整输入由增量状态承接，确定不匹配的候选及时释放。该选型要求完整且结构合法的 ClientHello，包括 signature_algorithms；Go 的早期 SNI 前缀解析可能更早成功，两者的接受边界不视作完全相同。
- HTTP 检查最多8192B请求头、64个字段，并只扫描新前缀加分隔符重叠，避免每个单字节都重新扫描完整头。authority 优先取合法 absolute-form URI 或 CONNECT 目标，否则使用首个 Host 字段，处理可选端口及规范化域名；这沿用参考嗅探器的取值顺序，不把它当作代理转发层的重复 Host/authority 一致性校验。解析出的域名使用有界 ASCII 标签、小写、非 IP 的限制；不声明 HTTP/2 或任意国际化域名语法的完整覆盖。TLS 的额外握手缓冲由 rustls 管理，不能把应用前缀上限当作此路径全部内存上限。
- `Config.sniffer` 默认禁用；`override-destination`、`parse-pure-ip`、`force-dns-mapping` 默认 true。支持 `sniff: {HTTP/TLS: {ports, override-destination}}`；协议名按 ASCII 忽略大小写，端口可为 u16 数字、数字字符串或闭区间，包含0的范围合法，但真实目的端口0仍不准入。未指定/空 ports 分别采用 HTTP80、TLS443，不隐式覆盖所有端口。非空新协议 map 优先于 deprecated `sniffing` + `port-whitelist`；两者均空不自动启用协议。启用并选择 QUIC、H2 或未知协议返回固定 Unsupported，类型、重复字段与有界解析错误仍严格拒绝。
- 配置集合不采用不可信 size_hint 预分配：协议 map最多8项、名称32B；各协议/旧白名单最多64个端口区间；domain/protocol列表及每种地址过滤最多256项，域名文本253B、标签63B，地址文本64B。自定义 Visitor 在复制字符串前检查字节数、在列表保留下一项前检查项数，不因 YAML alias 扩展绕过累计项数；错误不回显未知协议、域名或地址内容，Debug 仅给开关和数量。地址过滤复用现有 `ipnet`，接受 literal/CIDR，并与 flow 的 IPv4-mapped 规范化一致；域名策略复用 `valid_policy_domain` 语法与有限精确/标签通配/递归后缀匹配，不引入正则或第二套 DNS 库。
- `RuntimeSnapshot::sniff_plan` 先用现有本地映射恢复逻辑判断资格，再返回 Copy `SniffPlan {http: Option<bool>, tls: Option<bool>}`，每个 Some 同时表示本端口启用该协议及其有效 override。仅纯 IP+parse-pure-ip、redir-host 映射+force-dns-mapping 或 force-domain 命中才嗅探；已知 Fake-IP 映射及显式域名默认跳过。source/destination地址过滤先决定是否尝试；skip-domain只过滤新识别的 host，不阻止 force-domain 对旧 host 的嗅探，因此旧名被skip仍可识别并采用另一个合法新名。未知 Fake-IP 不允许 override=false 的协议补救，无法得到合法可替换域名时继续沿原路径拒绝。
- `mihomo::tcp_sniff::inspect` 使用同一连接 owner 和已有准入许可，不创建额外任务、线程或全局队列；应用保存最多64KiB堆上前缀。没有预读数据时等待首字节最多一秒，收到初始数据后，各协议及追加读取共用另一个一秒截止，不因分片刷新。成功、跳过、缺字节、EOF、读取错误、超时及超出解析边界均保留已消耗的字节；不因嗅探失败重连或重放业务请求。进入拨号前丢弃 Inspector，释放额外解析状态；全局停止仍由原 handler/流 owner 取消并 join，普通路由和连接期限不被改成嗅探任务的生命周期。
- SOCKS 先完成原协议应答，再将握手已有前缀交给检查；检查返回的前缀替换原前缀，不追加第二份。CONNECT 通过 Hyper Upgraded 读取，包含 Hyper 已预读的隧道字节；透明/TUN共用泛型 AsyncRead/AsyncWrite 路径。成功建连后先完整写入并 flush 捕获字节，再进入原有双向中继；嗅探未发生时继续使用原前缀。半关闭、背压、取消与 REJECT/REJECT-DROP 沿用既有 owner，避免重复发送握手过读内容或在延迟 DROP 中保留解析分配。
- `FlowMetadata.sniff_host` 独立于 `dns_host`。`routing_host()` 优先使用 sniff_host 供 DOMAIN、domain RULE-SET 及目的组策略；override=false只增加该身份，原 destination/dns_host 不变，IP规则、builtin localhost、DIRECT目标、DNS解析及代理编解码器仍按原拨号身份工作。override=true才把 destination改成识别域名并清除旧dns_host，之后通过正常规则/DNS/出站路径拨号。识别结果仍经过有效域名及skip-domain过滤，不能以 IP 字面量或非法 authority 救活未知Fake-IP。
- tracked连接的 `metadata.host` 继续描述实际拨号域名或redir-host提示；`sniffHost`单独报告识别值，成功嗅探的`dnsMode`为normal。输入复制预算及最终registry字符串费用均包含新增host，不能因额外字段绕过原保留容量。sniffer策略随候选snapshot一起编译和发布，不添加必需运行资源或监听；完整PUT/SIGHUP可更新策略，失败候选保留旧策略，已固定旧代的连接继续用原策略。具体测试、互通、产物和设备范围由 COMPATIBILITY.md 另行记录，本节不填写验收结论。


## HTTP/2 prior-knowledge 嗅探与 HPACK 边界（2026-11-13）

本节扩展上一TCP嗅探批次的HTTP/2边界。现有`sniff.HTTP`同时承接HTTP/1与明文HTTP/2，仍默认禁用，无新的H2协议名或运行资源。入口、策略、字节计数、1+1秒绝对截止、64KiB wire前缀及重放owner不变。它不运行H2 server/client，不发送SETTINGS或ACK，不实现h2c Upgrade、代理H2/gRPC传输或TLS ALPN后应用解密；TLS加密流仍只嗅探SNI。

- 优先复用`hpack =0.3.0`的公开callback decoder，新增依赖只有该包及`log 0.3.9`兼容桥（转发已有log0.4）；具体版本/校验和见Cargo.lock。既有h2的HPACK未公开，直接启动H2 driver会改变被检查流；httlib-hpack等候选也存在需外层防护的截断入口，没有足够收益。选择依据及精确源码审查保留在`target/h2-sniff-dependency-review.md`，没有以维护年份代替边界测试或不加分析地信任库。
- 外层只扫描HPACK表示边界：有界整数、name index与encoded string长度；完整表示只喂库一次，动态表索引、插入/逐出及Huffman均由库承接。整数最多5 octets匹配该库；encoded name/value各<=8192，未见足够实际字节不分配声明长度。wire size-update先校验<=4096及尚未发出字段，再调用可信setter，避免把不完整size-update送入旧库的已知unwrap路径。每连接只有一个decoder，不对每个prefix重建/重放动态表。
- 字段最多64，decoded每个name/value<=16KiB、累计name+value<=32KiB。HPACK Huffman最短码为5bit，8192B encoded的数学decoded上界13107B，库按实际输出增长Vec；不是先解码一个无界声明再发现超限。动态表最大4096B，过大entry按库规则逐出；单次name/value临时decoded、HashMap Huffman辅助表和表插入的临时存储仍是额外内存。单条未完成表示最多约16400B；输入以8192B实际片段追加，pending实际峰值可约24KiB、Vec capacity通常32KiB，不能把单条表示长度当buffer或RSS上限。Huffman逐字符串建21个length bucket/257个码项，真实路由器吞吐/CPU未在本批测量。
- HTTP分流延迟到可区分H2前言后才创建HPACK状态，普通HTTP/1沿用原解析路径。要求精确24B前言，首帧非ACK SETTINGS、stream0和正确len%6/ACK形状；任何帧默认最大16384B。首HEADERS stream非0，HEADERS可含padding/5B priority；未结束header block只接受连续同stream CONTINUATION，保留reserved stream-bit屏蔽语义。未知非header帧只按有界实际wire跳过，不用声明长度预分配，也不借此实现完整H2语义校验。
- 当前可用frame fragment中的完整字段按Go callback更新最后的精确小写`:authority`及`host`，空值清除该候选；authority优先，非法非空authority不借Host绕过。处理完当前可用的完整字段后即可识别，不能等待帧尾、padding或END_HEADERS；缺字节/坏HPACK尾之前已得到候选也可成功。Host已可用而后authority尚不完整时可先返回Host，后续读不再改结果。重复字段及实际读缓冲分段可能影响早成功时点，因此这不是HTTP/2服务端的重复头一致性或请求合法性验证。资源限制前没有域名则保留原路由和所有字节，原owner继续负责连接/取消/半关闭。
- hpack生产日志仅报告索引、长度、模式和table accounting，不包含原始field/value。仍在文件日志filter的每次级别替换上固定`hpack=off`以防按不可信流量放大；API LogBus独立应用目标白名单也不接收hpack目标。旧vendor过滤测试覆盖debug/info目标与级别变化，未放宽应用日志。

库测试覆盖增量前言/重复prefix、HPACK literal/static/Huffman/dynamic/eviction/resize、各CONTINUATION拆点及padding/priority、早成功与异常尾、帧头立即拒绝及字符串/总量/字段/wire边界。collector与三种代理入口/共享透明TUN流适配器复用原策略与重放设施。最终各层验证、失败和设备限制见COMPATIBILITY.md，不能由HPACK字段可解析推导完整HTTP/2或设备接管通过。

## DNS-over-TLS 上游（2026-11-13）

`tls://host[:port]` 复用现有 `url`、`rustls`、`tokio-rustls` 与 Hickory，不新增依赖、运行时或后台连接任务。默认端口853；配置层与传输层统一规范化域名、IPv4和IPv6身份，并验证TLS名称。允许空路径或`/`、空fragment；userinfo、query、其他路径与非空fragment明确拒绝，不忽略Go中的代理、接口或证书语义选项。配置与运行时诊断不包含上游身份或URL原文。

TLS客户端使用已有强制证书校验配置、TLS1.2/1.3、16KiB待写预算，不提供skip-verify或证书名称覆盖，不发送HTTP ALPN。域名用于SNI和SAN校验，IP使用IP SAN且不发送SNI。验证成功后才发送DNS帧。每次查询独占连接；后续直连及规则驱动的空闲复用与有限断流恢复见文末合同，不据此声称与Go性能等价。

DoT与普通TCP共用两字节长度前缀的完整消息读写：固定65535B接收缓冲、最多16个不匹配响应、Hickory记录预算、随机事务ID及调用者ID恢复。完整TCP响应的TC标志保留，缺失帧体仍失败；不把TC视为加密传输降级或另发明文查询的理由。引导、规则、拨号、TLS握手和响应读取共享原五秒绝对期限及受监督任务，取消调用者不会提前释放仍在工作的额度，关闭会排空工作并释放连接。

main、fallback、proxy、direct及各nameserver-policy沿用同一端点模型与共享TLS资源。域名端点必须显式配置独立的字面IP UDP/TCP `default-nameserver`；本批不放开加密bootstrap根。字面IP不引导。main/fallback的`respect-rules`使用原拨号接口：DOMAIN拒绝可在引导前结束，IP规则与实际连接共享一次引导结果，代理接收解析IP，TLS继续验证原域名；拨号错误不直连重试。独立角色、策略替换、缓存代际与Fake-IP保护沿用现有合同。策略编译预算计入DoT端点与host的实际保留容量。

Go参考为固定`ac017cdd`的`config/config.go::parseNameServer`、`dns/dot.go`与`component/ca/config.go`。合成库测试、CLI对照、sanitizer和设备验收分别记录在COMPATIBILITY.md；库内运行代提交测试不等于DoT专用HTTP配置重载或设备接管验收。


## Trojan TCP、UDP 与 TLS/WSS（2026-11-13）

Trojan的协议状态机独立于core/transport，`mihomo-trojan`只依赖common、protocol、Tokio和RustCrypto `sha2 =0.10.9`（关闭默认features）。摘要使用公开SHA224实现，复用既有digest0.10.7、cfg-if和cpufeatures0.2，新增外部包仅sha2；MSRV低于workspace1.88，有可移植Rust回退。已有ring0.17不提供SHA224；shoes0.3.2的Trojan实现是私有TCP handler、UDP为TODO，整包引入AWS-LC/QUIC/TUN及应用边界，不适合作为此协议依赖。没有自写哈希或另引TLS/运行时，完整审查见`target/trojan-stage-contract-review.json`。选型与边界验证分别记录，不用库名替代验收。

- 请求为56B小写hex(SHA224(原密码UTF8字节))、CRLF、command1/3、SOCKS地址、CRLF，最大320B；请求写完并flush后原样返回流，没有应答前缀。缺省/空密码按Go哈希空字节，不修剪、不按分隔符替换。密码最多4096B，编译后只保留摘要；摘要也是认证凭据，Debug和日志均不输出。
- 节点始终经过TLS1.2/1.3；`sni`默认server，默认验证证书，显式skip-cert-verify仅绕过链/名称/有效期，签名仍校验。原有TlsClient提供有界自定义ALPN：TCP默认h2/http/1.1，WS默认http/1.1，显式空列表不发ALPN。最多16项、每项1..255B、含长度前缀共2048B；每次握手浅克隆共享verifier/roots/provider，调整自己的ALPN，不修改原profiles，不建任务或会话池。16KiB待写预算和其余TLS限制保留。
- WSS复用既有WebSocketStream及受限握手/流式帧/early-data合同；HTTP Host默认sni，可由ws-opts.headers覆盖，证书身份不变。可选client-fingerprint未实现时使用普通Rustls，不改变认证验证；pin、mTLS、未知协议/路由字段、gRPC及其他未接线选项仍隔离，不宣称指纹或Trojan入站已支持。
- UDP只有显式udp:true启用。command3首头携带初始目标，后续每帧独立SOCKS地址+u16长度+CRLF+数据。Go每帧最多8192B，大报文拆成同目标的独立数据报，不重组；空报文是有效帧，EOF用None区分。Rust发送载荷上限65527B（合法IPv6 UDP及cpp边界），一次最多八帧。读缓冲8455B，写缓冲65711B，在受准入的关联内各分配一次并复用；长度不驱动预分配，没有逐包Vec增长。该约72.43KiB协议费用另加TLS、入口64KiB接收缓冲及内核费用，不是RSS上限。
- pending发送保存整个受限报文及flush状态，取消后可先排空剩余帧再接受新报文；读取保存分片进度，短output保留完整帧可重试。坏长度、ATYP、CRLF、域名source或截断EOF使通道失败，不借此解析上游指定域名。Go只消费CRLF不验证，Rust沿cpp严格拒绝；这是malformed边界差异。
- core能力表、规则/组、健康反馈、连接元数据、DNS规则拨号及UdpChannel共享Trojan叶节点；SOCKS多目标按实际叶节点复用通道，VMess式固定target不适用Trojan。四槽、授权source、Fake-IP别名、10秒建立期限和停机所有权沿现有路径；透明/TUN复用原FlowTable，不新开入口或网络接管。core先解析UDP目标为IP，所以域名UDP的初始command3头不一定逐字节等同Go保留Host的头；Go入站忽略此初始地址、实际按各帧目标转发，不能据IP目标golden推导域名头相同。

Go固定ac017cdd的transport/trojan与adapter/outbound/trojan.go为主要合同，cpp用于8192/65527及严格CRLF等边界比较。Go对udp:false节点可跳过不支持规则后落到DIRECT；Rust继续失败关闭，分别计入Go观察与Rust策略。主机合成测试、真实Go互通、sanitizer与设备范围见COMPATIBILITY.md，不能由共享流适配器测试推导Linux内核/LAN/TUN包接管、完整TLS指纹或生产长稳。


## 本地 GeoSite selector、正则预算与运行代资源（2026-11-13）

本批以 `mihomo-geodata::geosite::GeoSiteCatalog` 承接本地 Go protobuf GeoSite.dat，顶层 `GEOSITE,selector,target`、DNS `nameserver-policy`、`proxy-server-nameserver-policy`（含 direct-follow）及活动 `fallback-filter.geosite` 共用运行代拥有的不可变 `Arc`。classical provider GEOSITE 仍显式拒绝：provider 更新不能绕过运行代资源准备发布额外类别；fake-IP GeoSite filter 由下节批次接入；`mph`/其他 matcher 和 GeoIP.dat 明确拒绝，自动下载/更新和可配置 loader 未实现。`geosite-matcher` 缺省/空/`succinct`采用同一实现，类型错误脱敏，其他值返回 Unsupported。

- 选型复用 `prost =0.14.3` 的公开 protobuf 解码/未知字段跳过能力（Cargo.lock 的 `prost-derive` 为0.14.6），以及 `regex-automata =0.4.18`、`regex-syntax =0.8.11` 的AST、Unicode simple-fold表和显式PikeVM。没有新增异步运行时、后台线程、通用规则引擎或完整protobuf生成工具链；最终运行时依赖树仅Tokio1.54.1，见 `target/geosite-stage-runtime-tree.json`。借用外层wire字段边界先定位被请求类别，并在prost解码选中Domain前检查长度/属性数，避免按不可信声明长度预分配；未引用类别不保留其Domain对象。选型和固定源码审查见 `target/geosite-stage-source-review.json`，有界封装及真实互通分别验收。
- `validate_selector`只解析文本；core把顶层与活动DNS selector按原始字符串去重，总计最多64项。类别与属性各最多256B，selector最多1024B、最多16个非空属性。首个 `!` 对筛选后的集合取反，但空host始终false；多个 `@key` 为AND，只判属性key存在，布尔false/整数0/无值均不改变存在性。`@!key`是字面key，不是属性取反；空属性段按Go忽略。类别和key用Unicode EqualFold，大小写等价的重复类别采用首个匹配条目；raw selector仍是catalog查找键，不合并不同拼写的资源身份。
- 对齐固定Go默认succinct的四种Domain类型：Plain做原串子串、Regex对原串执行正则，默认均大小写敏感；Full与Domain采用Go式单标量小写，不做多字符展开或IDNA转换。Domain相当于 `+.`，包含apex与标签边界子域；Full沿Go默认succinct DomainSet处理前导点、整标签通配及递归后缀。各入口原本的域名规范化在matcher之前：本批HTTP authority和SOCKS UDP补齐尾点处理，SOCKS TCP沿既有规范化；不把matcher的原串语义误写成所有入口保留大小写/尾点。
- Regex先解析和审计AST再编译，限定Go公共子集；支持已审计的字面量、类/范围、分组、分支、重复、锚点及 `i/m/s/U` 标志，Perl `\d/\s/\w`及反类显式改写为Go ASCII定义，word boundary采用ASCII。Unicode properties、Rust类集合运算/额外标志/边界、octal/quoted等未支持转义与其他越界语法明确拒绝，不把Rust regex接受视作Go兼容。源pattern最多4096B，AST嵌套64、编译嵌套128，重复展开乘积最多1000；不提供回溯引擎。PikeVM不捕获、无DFA或按线程cache池，每条regex仅一个 `Mutex<Cache>`，共享查询串行使用该cache；NFA最多256KiB，按状态和epsilon边估算的cache最多64KiB，另计16KiB辅助预算，单条固定计336KiB。限额检查先于cache创建，不宣称并发无锁或设备CPU性能等价。
- 源文件/读取Vec最多64MiB，catalog保留预算32MiB、累计保留字符串8MiB、编译记录加入最多262144次（不同selector共享源记录仍分别计费）、总regex64条、每selector Plain1024条。Domain wire记录最多8192B、文本4096B、属性16项、属性wire1024B。预算计String/Vec容量、B-tree和matcher/regex辅助保留，不等于进程RSS；启动期间源文件、临时prost/AST/NFA编译及分配器开销另计。Full/suffix排序去重后查询不分配规范化host；simple-lower比较按迭代器推进。未请求类别仍需遍历外层protobuf framing，因此不能把只编译引用集合称为完全跳过源文件校验。
- 正常资源准备在DNS/监听之前扫描运行目录，最多4096个目录项；`GeoSite.dat`别名ASCII忽略大小写，多个按实际文件名词典序选择。不创建/下载文件，无selector时连目录也不读取；缺文件/类别、坏protobuf framing、选中类别的未知Domain类型、越界或不支持正则使准备失败，候选不发布也不污染现役catalog。完整PUT/SIGHUP重建所需catalog，旧流固定旧代；没有独立地理资源定时更新。日志与可写provider缓存路径保护包含GeoSite文件及大小写别名，防止覆盖必需资源。
- DNS配置与 `DnsRuntime::validate`只校验活动语法/上界，`-t`不打开数据库；disabled DNS及空fallback不加入各自selector，既有解码资源预算仍生效。`CompiledPolicy::new`可无GeoSite资源纯编译，实际查询遇到缺catalog返回错误；运行时用 `new_with_geosite` 对每项预检catalog成员，不把缺资源当nonmatch。GeoSite与RULE-SET各自切开普通domain trie块，保持classifier交错顺序及每块内部域名优先级；`geosite:`后逗号为OR，空endpoint组继续后续块。fallback GeoSite/domain命中直接选备上游，不进入应答IP过滤；显式proxy/direct隔离、direct-follow和缓存语义沿原合同。顶层GeoSite按 `routing_host`匹配，不触发DNS；DIRECT为实际拨号创建resolver对象不代表发生DNS请求，零DNS结论由本地请求计数验证。

本节陈述实现合同；主机门禁、原生Go对照、未归因Python失败、sanitizer、交叉构建与设备范围分别见COMPATIBILITY.md。资源语法受限不表示完整Go正则、全量真实GeoSite库或OpenWrt运行验收通过。


## Fake-IP GeoSite 过滤与运行代边界（2026-11-13）

复用现有 `GeoSiteCatalog`、Hickory DNS 应答及 core 运行代资源准备，没有新增 crate、下载器或后台更新任务。`fake-ip-filter` 的普通通配与所有 GeoSite selector 先取 OR，再统一应用 blacklist/whitelist。四种匹配类型、属性键存在和反选语义沿用已有 catalog；Plain/Regex 接收移除根尾点后的原始 DNS presentation host，不额外转小写。

- 配置与运行时共用纯 `fake_ip_geosite_payload` 分类：前缀 ASCII 忽略大小写，取 `geosite:` 后第一段冒号分隔 payload，再按逗号 OR。额外冒号后的文本按固定 Go `parseDomain` 行为忽略；这与 nameserver-policy 的完整 payload 解析不同。
- 保留每条完整源文本253B、最多1024条，classifier 和通配前缀均计入长度。仅 `dns.enable && enhanced-mode: fake-ip` 收集 GeoSite 引用，raw 去重后与顶层规则、policy、活动 fallback 合计最多64项。normal/redir-host 不要求 catalog 或资源目录；启用 DNS 时仍校验 malformed filter 语法，这一严格边界不宣称完全复刻 Go 的 inactive 配置容忍度。disabled DNS 沿既有惰性合同。
- `DnsRuntime::validate` 只验证语法，不要求 catalog；实际 filter 构造在 Fake-IP pool 继承、加载或 flush 之前验证所有 selector 已编译。缺 catalog、缺 selector、坏库或预算越界均传播失败，不降级为 nonmatch。catalog 和 selector 集合构造后不可变，因此查询 `matches` 的唯一缺 key 错误已在构造期排除；固定 `expect` 表达这一内部不变量，不吞掉资源错误。
- 过滤发生于 allocation 之前。新代排除一个已有 Fake-IP 的域名时，DNS 返回真实上游结果，保留原 reverse 映射供旧流与客户端缓存使用；以后重新启用合成可复用原地址。兼容重载只共享 pool 的映射和分配游标，filter/catalog/upstream response cache 仍归各运行代独立拥有。替换同名 dat 文件不改变旧代 catalog，失败候选不写出旧池的未保存映射。
- 合成路径的 A/AAAA/HTTPS/SVCB 及 TXT/PTR 既有分派、hosts 优先级和内部真实地址解析合同不变；不开放 `rule-set:`、rule filter mode、IPv6 Fake-IP、GeoSite 自动下载或 classical provider GEOSITE。验收按主机 Rust、原生 Go paired、本地 CLI、sanitizer、musl 和设备分别记录于 COMPATIBILITY.md。


## 实现质量修复（2026-11-14）

- WebSocket 延迟 Upgrade 握手由连接对象持有唯一 future；读取和写入分别登记 waker，底层使用稳定的聚合 waker。握手成功或失败后先发布终态，再取走并通知两侧等待者，不新增后台任务。已有 VMess/VLESS/Trojan 连接器通常先 flush，不能将独立包装器的并发复现外推为所有线上连接都会挂起。
- 配置诊断采用 `serde_path_to_error 0.1.20`，只输出完整 schema 路径白名单、固定原因和已有的数值位置；动态 policy/provider/header map 不向下展开，代理索引归一为 `[]`。flatten 或 Value 再解码的错误保守定位到 `config`、`log`、`runtime`；原错误没有位置时不制造位置。`ConfigError::Yaml` 的内部公开类型改为 `YamlConfigError`，保留原始 source 和可选 location，调用方若直接匹配其内部类型需适配。
- 上游路径跟踪器会复制任意 map key；为避免 YAML alias 复用放大诊断副本，在 config 下 vendoring 此小型 Serde 适配库，只对三种 key visitor 的诊断副本限制 256B，超额使用固定占位，原解码值不变。保留原版本、来源哈希、精确补丁及 LOCAL_CHANGES；不增加第二遍 YAML 解析，不把 4MiB 文档上限说成整个 YAML 内存上限。
- 重载错误只跨任务传递 typed stage、静态字段名和 `io::ErrorKind`。Supervisor 在消费失败处记录一次，包括已接纳后遇到的旧代容量/PATCH 拒绝；取消静默，receipt 与 HTTP 错误接口不变。资源准备通过 typed anyhow context 分类，不依赖错误文本猜测阶段；SIGHUP 不再重复记录已接纳请求的失败。
- `TcpAdapter` 集中提供协议 UDP 能力及已编译原生 TLS 设置查询；注册表继续与显式 `udp: true` 求交，DIRECT/REJECT 默认语义保留。声明的协议类型仍独立保留以展示隔离节点。Reality 自定义认证通道不触发原生 PKI 信任初始化，实际 TCP/UDP 协议分派保留。
- 新叶包 `mihomo-dns-endpoint` 只依赖现有 `url` 与 `rustls-pki-types 1.15.1`，统一纯 DNS 端点语法和规范化；不依赖配置、Tokio、网络或 trust store。配置与传输保留各自公开类型和固定错误适配，传输保留 Arc。TLS 名称验证复用 pki-types；HTTPS 仍保留既有的延后 TLS 名称验证行为。传输层对尾空白、空 userinfo、空原始 authority 的宽松行为收紧到配置层既有规则，不改变正常配置入口的接受范围。
- DNS 服务循环仅展开 select 分支排版，保持原始 token、分支顺序、同步 pin 时点、预算、lease/permit 生命周期和统一停机回收不变。


### 后续架构收敛建议（尚未实现）

保留现有配置→纯编译→资源准备→发布/退休的分层，不增加通用插件或任务框架。后续按实际收益评估：

1. 明确嵌入调用方必须发出 shutdown 并等待 `ProxyServer::serve`，直接丢弃 future 不承诺有序 drain；CLI 已遵守。若确需可取消的嵌入接口，再引入应用拥有的 shutdown/join handle。私有重载闸门可用少量方法集中 CAS 和 admission/receipt 顺序，保留现有提交算法。
DNS 纯编译产物的保留与绑定已在下文实现；公开入口继续独立严格校验，不为去重引入绕过校验的公共 API 或通用 pipeline。

节点隔离已有固定报告；安全降级的 effective 摘要可作为更低优先级改进。它应仅含静态原因、索引与计数，不输出节点身份或原始配置值，不逐节点放大日志。


## 运行代 DNS 与代理 TLS 共享（2026-11-14）

- `RuntimeSnapshot` 继续用自身的 `OnceLock<Result<TlsClient>>` 管理 TLS，需求来自已编译代理及启用 DNS 的全部上游角色。加密 DNS 将本代需求提升为 verified；仅 skip-verify 的代理保持 false，无原生 TLS 需求保持 None。禁用 DNS、普通节点和 Reality 自定义认证本身不加载原生信任。纯编译仍无证书 IO。
- `DnsRuntime::requires_tls` 复用现有上游遍历，仅查询配置定义，不校验或初始化资源；core 仅对启用 DNS 使用它。加密 DNS 接收本代客户端的廉价 clone，内部七个 ClientConfig Arc 共享；普通 DNS 不注入 TLS。独立 `DnsRuntime` 未获注入时继续按原规则创建验证型客户端，不改变其既有构造行为。
- `initialize_tls_with(FnOnce(bool) -> io::Result<TlsClient>)` 允许调用方提供本代信任源；参数为合并后的验证需求，None 不调用工厂，首次成功或失败均缓存，后续不能替换该策略。可借用调用方数据，无 Send/static 额外约束。工厂为同步可信初始化代码，不得重入同一 snapshot 的 TLS/DNS 初始化，以避免 OnceLock 重入死锁。默认 `initialize_tls` 仍使用原系统加载器。
- 准备顺序为日志路径/GeoIP/GeoSite预检、共享 TLS、DNS及持久化、resolver；每个阶段间保留取消检查，已开始的blocking IO仍等待后回收。原生信任失败统一归 `Stage::Tls`，在DNS缓存读取/写入之前返回；错误保留kind、固定文本且不输出原加载器内容。失败候选不修改前代TLS、Fake-IP池或持久化。
- DNS继续使用固定验证型DoT/DoH profile，代理的skip-verify逐节点选择，普通ALPN/WS HTTP1/Vision TLS1.3均沿用原实现。新候选的TLS OnceLock独立，不从旧代继承；同代连接访问已初始化TLS时，不重新扫描节点或DNS定义。
- 不增加依赖、配置字段、任务或线程。复用范围限core管理的代理/DNS；该批测速、API及资源下载仍保留各自信任owner；后续 verified 材料共享见下节，不由早期合同推导整个进程只初始化一次。测试计数证明同代工厂一次或零次，不等于已量测启动延迟、峰值RSS或证明此前变慢的原因。


## Fake-IP 规则资源过滤（2026-11-14）

- `rule-set:` 由config提供共享的payload与有界names collector；前缀ASCII忽略大小写，仅第一个冒号后段按逗号OR，后续冒号段忽略。provider名不trim、不lower，`@`/`!`/Unicode为字面名称。完整条目253B、最多1024条；collector在克隆前检查全部相关原文，最多保留64个不同引用。
- 纯core编译在active Fake-IP校验引用存在且为domain/classical，不读取资源文件，IPCIDR provider拒绝。normal/redir只验语法，不应用活动绑定的64引用限制、不要求catalog；disabled保持既有惰性。Go在disabled+fake-ip仍解析资源、normal/redir不验filter的差异保持分列，未借新功能改变原Rust契约。
- `DomainFilter`复用 `PolicyRuleSets`/`DnsRuleSetBackend`。构造时校验全部定义并绑定GeoSite，任何失败都先于pool/persistence IO，不能被普通域名先命中掩盖。provider内容ready在既有app准备末尾发布，不能在DNS构造时等待ready而阻断file/HTTP引导。
- 普通域名和GeoSite短路OR后，仅需要规则集结果时pin一次serving Catalog，全部names共用该版本；同步匹配后即释放，不跨Fake-IP分配或真实DNS await。pin失败向上传播，不能当nonmatch分配或泄漏真实DNS。仅A/AAAA/HTTPS/SVCB进入该fallible分支，hosts先处理，TXT/PTR等保留原上游路径。
- 继续使用Host-only、默认TCP、端口0、无解析IP的metadata，执行既有Classical规则而非仅筛DOMAIN类型；NETWORK,TCP或零端口可命中，IP-only不触发解析。不给DNS请求附上真实客户端/进程身份。未扩展Classical parser的既有支持范围。
- 规则内容和发布预算沿既有provider owner/reader，不复制数据、不加订阅或决策缓存。每次新答包重查过滤，真实DNS cache仍在其后按既有合同工作；过滤改变不主动删除旧reverse，兼容重载复用活跃pool和cursor，而filter/backend/cache按运行代隔离。
- 新工具的独立Go预跑发现store-fake-ip:false内存池重载只复制LRU，不迁移cursor；后续分配实际复用了198.18.0.4并使旧地址进入MISS（零DNS）。原完整26通过/1失败、两次单案诊断均保留。原‘Go也保cursor’共同前提已纠正：共同范围限新过滤生效及新分配前反查；Rust原非碰撞断言保留，另强制分配后旧HIT/新MISS；Go重用/MISS为单独固定观察，不计共同通过。不外推持久化true或把参考实现未改变的性质说成已修。
- paired工具必须验证独立完整Go基线的binary SHA、合同版本、全部labels、包含truth表/文件哈希及源码的oracle摘要，并核对三组Go观察；缺失/失败的Rust策略或Go观察均非零退出。设施只用合成owned端点，无新依赖或运行时后台任务。


## DNS 纯编译产物与资源绑定（2026-11-14）

- `mihomo-dns::CompiledDns` 拥有对应 DNS 定义的不可变副本、已解析上游端点、两个有序 policy、活动 Fake-IP 与 fallback 的纯匹配结构，以及 GeoSite/TLS 需求。编译不接收目录、Profile、trust store、catalog 或 backend，不创建 client、cache、pool、epoch、任务或线程。core 在纯编译阶段保留该产物，并仅验证 provider 定义；初始化与重载准备使用同一产物绑定资源，不再重建并丢弃 policy 或重新解析这些端点与过滤器。
- `DnsRuntime::from_compiled_with_resources` 不再接收第二份 raw DNS；修改原始配置不能使 plan 与绑定配置错配。policy 的 compiled blocks、filter patterns/selectors/provider names 和 fallback CIDR 通过 Arc 共享不可变存储；backend/catalog 每次绑定分别验证，动态 serving pin 仍只在查询期获取。clients、应答缓存、预算、停止状态和默认 pool 每实例独立，只有显式 inherited pool 可共享活跃映射与游标。全部活动资源绑定继续先于 hosts/pool/persistence IO。
- 独立 `from_config*` 入口自行编译后绑定，不能绕过校验。`DnsRuntime::validate` 保留既有轻量校验合同，与完整编译区分；core 对 disabled DNS 不建立计划。normal/redir 仍校验 Fake-IP 语法而不绑定其资源或活动64引用限制；disabled standalone 构造仍解析其实际使用的 main/proxy/direct/bootstrap，而不解析惰性 fallback。完整编译先应用 client 的端点数量容量限制，避免 disabled 的独立入口在失败前保留无界端点列表。
- policy 的两种公开构造仍保留 GeoSite 预绑定要求的区别；条目、原文和 retained storage 预算不放宽。无新增依赖、配置字段或协议支持。本批减少重复构造的代码路径，不宣称已测得启动延迟、峰值 RSS 或证明历史访问慢的根因。Fake-IP rule mode 继续拒绝，留给后续迁移批次。


## Fake-IP 有序 rule 过滤与有界正则（2026-11-14）

- 新模式使用独立窄语法入口，复用 `CompiledDns` 的纯编译→资源绑定→运行代所有权。支持 DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD、DOMAIN-REGEX、DOMAIN-WILDCARD、GEOSITE、RULE-SET、MATCH；首命中按 fake-ip/real-ip 决定，未命中和空列表默认合成。类型和动作按 Go simple Unicode 大小写，字段只修剪 ASCII 空格；REGEX 取末字段动作并重新拼接内部逗号，MATCH 忽略第二字段之后内容。普通规则不借用全局 routing parser，旧路由参数严格性不变。
- rule 源最多1024条、每整条4096B、合计1MiB；黑白名单既有253B/1024条和classifier语法保持。enabled normal/redir验证纯语法和正则profile而不绑定过滤资源；disabled保留Rust惰性。active Fake-IP最多64个不同provider，GeoSite按单payload并入规则/policy/fallback共用的64项预算；不存在classifier的comma OR/第二colon截断。全部条目和定义必须在pool/persistence IO前有效，前面的MATCH不能隐藏后面的坏规则或缺资源。
- Go原生探针确认普通域名/通配只lower payload、保留wire查询case，REGEX默认IgnoreCase。classical provider也存在此差异：只在新的 `pin_rule_filter` 上下文按该规则匹配，domain/MRS保留其自身case行为，旧DNS黑白名单、policy和通用routing matcher均不改变。上下文仍只有Host、TCP和零端口，无客户端、进程或IP解析；src/no-resolve在这一零值上下文不改变结果。
- 新rule入口复用transport已用于policy/fallback的 `dns_matcher_domain`：按Go的ASCII presentation保留大小写，以十进制转义非打印原始字节并去尾点。不能用Hickory的八进制to_ascii代替。该复用只改变新rule的匹配key，旧路径与既有Fake-IP池的hostname/persistence边界保留；任意binary label的Fake-IP分配不是本批共同保证，原生二进制label共同用例通过real-ip分支验证匹配语义。
- 动态RULE-SET按需pin一次serving catalog；同一查询的后续引用使用同一版本，所有bool/Err返回都先释放pin，再进入pool分配或真实DNS await。两个固定64槽的query-local bool表分别记住provider/GeoSite成员结果，消除1024条重复外部资源规则的扫描放大；它们不跨查询或资源发布保存。资源错误与正则执行越限必须传播，不当nonmatch或默认真实DNS处理。

### 正则生态与容量

- 固定Go使用regexp2 1.12.0的IgnoreCase，现有GeoSite受限RE2实现不能代替lookaround/backreference。新叶包 `mihomo-regexp` 隔离基于MIT fancy-regex 0.16.2的小fork；原始crate archive、逐源SHA、许可证与修改边界保存在vendor目录。复用已有regex-automata0.4.18/regex-syntax0.8.11，仅新增bit-set0.8.0/bit-vec0.8.0，无C依赖、DNS、Tokio或第二运行时。
- 外部Builder不足以落实项目预算：原hard-expression编译未传options，backtrack_limit仅计回溯；本地适配传递编译选项，使用不可变PikeVM NFA与每次绑定独立的显式cache，限制VM所有vector、逐指令/内部循环/字节比较扣fuel，委托调用前按实际NFA状态/边数、剩余输入与capture slots保守收费。没有运行时动态编译或线程局部cache pool。
- 纯compiled code通过Arc共享，bind不重新编译，每runtime有独立cache和复用scratch；空catalog不创建Mutex/cache/scratch。匹配只在内部Mutex期间执行，不调用外部backend、不跨await。catalog最多64正则，每源4096B、1024 AST节点、深32、16captures/16delegates，单delegate NFA64KiB、单式compiled128KiB、合计compiled4MiB；cache合计512KiB，scratch256KiB（branch2048/oldsave4096/saves1024）。单式1M weighted fuel，整次查询4M并与本地普通规则共享；这不声称计量外部provider算法或wall-clock时间。
- 模式适配限定ASCII DNS presentation≤1024B、无literal LF/CR。支持ASCII literal/class、贪婪/懒惰量词、ims局部旗标、lookahead、定宽lookbehind、atomic group、已定义的numbered或unique named backreference，含重复/断言内capture；默认case转为ASCII对，避免Rust Unicode simple-fold与Go simple-lower混同。raw非ASCII、超ASCII escape、Unicode properties、variable lookbehind、balancing/conditional、duplicate/mixed numbering及forward refs等尚不等价语法明确拒绝激活；未宣称完整regexp2。 引用准入在优化前按源顺序追踪已闭合capture，不能仅凭最终capture总数放过前向或未闭合引用；分支、量词和断言中已闭合的后向引用继续有效。
- 解析前约束包括直接数字和两种命名形式数字引用，避免上游BitSet按引用ID放大；analyzer与委托builder的真实width加乘检查溢出并返回CompileLimit，不能仅用AST节点权重代替。审查确认路径后先修复，再验证边界用例，没有运行未修复的大ID输入。上游dependency unit suite未作为workspace执行，其源码保留；实际项目测试和Go共同范围见COMPATIBILITY，主机验证不能代替OpenWrt运行、RSS或延迟验收。


## IP 后缀规则与可日用收敛（2026-11-14）

- `IP-SUFFIX` / `SRC-IP-SUFFIX` 共用固定大小的 `IpSuffix`，复用标准 `IpAddr` 解析及整数 XOR/trailing_zeros 比较同族低 N 位，不新增依赖、正则引擎、任务、IO或逐流分配。保留原地址的host bits；`/0`不匹配未知或异族地址，mapped IPv6 payload仍为IPv6，不在matcher内隐式Unmap。入口已有的源/目标规范化单独保留。
- 规则纯编译保留原payload用于API与连接身份；`IP-SUFFIX`接受src/no-resolve，来源别名只接受可选no-resolve，重复/未知参数拒绝。大小写按既有Rust规则解析；Go精确小写参数和忽略额外参数的宽松行为另列策略，不扩展旧IP-CIDR/GEOIP参数接受范围。
- 目的规则复用既有按顺序惰性DNS，来源规则不申请解析，no-resolve仍使用已有地址；classical内部顺序、外层RULE-SET的src交换及no-resolve继续复用现有owner。provider预算包含固定Rule大小和payload/target实际capacity，不以新增规则绕过发布预算。DNS host-only上下文没有源/目标IP，连/0也不命中，不为资源匹配触发DNS。
- 当前常见显式代理、DNS、静态自动组、规则资源、控制面和重载已形成主要闭环；后续优先做可日用收敛，不继续追长尾功能。先保留结构化错误与服务任务身份，再统一启动/重载资源派生，测量热点分配、DNS调度、容量占用和峰值RSS；保留现有纯编译→准备→发布/退休分层，不引入通用插件/任务框架。
- Nikki是否可直接替换仍取决于外部静态配置生成、路由/防火墙接管和当前产物设备验收。非空proxy-provider及核心TUN自动接管仍有功能缺口；LAN/IPv6/加密透明路径、容量和长稳缺证据不能靠架构重构宣称已完成。当前不部署，README改为当前能力摘要，历史逐批结果留在COMPATIBILITY。


## 服务退出身份与首错归属（2026-11-14）

- 复用Tokio JoinSet的task::Id，在监听owner和每份运行代后台owner各维护小型Id→静态ServiceKind表；数量由既有固定监听/四类后台任务限定，不增加线程、任务、依赖或每连接状态。普通TCP、TUN、controller、DNS、透明UDP/TCP，以及provider/health/selected/DNS持久化均有固定标签；本批不增加运行代编号或通用监督框架。
- 消费完成结果时，活动服务返回Ok视为unexpected-return；收到stop/retire后Ok保持正常。返回错误保留原ErrorKind/source链，panic/cancel只复制退出分类，不保留或格式化payload。公开只读runtime_failure提供静态service()/exit()；包装器Display/Debug不读取原error文本。默认Rust panic hook行为未在本批修改。
- 关闭通知、监督器等待、listener/flow排空、owner最终finish与resolver关闭顺序保留。旧代Interrupted过滤及health admission ACK继续依赖原kind。分类以消费结果时的停止状态为准，不宣称恢复完成与停止信号的精确时间顺序。
- 修复既有跨owner首错覆盖：SupervisorExit先纯转移已经观察的result，runtime在listener drain前接纳它，不能让排空时的第二个错误覆盖原后台失败；已经先观察的listener错误也不会被替换。take_result不清理资源，finish仍必须在全部serving任务退出后执行。
- helper/owner只传播错误，main在最终消费边界记录一次service/exit/kind；保留原ReloadError分支，不输出底层配置值/路径/认证文本。文件日志与桥接事件只允许精确静态service/exit值。控制面在最终事件前已排空，因此字段可被桥接不等于最终错误能通过已关闭的API连接送达。
- 本批范围为受监督任务退出。最终独立flush或启动准备错误不一定经过该包装，仍可能仅有kind或原typed stage；不宣称所有资源错误都有服务标签，也不把本批作为吞吐、RSS或长稳结论。验收与保留失败见COMPATIBILITY。

## 下一阶段架构优先级（2026-11-14）

当前常见显式代理已具备主要功能，DNS 编译诊断、常规 TCP 监听计划及下述 verified TLS 材料共享已完成；本地 DNS 成本探针、直连及规则驱动 TCP/DoT/DoH 有界空闲复用已接线；规则路径先绑定本次最终路由与连接身份。路由器使用仍以外部生成静态 `proxies`、完成透明路由/防火墙接管为前提；动态 proxy-provider、核心 TUN 自动接管及当前产物设备长稳的缺口，不由架构调整代替验收。

1. **统一启动与重载的纯监听计划（常规 TCP 已完成）。** `tcp_listeners::Plan` 为启动绑定、重载准备和兼容检查提供固定角色的地址计划，详见下节合同。TUN 派生和透明监听仍由原 owner 管理；保留纯编译→准备→发布/退休分层，不引入通用资源框架。
2. **按角色共享已准备的 TLS 信任材料（verified owner 已完成）。** core verified 代理/DNS、HTTPS 测速与资源下载使用 Snapshot 的成功缓存；控制面初代取共享材料后继续保留监听生命周期，详见下节。普通 TLS、WSS、DoH、Vision 的 profile、verify/skip-verify 和 HTTP-only 惰性合同保持；未量测启动或 RSS 改善。
3. **以 DNS 成本实测决定复用（直连及规则驱动 TCP/DoT/DoH 已接线）。** 本地探针已覆盖冷查询、缓存命中、TTL过期、失败上游与并发满载的延迟、握手数和容量占用（不测分配），按文末合同独占租借idle连接；规则驱动路径每次attempt先确定当前最终leaf。保持运行代、DNS角色、路由身份、取消和预算隔离，不能用Arc指针或DNS policy generation冒充当前实际代理选择。现有成本不能直接认定为历史访问慢的原因。

## DNS 准备错误的安全诊断边界（2026-11-14）

- `mihomo-dns` 用 `CompileDiagnostic` 承载静态字段与 `CompileReason` 固定原因码；公开 `io::Result`、原 `ErrorKind` 和接受范围保持。编译、规则集引用校验及资源绑定共用诊断，proxy policy 在已知调用点替换角色，已有 fallback 子字段不会被外层覆盖。禁用/非活动配置的惰性、资源校验先于 pool/persistence IO 的顺序保持。
- 诊断不保留原配置、正则、provider 名、backend 错误或 source 链。Display/Debug 仅输出静态 field/code，避免 anyhow 启动错误展开绕过脱敏；不按错误文案猜字段、不重新编译正则定位索引。资源绑定只有通用信息时仍归 `dns`，聚合预算不伪造具体条目。
- core 的 `CoreError::DnsCompile` 保留安全诊断，不把不支持、语法及容量错误统一伪装为 ConfigError::Unsupported；OnceLock 失败再次读取时复制 typed metadata。app 的重载监督器提取 compile/resource 的 field/code，并保留 stage/io_kind，在消费失败处记录一次；HTTP receipt 与旧运行代保留合同不变。典型日志为 `stage="compile" field="dns.fake-ip-filter" code="unsupported-regex"`，绑定失败可为 `stage="dns" field="dns.fallback-filter.geoip" code="resource-binding-failed"`。
- config 只调整既有 Validation 的角色字段；Unsupported 分类保持。加密上游缺 literal bootstrap 归 `dns.default-nameserver`，respect-rules 缺节点引导解析器归 `dns.proxy-server-nameserver`。本批不新增协议、配置开关、依赖、任务或查询热路径处理。


## 常规 TCP 监听计划与重载策略（2026-11-14）

- app 内 `tcp_listeners::Plan` 只保存 bind IP 与 Mixed/HTTP/SOCKS 三个固定槽，无资源 IO、分配或新依赖。`None`/`0` 均禁用；LAN=false 的有效地址是 IPv4 loopback，LAN=true 的 `*` 是 IPv4 wildcard，字面 IPv6 保持 family，General IPv6 只参与原 TUN 派生。完整配置仍先校验 bind-address，即使 LAN=false 或普通监听全部关闭也不接受非法输入。
- 启动纯编译在 core 配置/协议编译后构造计划，`-t` 与真实启动使用同一检查，绑定阶段接收该产物。修复旧 `-t` 接受重复常规端口的问题：任意两个常规角色指向同一非零端口时，提前返回 InvalidInput/固定文本，不先初始化 provider、TLS、DNS 或 TUN。合法但已占用的端口仍可通过纯校验，真实绑定保留 AddrInUse 与 RAII 回滚。重复检查仅限三种常规入口，不扩展到 DNS/controller/transparent。
- 重载准备按同源计划的角色槽迭代，仍按实际地址复用已有 socket；角色换位只改变新连接的 handler，既有流保持原协议。准备期间的绑定、revision/owner 检查、接纳容量、安装与排空顺序不变。常规计划的重复配置在重载策略检查归 InvalidConfig（HTTP force=true 为400）；HTTP force=false 仍保留当前监听字段后再检查，不因未应用的请求端口拒绝。其他配置/控制面 guard 的既有优先级保持。
- 兼容检查通过穷尽解构 General 明确区分常规地址、透明端口、原始 LAN/bind 策略及可重载 mode/TUN IPv6；新增 General 字段需要显式分类。即使有效地址等价或没有常规监听，无 rebind 能力时修改原始 LAN/bind 仍要求重启；任一侧透明入口启用时，常规端口、LAN/bind 与 DNS 地址仍受启动 self-targets 限制。透明 wildcard 双栈绑定、TUN 地址与 DNS 劫持派生保持原逻辑。
- 本批减少重复推导及克隆后清空 General 的比较，不承诺已测得启动延迟、RSS 或吞吐收益。主机门禁、sanitizer、原生互通与设备验收分别记录在 COMPATIBILITY.md；未扩展当前设备验收范围。


## 按角色共享 verified TLS 材料（2026-11-14）

- `mihomo-transport::VerifiedTls` 复用标准 Mutex 保存至多一份成功的 `TlsClient`，不缓存错误、不保留初始化回调。`get` 使用既有严格 native-root 加载器；`get_or_init` 允许可信调用方先准备合成/自定义材料。工厂同步执行且不得重入同一 owner；只在构造/廉价 clone 期间持锁，不跨网络 await。无全局 cache、新运行时、线程、连接池或 session resumption。七种 ClientConfig Arc 直接共享，ALPN、版本、证书验证与每次连接状态仍由既有 profile 负责。
- 每份 Snapshot 创建独立 Arc owner，owner 无 Snapshot 回引。core 的 verified 代理/DNS TLS 通过它准备，外部 HTTPS 消费者先成功准备的材料也可供 core 复用；首个成功 source 固定该 Snapshot 的 verified 信任策略，自定义注入须先于其他 HTTPS 消费者。core 原 `OnceLock<Result<TlsClient>>` 继续缓存自己的首次成功/失败；共享 owner 的可重试失败不会清除 core 已有失败。
- skip-only core client 仍独立用空根构造，不会 prime 或冒充 verified 材料，后续 HTTPS 从 verified owner 加载。HTTP-only 自动组构造本身不读取 native roots，provider HTTP-only 构造不加载 verified 材料，HTTP→HTTPS redirect 仍到实际 HTTPS hop 才取 trust；失败可由后续请求重试，成功则共享。显式空 RootCertStore 对 verified profile 是拒绝所有证书的有效策略，不替换为系统根；HTTPS 路径不增加 skip 开关。
- API HealthProbe、controller 初始 HealthState、provider Fetcher 的生产准备接线均使用 Snapshot owner。**controller 继续沿用监听生命周期的初代 TLS**：GenerationApi 的后续运行代 health state 仍 clone 已绑定 hub 的材料，不在 request_state 首次加载新代系统根。代理/DNS、自动组、provider 的新 Snapshot owner 不从旧代继承；不能宣称控制面也随运行代切换信任策略。
- 必需 TLS 失败仍沿原 core/health/provider/controller 准备边界传播，不能只记录后启动。provider 的错误在原边界脱敏，cache 本身不格式化底层失败。配置、预算、取消、资源发布/退役与路由身份不变；只共享 TLS 材料，不共享连接、DNS 应答或验证结果。工厂次数和实际合成 CA 握手验证去重与信任语义，不构成启动延迟、RSS 或历史访问慢的根因结论。


## DNS 成本探针的测量边界（2026-11-14）

- `mihomo-transport/examples/dns_cost_probe.rs` 是开发 example，使用现有生产 `DnsClient`/`DnsBudget`；仅增加 workspace 已有 `serde_json` 的 dev-dependency，没有生产依赖、配置或接口变更。单线程 Tokio、样本4..256、并发2..16且不超过样本数；每场景独立的 owned loopback origin、临时信任根和客户端，不读取系统订阅或接受外部 endpoint。JSON 文件通过 create_new 写入，已有报告不能覆盖。
- 五种传输各覆盖 uncached、warm-cache、stale-refresh、same-key-cold、distinct-burst、servfail、capacity-cancel。构造计时包含夹具绑定/证书/client准备，与 exchange 查询计时分离；query 构建不进入 exchange 计时。成功延迟用 nearest-rank p50/p95，错误按 ErrorKind 单列，WouldBlock 拒绝不进入成功分布。没有分配/RSS/公网 RTT/设备吞吐测量。
- 缓存过期按现有 stale-while-refresh 合同验收：TTL1真实等待1100ms，持有刷新响应期间持续返回旧 marker/TTL1，放行后观察新 marker；刷新就绪观察的次数和耗时单列，实际上游仅两次。冷同键并发通过 exchange 首次 poll barrier 确认全部 caller 在 held answer 放行前经过缓存查找；合并只说明真实请求减少，不表示连接复用。hold 延迟显式标记，不能解释为自然网络 RTT。
- 满载由16个不同问题占满 shared network budget，第二个独立 client 共用预算并应立即 WouldBlock；取消一个 caller 不释放 owned 网络任务，显式 shutdown 才回收全部许可。场景后排空 caller/driver，要求 origin active/open_connections 都为0、网络槽回到16。服务器峰值 active 只覆盖完整问题的等待/答包生成，不覆盖响应写回；连接另有计数。
- `origin.rs` 提供持续 DNS frame、HTTP/1 keepalive 和同连接 HTTP/2 streams，避免一问一断人为制造握手成本；独立测试证明同连接双问答。夹具上限为32连接/32请求、H2每连接16流、DNS wire4096B、HTTP头8192B；停止信号传播到持有请求并排空任务。TLS1.3临时IP SAN证书按真实验证流程使用，DoT无ALPN、DoH1只协商http/1.1、DoH2只协商h2。
- 本节记录 `73edfcc` 的复用前基线；当时 TLS 材料共享不等于连接或 session 复用。成本数据只用于决定后续有界复用的范围，不能定位历史家庭网络变慢，也不能由主机样本推导OpenWrt容量。N32/C8和N64/C8共70场景显示未缓存加密请求的握手数等于请求数，缓存命中不增加网络请求，支持继续评估有界复用；本批没有实现连接池。未来复用仍须按运行代、角色、路由身份隔离，并单独验收过期连接、取消、故障与预算回收。


## 直连 DNS TCP/DoT 的有界空闲复用（2026-11-14）

- 复用现有Tokio、rustls和Semaphore，没有新增依赖或运行时。`DnsClient::State` 私有 `StreamPool`，仅 `dialer=None` 的TCP/DoT（包括UDP截断后的TCP）使用；每次attempt仍先做上游policy选择。规则驱动dialer每问重新执行路由，不复用旧流，避免绕过mode、手动组、健康状态、provider或REJECT变化。DoH保持原单次连接路径；不能宣称全部加密DNS已池化。
- key包含实际SocketAddr和可选完整DoT端点（含原host/SNI）。每个client独立池，TLS材料在immutable State中固定；不跨role/client/运行代共享socket。命名DoT每次attempt先按原独立bootstrap流程解析并释放bootstrap额度，再按本次实际IP查池；已有连接不能绕过解析失败或固定旧IP。常规直连DoH复用相同引导地址helper，网络路径不变。
- 仍由外层16个network work许可限制完整attempt及其重建。每key最多保留1条idle，同一个DnsBudget的全部client合计最多8条idle，满时直接关闭本次归还流；idle不占network/routed/bootstrap额度，无排队等待pool许可或pipeline。容器Vec也受8个idle许可限制。DnsBudget是每代创建的资源，不宣称跨重叠运行代的进程全局8连接上限。
- idle返回后30秒主动关闭；每个使用过idle池的client惰性启动至多一个异步维护任务，不为每连接创建任务或OS线程。空池等待Notify，新增entry唤醒重算最早期限；checkout也清过期项。维护任务只持独立Shared，不回引Pool/State。put先取得worker锁，再无await地检查closed、插入entry并建立worker，取消不能留下无人维护的idle流。
- 每条流独占租借。仅完整匹配、无discard、非TC的应答显式回池；完整SERVFAIL/REFUSED仍可回池，但保持group原错误语义，不因DNS错误码重试。任务取消、部分读写、握手/证书或协议错误直接drop流，没有Drop自动回池。关闭先同锁封池并drain idle，再取消/join owned查询和维护任务，迟归流被关闭；维护JoinHandle在shutdown await期间仍保留在owner中，首次shutdown被取消后可再次join，Drop同步drain并abort。
- 仅复用旧流在未收到任何响应字节、无discard且遇EOF/reset/brokenpipe/aborted/notconnected时允许重新建立一次，fresh失败不再重试，始终受原五秒绝对期限约束。读取首个长度字节后立即置received，半个长度头也禁止重放。只接受标准DNS Query；旧流可能已收到问题但未返回应答，因此这一次恢复可能重复发送同一Query，不承诺严格exactly-once，也不重置bootstrap或路由选择。规则驱动路径没有该重试。

- 本批Release探针N32/C8、N64/C8共70场景通过：TCP/DoT无缓存顺序连接数从32/64减至1，DoT握手同样为1；异键并发只降至29/57，符合每key1 idle策略，不把顺序结果外推成并发吞吐收益。DoH仍为32/64次握手。独立Release主程序到持久Go DoT夹具的两次不同问题也从2次握手减至1，证明生产接线；延迟小样本及主机调度差异不代表OpenWrt收益，验证范围见COMPATIBILITY。


## 规则驱动 DNS TCP/DoT 的准备与复用（2026-11-14）

- `DnsDialer::prepare_tcp_target` / `prepare_tcp_hostname` 以 `Some(PreparedDnsTcp)` 显式选择复用合同；默认 `None` 继续原有不池化的连接路径，`Err` 立即终止，不能回退DIRECT或旧连接。`PreparedDnsTcp` 只含实际DNS目的SocketAddr、最终leaf身份和一个惰性、一次性connector。没有新依赖、配置字段或运行时；DoH仍不池化。
- core每个实际上游attempt通过现有规则/providers、mode、组健康和手动选择确定最终leaf一次。命名DoT先以域名匹配规则；REJECT、REJECT-DROP及reject别名在bootstrap前保留原PolicyRejection。允许后按原独立bootstrap取得本次真实IP并释放引导许可；代理codec仅接收IP，不携带dns_host重新解析。旧connect入口与prepare共用plan helper，connector只调用已选leaf，不二次选组。
- 池归immutable `DnsClient::State`独立拥有；key为实际SocketAddr、可选DoT完整端点/SNI及本client命名空间中的最终leaf RouteId。直连无route，准备型路由有route，不能混用；不跨client、角色或运行代共享socket。相同group、policy generation或Arc地址不能代替最终leaf身份，暖连接不能绕过新拒绝或新节点。
- 惰性connector临时持Snapshot；命中旧流且无需重建时，在归还流之前显式drop未使用的connector。idle只保存流、key、期限和许可，不保存Snapshot、计划或future；RuleDnsDialer仍仅持Weak。旧流允许的一次断流恢复使用本次同一Prepared计划，不能重新选择leaf或bootstrap，也不重置原五秒deadline。
- 原容量与回收合同不变：每key最多1 idle、同DnsBudget合计8 idle，network/routed/bootstrap为16/8/4；idle不占活动工作额度，30秒主动过期、每client至多一个惰性维护任务。仅完整匹配、无discard且非TC的应答回池；SERVFAIL不作传输重试，部分应答、证书/协议错误及取消仍销毁流。shutdown/drop封池、清空idle并处理迟归/维护所有权。
- 当前core68项、transport109项定向及完整门禁2425项/63 suites通过；Release与所选Go对照已在后续ELF体积批次补齐；OpenWrt运行未验收。此接线不能外推设备长稳、吞吐或家庭网络变慢的根因，历史直连批次的测量只保留其当时范围。


## Release ELF体积与构建取舍（2026-11-14）

- 仅修改Cargo Release profile：`opt-level="z"`、`lto="fat"`，保留原`codegen-units=1`、`strip=true`，显式`panic="unwind"`维持任务panic隔离。所有功能、features、Rust源码及依赖不变；不是压缩包、可执行壳或panic-abort裁剪。大小优化允许牺牲部分执行速度，fat LTO扩大跨crate优化范围并增加链接期资源需求。
- 同源码`e21e4e7`对比O3Thin、OsThin、OzThin、OsFat和OzFat，aarch64 musl实际静态ELF从14,148,152B降至8,420,072B（40.49%）；普通cross产物与实验OzFat逐字一致。仅将本批验证过的profile作为默认，不添加多套构建入口或新依赖。矩阵逐项结果及SHA见COMPATIBILITY。
- 构建树RSS每0.5秒求和采样的最高值从1488.1MiB增至2756MiB（约1.45→2.69GiB），共享页可能重复计数，不是真实物理峰值，更不是设备运行内存。各profile共用隔离target与构建脚本/文件系统缓存，耗时不能作为冷构建倍率。用户接受构建内存代价；运行开销仍单独验证。
- 主机mixed/SOCKS5→DIRECT单流ABBA共8次短测通过，普通中位吞吐局部下降3.75%；这包括Python与socket夹具成本，不是统计显著性或路由器性能结论。保留unwind与原资源预算，不以减小文件代替运行时RSS、容量或长稳验收。选定profile的Release三包1044项、成本探针70场景与所选TCP/DNS/DoT/DoH/重载Go对照通过；不部署、不重建sanitizer。


## DoH HTTP/1、HTTP/2 有界连接复用（2026-11-14）

- 扩展既有 `DnsClient::State` 私有 `StreamPool`，TCP/DoT与HTTP Session共用每key最多1条、同DnsBudget最多8条idle及30秒主动过期；活动network/routed/bootstrap额度仍为16/8/4。没有新依赖、配置或运行时。HTTP/2采用独占租借，不做同连接并发多路复用。
- HTTPS key包含实际SocketAddr、完整端点的host/SNI、authority和path，以及准备型dialer本次确定的最终leaf。每次attempt先做当前需要的选路和独立bootstrap，再借池；命名REJECT仍先于引导。prepare返回None的旧dialer保持单次连接，Err直接失败。池不跨角色、client或运行代；idle不持计划/Snapshot，未使用的connector在归池前释放。
- `doh::Session` 独占Hyper H1或h2 sender及可取出的pinned driver future。活动查询内轮询，空闲时由原池唯一惰性维护任务驱动PING、GOAWAY和EOF；每次socket、Notify或timer唤醒都先扫描driver和过期项，再等待通知或最早期限。driver完成立即移除，不重复poll已完成future，不为每连接spawn任务或线程。
- `doh_io`在每轮driver poll中限制TLS下原始读/写各16KiB、TLS上明文读8KiB，每方向最多4次底层调用，预算耗尽让出执行并唤醒。一次idle扫描内两次driver poll共用一次reset，避免在池短锁内无限消费控制流量；TLS/HTTP握手时该局部预算未启用，仍受整个attempt原五秒期限约束。仅使用安全ReadBuf接口和短暂计量锁，不持预算锁调用底层IO。
- HTTP头及trailers合计8KiB/32字段、body65535B、H2表/窗口/帧/发送缓冲及1 stream限制保持。完整HTTP响应与driver EOF同时就绪时返回完整body，但连接不能复用；完整HTTP200、body/trailers及DNS header/ID/question/非TC全部验证后才归池。完整DNS SERVFAIL可复用，group仍按原合同返回Other，不因DNS失败重试。
- 仅借出的旧Session遇固定typed传输断连标记且本次无新HTTP明文字节时，允许消费本次同一prepared connector恢复一次；不重新选leaf/bootstrap或重置deadline。HTTP解析、状态、正文、证书、部分应答及H2 RST/GOAWAY不按此恢复。HTTP错误Kind仍为InvalidData，TLS和原始连接错误保留原Kind；不凭远端错误文案判断，不保存远端source。H2控制字节也计入读增量，使恢复更保守；旧端可能已收到Query，一次恢复不保证exactly-once。
- Session交换future取消后保持不可复用，连接随owner销毁，失败或取消的连接不会通过Drop回池；公共调用者取消仍遵循原owned工作合同，后台任务可合法完成。shutdown/drop仍封池、drain idle、回收owned查询和维护任务，拒绝迟归连接。8 idle是同DnsBudget范围的预算，不是重叠运行代的进程全局上限。测试与新产物身份见COMPATIBILITY；没有OpenWrt运行、RSS或长稳结论。


## DIRECT、SOCKS5 UDP 大包与内核队列（2026-11-14）

- 补齐五处已有UDP socket的初始化：SOCKS入站的DIRECT家族socket、共用 `UdpChannel::Direct`、SOCKS5出站socket，以及Linux透明监听和未connect的回复socket。全部复用 `configure_udp_buffers` / `socket2::SockRef`，在socket交给owner前配置；失败保持原IO分类并释放局部socket，SOCKS握手的控制连接也随失败释放。没有新依赖、任务、配置或包队列，不改路由/授权和重试策略；入站endpoint与SS出口原已使用该函数。
- 该函数只在SO_SNDBUF/SO_RCVBUF小于131072B时请求增大，保留较大默认值，不修改sysctl。修复前macOS默认发送缓冲9216B使60000B数据报发生EMSGSIZE；仅自有socket请求增大后，原始IPv4 65507B、IPv6 65527B可以完整发送。内核可能调整或限制请求值，队列容量和实际内存计费依平台而异；131072B不是RSS或进程内存上限，也不意味着立即常驻分配该值。
- 常规UDP不使用IPv6扩展头或jumbogram时，原始应用载荷上限为IPv4 65507B、IPv6 65527B。SOCKS外层还要扣除目的地址封装，并受真实目标家族限制：outer4→target4为65497B、outer4→target6为65485B、outer6→target4为65507B、outer6→target6为65505B。数值目的IPv4/IPv6封装分别10/22B；域名头按实际长度另算，不将65536B堆缓冲容量当成可发送UDP wire长度。
- 大包后的小包和空包必须继续可用，来源和计数保持；超过外层wire能力的回复整包丢弃，不截短、不重放，不因单包错误放弃整个SOCKS关联。原FRAG/RSV、已发送目标表、connected上游来源核验及Fake-IP别名隔离合同保持。本批不新增SOCKS分片或超出既有codec的包大小。
- 用户态64KiB缓冲、每listener 64个packet buffer、全局UDP64/TCP256/测速8额度保持。按四个透明listener与共享64个流计算的载荷预算仍为 `(4×65+64)×65536 = 20.25MiB`，不含SOCKS/TUN/协议、分配器或内核队列。没有用本机结果推导OpenWrt RSS、峰值吞吐或容量足够。
- 当前Go固定源码的普通UDP接收缓冲为16KiB，低内存构建为8KiB，读取路径未报告截断；cpp对60000B的独立差异也已记录。Rust最大包完整性作为独立策略验收，普通大小的Go共同对照另列。FlowTable的内存回复夹具只证明共享数据路径；Linux透明两处只作静态审查和正式cross构建，不冒称已验证真实透明内核路径或设备接管。


## TCP 握手越读前缀的释放（2026-11-14）

- `TunnelStream` 继续由原连接任务拥有，复用标准Vec与Tokio读写接口，不新增依赖、池、任务或配置。HTTP CONNECT出站以4096B块读取响应头，最后一次读取可能包含最多4095B早到载荷；旧实现读完后仍保留该Vec直到整条连接关闭。仅该类已耗尽前缀的流受益，256条此类流的已消费载荷理论上接近1MiB，不是全进程或RSS估算。
- 非空前缀部分读取时，原Vec及未读字节继续保留；最后字节交付的同次poll立即释放Vec并重置偏移，随后直接返回成功，不在该poll继续读取底层以免把已交付字节混入Pending或错误。构造时长度为空但有容量的Vec也直接释放。没有新增数据复制或改变HTTP握手边界。
- `prefix()`的公开观察语义明确为：部分重放期间返回完整原前缀，耗尽后返回空slice；它仍不是“剩余字节slice”。仓库生产调用不依赖耗尽后继续观察原数据，HTTP CONNECT入口的既有early payload回归补耗尽断言；外部库调用方如需保存前缀，应在读取前自行保存。
- 零容量ReadBuf直接返回成功，不消费前缀、读取底层或触发错误回调。随后非空读取仍按原顺序读socket，首个真实IO错误仍只报告一次。写入、vectored write、flush和shutdown直通保持，写半关闭后仍能读完前缀及后续下行，正常EOF不当作故障。
- 回归直接检查部分读期间的容量保留和最终capacity归零，使用FailedIo及duplex验证调用顺序、错误与半关闭；不以RSS变化判断是否释放，因为分配器可以缓存已释放内存页。TCP256、UDP64、测速8及已有wire、TLS和relay缓冲预算不变；不承诺已量测RSS、吞吐或OpenWrt长稳改善。


## 默认容量探针与单节点测速响应预算（2026-11-14）

- 复用现有axum `MatchedPath`、有界JSON writer及Bytes owner许可；单节点delay只含数值或固定错误，成功构造、请求前预留及末端body收集统一限制4096B。旧普通1MiB预留会被8个pending测速占满，阻断连接查询，且使第9请求先遇输出预算而非健康预算；不通过扩大总池解决。组响应随成员变化，继续1MiB；规则4MiB、连接快照预留2MiB、总输出8MiB、controller连接32及健康8额度保持。
- 许可仍保留至最后Bytes clone销毁，未因handler结束或Hyper取出frame提前退回。真实router回归覆盖8个pending时查询可用、第9个精确健康容量错误及无额外origin请求、取消回收、固定错误响应所有权，以及超过4KiB的组响应；不把4KiB预算说成单请求全部内存或RSS。
- `tools/runtime_capacity_probe.py` 仅为开发工具，复用已有Candidate、SOCKS UDP、controller及连接跟踪夹具，不新增产品依赖或默认配置。TCP用调用方驱动socket、UDP共用单个echo线程；观测线程只以ps采样自有PID，样本最多2048，错误传播，不能以0补样。FD软限预检2048而不修改；固定四场景各同进程两轮，分别验证完整载荷、超额拒绝、存量可用、实际关闭及重新准入。
- 默认256/64/8不写入配置覆盖，由真实 `/configs` 读取确认。混合场景192条TCP和64条UDP关联的控制连接正好占满TCP256。每数据owner前后双向8192B，精确跟踪源/目标端口、应用字节与身份；关闭后活跃null、累计量保留，次轮重新填满证明许可可复用。健康fixture强制hold2.2秒，第9项必须为Health check capacity exhausted，不能用输出预算错误替代。
- RSS基线及释放后窗口各至少0.5秒、满载至少2.2秒，约100ms采样，记录采样起止、窗口边界、样本数与最大间隔。报告sampled_peak，不是HWM或真正峰值；8KiB传输仅证明实际IO和部分触页，不证明64KiB缓冲全驻留或最坏RSS。释放后RSS未必回落，进程分配器可保留页；本机DIRECT短测不外推加密、透明/TUN或路由器容量，结果见COMPATIBILITY。


## HTTP CONNECT 响应序列与隧道切换（2026-11-14）

- 复用 `mihomo-protocol::parse_connect_response` 和原 `mihomo-outbound::http_connect` 异步握手，接受任意2xx为成功；100..199除101外先验证状态行及字段行，再跳过等待最终响应。101继续作为拒绝终态，不将它当作CONNECT隧道或WebSocket升级。固定Go/cpp只认200且不跳过首个1xx，此处是Rust标准兼容增强，不能计作Go共同能力。
- 信息响应最多8个，所有信息头与最终头累计最多8192B；第9个或累计8193B返回固定InvalidData。先寻找完整终止符再检查不完整头的累计长度，最终头后字节不计头预算，只交给原TunnelStream重放一次。成功CONNECT的Content-Length/Transfer-Encoding只受字段行语法校验，不按其长度、分块或冲突解释隧道载荷。
- 纯解析器保持原ConnectResponse枚举：2xx为Success，其余携带status的Rejected；outbound负责识别可继续的1xx。完整头也检查8192B，状态reason拒绝除HTAB外的控制字符及DEL；1xx（除101）和2xx的字段行严格验证，最终拒绝保留原提前返回数值状态的策略。不把单头解析器当作完整响应序列或body解析器，不引入第二套HTTP栈。
- 原Vec预留8192+4096B、读取块4096B不变；读前累计未决头小于8192B，单次追加最多4096B，临时存储有界。每跳过一个信息头只drain该前缀，最多8次；没有按Content-Length分配、增加后台任务/队列或修改TCP/UDP/测速额度。最终越读前缀仍最多4095B，耗尽即释放的合同保持；容量不等于RSS。
- 不新增内部计时器：所有响应共享调用方原建立deadline，不因信息响应续期；截断EOF仍ConnectionReset，底层错误保留kind，取消销毁唯一stream owner及缓冲。成组测试使用受控分片IO和duplex，覆盖合并/分片、边界、早到数据、半关闭、EOF与取消；真实进程验收只访问合成plain HTTP节点，不外推新TLS、透明路径或设备运行结果。
- `tools/connect_response_probe.py` 复用既有Candidate/GoLoopbackBridge，backend只服务一条连接，另持有未listen的临时loopback目标socket，防止错误DIRECT回退触及其他服务。成功、拒绝、实际字节SHA/长度、EOF/reset、正常退出和binary SHA均单列。Go失败拨号在5秒ctx内可能重试，观察窗口8秒，Rust仍4秒；backend的connections=1只表示服务过一条连接，不证明核心只拨号一次，也不能把该观察当作单adapter拒绝延迟。Go扩展观察与Rust严格断言、200共同基线分列，超时不当作拒绝通过。


## REJECT-DROP 的内核错误与半关闭（2026-11-14）

- app私有 `reject_drop` 模块共用原60秒期限/取消future，并对SOCKS4/5、HTTP CONNECT与内核透明TCP的DROP socket等待明确错误。复用Tokio1.54.1 `ready(Interest::ERROR)` 和 `take_error`，不读取/丢弃应用载荷、不发送探测数据、不改变接收背压与应用流量统计；普通转发仍走原中继，不为每条正常连接新增观察任务或定时查询。
- 先检查pending SO_ERROR，再等待ERROR就绪并检查真实错误；正常FIN只关闭对端写半边，不据此推断整个连接消失。若ERROR已缓存但SO_ERROR为None，不循环poll同一ready位，也不合成WouldBlock以绕过Tokio IO契约；仅此异常分支每250ms复查SO_ERROR，外层原60秒deadline和控制/服务取消继续有效。正常路径没有该周期检查；payload、FIN和错误复查都不延长期限。
- helper按值持有唯一TcpStream，直到取消、原期限或明确错误后销毁；外层guard/运行代和TCP admission permit按原owner作用域释放。SOCKS先释放握手/嗅探buffer，CONNECT先解包Hyper并释放pre-read，随后进入相同等待；预读数据不在DROP中长期保留。普通HTTP保持Hyper原有断开管理，不新增并发reader争用其socket。
- 透明共用函数通过私有on_drop callback选择等待策略，不增加公开trait、动态分派或堆装箱。真实内核TCP入口使用错误观察；generic嵌入流没有SO_ERROR，继续等原取消/期限并显式保留stream到结束。TUN拥有的 `aborted()` 外层select保持，对RST及栈停止仍可立即取消该generic路径；不把generic EOF当RST，不因收敛等待逻辑去掉TUN独立中止通知。
- 固定Go的dropConn.ReadBuffer显式sleep60s，Close/deadline不会直接打断该sleep，源码显示其owner可能继续等待；本批早回收属于Rust资源策略增强，Go实际RST生命周期未做同项设备/进程差分。普通close若只产生FIN，仍可能保留到60秒，不能承诺所有客户端关闭都提前释放。
- 真实macOS kqueue诊断与Rust socket测试区分FIN、RST、未读数据+RST、FIN后RST；单连接runtime回归直接观察budget许可和tracker，并用新握手证明可再准入。有持续写入时取消的测试未证明内核接收窗口已饱和，不称其完成最坏背压/内存容量验收。Linux ERROR映射依Mio EPOLLERR源码及musl编译，本批不宣称实际TPROXY/REDIR内核、TUN或OpenWrt运行已重新验收。


## HTTP keepalive 的请求运行代与认证所有权（2026-11-14）

- 生产HTTP handler复用现有 `SnapshotSource::Generations`，不再持有协议开始时的RuntimeGeneration/RuntimeSnapshot直到整个TCP会话结束。普通请求完成认证与语法校验后、第一次业务await前pin一次当前snapshot；同keepalive连接后续请求可读新发布的规则/节点/组。静态嵌入与旧测试仍可传Fixed source；不为每请求重建运行时、路由表、TLS材料或资源owner。
- 请求snapshot转入既有Exchange，与driver、TrackedBody和101升级计划共持，直到对应IO完成/失败/取消；Watch仍只保guard与完成通知，不反向保Exchange。普通DROP也由同Exchange持pin，未因等待502而提前释放资源。CONNECT请求把snapshot连同flow/context移入Upgrade命令，sniff、拨号、relay、DROP都用该pin，不能在接管时重取新代。已经在传输的旧body/trailer及已建立CONNECT/101隧道不迁移。
- 认证仍在HTTP handler开始捕获初始authenticator；trusted成功后不因reload改变，也不改Rust首用户名OnceLock策略。仅在尚未认证时保存初始Arc；匿名入口立即drop输入Arc，首次认证成功先发布用户/trusted，再从共享同步Mutex<Option<Arc>>中取走认证表。Acquire快路径及锁内二次检查处理service clone，锁不跨await，未深复制凭据，也未改core对snapshot/authenticator任一存活都收费的4代边界。未认证会话仍可能合法占用旧认证代至认证/断开/头期限，不宣称所有空闲连接无条件释放旧代。
- 普通请求的失败返回、command发送失败、body丢弃和driver abort沿现有owner/JoinSet回收，pin失败返回固定502，不回退DIRECT。原HTTP头/body边界、单连接上游预算、10秒建立期限和流式上传合同保持；partial header未成请求时不捕获新业务snapshot。轻量mode/selector的既有可变控制语义保持，generation pin不是任意跨组件状态的瞬时全局快照。
- 固定Go在HandleConn开始捕获authenticator并保trusted；新HTTP上游拨号读当前全局规则，但其Transport可复用旧上游（idle最多90秒），因此不能把Go描述为每请求必重选路。Rust仍每请求新建上游；新增共同互通组用响应Connection:close并实际关闭旧上游后再发下一请求，以比较新拨号行为，不新增连接池或强制逐请求重新认证。Go逐请求用户名元数据与Rust首用户名仍是原有不同策略，未纳入本批共同保证。

## TCP 上游建立期间的下游错误与取消（2026-11-14）

- SOCKS4/5、已接管的HTTP CONNECT及内核透明TCP，在既有 `connect_tcp_tracked` future 等待期间同时观察原下游socket的明确内核错误。错误先完成就丢弃建立future及其未完成上游，沿原owner释放TCP许可和运行代；不把客户端RST转换成节点失败或人为触发建立超时。正常FIN、未读业务字节与健康空闲socket继续等待原建立结果，原10秒绝对期限不续期。
- ERROR/SO_ERROR观察从DROP模块提到既有transport TCP liveness模块，DROP与建立阶段共用一份实现。只借用原TcpStream，不读取/丢弃payload、不复制FD、不启动后台任务；正常等待没有轮询计时器。仅ERROR已缓存但SO_ERROR被其他操作消费的异常分支按原250ms间隔复查，外层期限/取消保持。当前测试覆盖macOS真实socket；Linux仍需设备运行验证，不能以musl编译替代。
- CONNECT在OnUpgrade完成后提前消费式downcast，沿用既有PrefixedStream并泛化为组合流，以Bytes无拷贝持有Hyper预读；读取顺序仍为Hyper预读、原HttpCompatIo缓存、原socket。错误观察只借到最内层socket，sniff与relay继续从完整组合流读；DROP解包前释放两层前缀与compat缓冲。空读取不触底层，前缀耗尽释放Bytes；101与普通HTTP的原监督路径保持。
- 透明TCP私有helper用一对静态回调选择DROP及建立阶段的错误策略，借助稳定AsyncFnOnce表达借用future，不增加trait对象、装箱或公开策略配置。generic TUN stream没有SO_ERROR，建立阶段的回调保持pending，仍由外层aborted/停机取消；不能把generic EOF当RST。
- 本批FIN合同是在前端协议应答及上游代理完整CONNECT请求已到达后，验证挂起建立不被合法半关闭取消。初始进程设施更早发送FIN，旧核心出现一次HTTP空CONNECT在应答前EOF，原记录保留且未关闭；这与已接管CONNECT的错误取消不同，不据修正设施的绿色结果宣称ACK前FIN已支持。没有新增HTTP上游池、调整默认容量或测量RSS收益。

## CONNECT 接管前的合法 FIN（2026-11-14）

- Hyper 1.12在同一dispatch poll中先读后写；全局 `half_close(false)` 的mid-message EOF检查会在空CONNECT的200尚未写出时返回Incomplete。提前到达的payload留在Hyper read_buf中，会暂时避开该检查。直接全局启用half_close会撤掉普通HTTP挂起上游的断开取消，本批保留原设置。
- 既有HttpCompatIo仅在完整httparse、原头/字段限额及framing校验都通过的CONNECT之后进入临时Connect状态。继续原序交付data与read错误，只把空EOF缓存到原有eof字段并返回Pending；后续不重复poll已EOF的socket，不增加任务、FD、队列、定时器或共享状态。普通Upgrade、坏framing、partial head及普通HTTP不进入该状态。
- CONNECT的OnUpgrade完成并downcast后，在sniff之前调用resume_tunnel_reads转回Opaque；顺序保持Hyper预读、compat缓存、缓存EOF。服务future、命令通道及Hyper写/flush独立推进握手，不为屏蔽EOF自唤醒或轮询。认证/authority失败沿原Connection:close响应结束，带未完成body的Incoming被丢弃后仍由Hyper一次drain或close有限回收，不扩称支持特殊CONNECT正文语义。
- 直接adapter转换单测也需模拟完整重写头后的owner接管，显式resume后再读到EOF；整段payload预期保持。真实冷态用例则在serve future构造前确认内核READ_CLOSED、SO_ERROR为空及完整wire仍可peek，再校验200、真实拨号、early字节只交付一次和FIN后的tail，避免用客户端单次shutdown推定服务端调度顺序。

## 控制面测速的有界准入与断开回收（2026-11-14）

- 保留原跨运行代共享的health网络Budget及默认/最大8；控制器增加一个最多16个等待工作的Tokio Semaphore，单节点与组成员共用。GenerationApi持有同一个Arc并传给新代HealthState，CachedHealth缓存/恢复也复用它且只弱持snapshot；不因请求恢复缓存或重载重新分配等待额度。独立构造的控制器有独立等待预算，原每代两组请求门、每组8个在途成员future、输出总8MiB及单节点4KiB/组1MiB保持。
- 准入先尝试共享Budget快路径，满时取得一个等待位并用原FIFO acquire_owned等待，不另开网络槽或后台worker。单节点最多等待min(10秒,30秒减实际网络timeout)，取得许可后才启动新的网络deadline与延时计量；30秒网络timeout不允许排队，但空闲快路径仍可使用。这样算法预算合计最多30秒，仍受原控制器31秒操作及30/35秒连接门限约束。队满、排队截止或预算关闭返回固定503，本地未入网工作不写节点失败历史。
- 组测速保留原单一总deadline；等待和入probe前都检查截止，截止边界刚拿到许可也归本地Unavailable。无成功且全部未入网返回503，有实际网络失败/超时则保留504，有成功则只返回成功成员映射。单节点显式非正timeout的既有504合同保持。取消future自然归还等待/网络许可，不重放探测、不做跨请求去重。
- GroupDelay接收Selector、URLTest、Fallback及LoadBalance，仍只测试去重后的直接成员。URLTest用同snapshot中已验证计划的配置URL，其余用请求URL；请求query仍严格校验。API历史与自动组路由健康继续独立，不增加Go的自动组强制选择重置/持久化副作用，也不宣称完整Go重选行为等价。客户端批量2秒上限不能由服务端静默放大，仍需客户端选择合适的测试方式与期限。
- 控制HTTP保留half_close(true)，允许合法写半关闭等待应答；同一个连接owner额外等待既有ERROR/SO_ERROR观察，明确RST先到就立即退出并丢弃Hyper/service future，释放等待位、已入网上游和输出许可，不继续执行升级job。正常HTTP到WebSocket升级仍由原upgrade owner接管，原绝对连接期限不重启。
- transport的SharedTcpStream让一个IO driver和错误future共享一个Arc<TcpStream>，不复制FD或重复注册reactor，不新增线程/任务。薄适配复用Tokio poll_ready、实际try_read_buf/try_write(_vectored)，仅真实WouldBlock重试；ReadBuf通过Tokio既有BufMut实现安全推进，无本地unsafe或逐读清零。TCP flush为无缓冲完成，shutdown复用既有socket2写半关闭。每个控制连接新增一个有界共享所有权分配，没有改数据面TCP流的IO类型或引入新依赖。

## 顶层 hosts 的编译与共享（2026-11-14）

- 新增纯叶包 `mihomo-hosts`，运行依赖仅复用现有 serde。Hickory Hosts 继续承接系统精确 IP 项；其接口不能表达 Go 的通配符和别名，因此自定义表采用受限逆标签 trie，而非让 transport 依赖整个 config/geodata。Config、RuntimeSnapshot、CompiledDns 与各 AddressResolver 克隆同一不可变 Arc 表，没有全局可变 hosts、每次查询的配置解析或别名结果缓存。
- 编译前限制每个字符串 253 字节、1024 个用户项、每项 64/总共4096个IP；IPv4-mapped IPv6 归一化，非法类型和规范化键冲突固定脱敏拒绝。默认 localhost 不占用户额度。逆标签节点总数限制16384，新增节点及标签分配前检查，防止深标签将小配置放大到数十MiB。每个 alias 仅查树一次得到下一索引，再用最多32跳验证 exact/wildcard 环和深度、缓存终点；运行 lookup 不追链或递归解析别名。树查询递归深度受域名字节限制，分支总数受节点预算限制。
- 匹配顺序为 literal、整标签 `*`、深子域后缀；`.` 不含自身，`+.` 补自身及深子域。显式 apex/suffix 优先于 `+.` 合成项，避免 Go map 顺序歧义。域名规则使用第一跳别名；静态 IP 提示沿完整链查得，内部保留现有首地址策略，不宣称 Go 随机选址等价。未实现的 `lan` 动态地址展开、带 scope IPv6 和单标签 alias 不静默降级。
- core 在规则前处理别名和 redir-host 的 IP 覆盖，保留域名身份供 DOMAIN 规则；最终 TCP 统一派生 hosts target，再交给 DIRECT/SOCKS/HTTP/加密 codec，redir-host 回写不能把它还原成远端解析域名。UDP 使用同一 IP 提示和角色 resolver。sniff-only 域名只参与选路，不得改写未授权覆盖的字面拨号目标。自定义地址仍经过当前 Fake-IP 范围保护。
- CompiledDns 保留编译时的 hosts 定义，资源绑定不能另传替代表；同计划可绑定独立 cache/pool/epoch 的运行时。DNS `use-hosts` 仅控制对外应答，静态 A/AAAA 与别名 CNAME 使用 TTL10，缺族本地空答，先于 Fake-IP/AAAA 抑制。IP 终点不额外生成 CNAME；dangling alias 沿原角色查最终名，DNS 恢复原 Question/ID 并补一条原名 CNAME，累计回答仍最多64。关闭检查先于所有静态快路径。
- route/proxy/direct 与命名 DNS 上游的 bootstrap resolver 共享该表，内解析不受 `use-hosts` 关闭影响；系统 hosts 的载入由 `use-system-hosts` 单独控制。根 DNS sockets 仍只用显式字面 UDP/TCP endpoints，不继承主 policy、规则 dialer 或 Fake-IP；hosts 只影响所解析的服务器域名，不能重定向字面根地址。最终 dangling alias 在内部 resolver 也使用 canonical 名，这是对 Go LookupIP 忽略该终点的明确修正。重载按运行代替换表，不更改已建立连接或其他运行时的表与关闭状态。

## 自动组的手动固定与解除（2026-11-14）

- REST选择能力按Go的SelectAble区分：Select、URLTest、Fallback支持合法直接成员PUT；LoadBalance及叶节点拒绝。不能仅放开core类型门禁：自动组选路从AutomaticState读取候选，不使用手动selector的AtomicU16。AutomaticState新增独立manual_override成员索引，健康/Unknown时在原freshness排序之后优先，保持原selected用于容差、RR/sticky及纯peek合同。嵌套和网络能力过滤仍能跳过不支持的固定成员，不把显式固定变成隔离节点直连。
- fixed仅为URLTest/Fallback输出（未固定为空串），now继续报告实际路径；同now的PUT仍创建override。URLTest探测失败保留fixed、回退其他成员，恢复后重新优先；Fallback在权威探测失败发布时清override，较Go读取时清除更早，以保持peek无副作用。选择已知dead的Fallback成员请求现有有界健康调度器异步刷新，不复制Go Set内独立同步5秒probe；沿用共享health预算、刷新限频和任务所有权，不新增worker。普通连接失败仍只请求测量，不直接清URLTest fixed或把目标故障当节点死亡。
- core选择与解除共用原selected锁、quiescing/epoch门禁和dirty代号，退休代无法更改固定。DELETE只允许URLTest/Fallback；整组delay在query验证及容量准入前执行同一解除，单节点delay不解除。API历史与调度器健康仍独立，本批不把一次API测速当作自动组健康发布。
- 持久化与handoff枚举Select实际成员和自动组fixed，绝不保存自动now。自动组空选择保留在有界运行态entries中，防止准备/最终继承重新引入旧pin；encode_choices过滤这些空项后复用原v1编码，磁盘格式、257条/512KiB/512B限制及decode空名严格拒绝保持。健康引起的Fallback临时清固定不改desired缓存；用户DELETE/整组测速才写入空意图。缺失成员的原desired继续保留，显式解除后不再复活；正常停机、失败回滚和最终handoff沿既有writer/fence完成，无新依赖或外部资源。
