# mihomo-rust

用 Rust 迁移 mihomo，优先复用成熟生态，按外部行为与固定 Go 参考对照。现有实现已覆盖常见显式代理的主要使用闭环；是否可以替换家庭路由器上的 Nikki 核心，仍取决于透明接管方式、实际配置和设备验收。

## 当前能力与使用边界

| 范围 | 当前实现 | 验证与限制 |
| --- | --- | --- |
| 显式入口 | mixed、HTTP forward/CONNECT、SOCKS4/4a/5、认证 | 有本地主机及历史设备基础验证；共享超时、取消、背压和半关闭路径 |
| 常用出站 | DIRECT/REJECT、SOCKS5/HTTP、经典 SS/SS2022、VMess AEAD、VLESS Reality/Vision、Trojan，支持各自已接线的 TCP/UDP 与 WS/WSS | 有本地原生 Go 互通；固定 Reality 指纹及受支持传输范围见下文，gRPC/H2 等仍隔离 |
| DNS | normal、IPv4 Fake-IP、redir-host、顶层 hosts、缓存、DoH/DoT、respect-rules、policy/fallback、本地 GeoSite、黑白名单及有序 rule 过滤 | 已接线并有本地对照；IPv6 Fake-IP、DoQ、地理库自动下载未实现 |
| 规则与代理组 | 基础域名/IP/端口/进程规则、RULE-SET、inline/file/HTTP/MRS 资源、手动选择、静态 url-test/fallback/load-balance | 规则资源可动态刷新；proxy-provider 动态节点成员仍未实现 |
| 控制与运行管理 | REST、连接跟踪与关闭、traffic/memory/log 流、滚动文件日志、选择持久化、受监督配置重载 | 已验收范围见兼容记录；透明入口/TUN等固定资源变化仍可能要求重启 |
| Linux 透明入口 | REDIR、TPROXY、基本用户态 TUN，TCP/UDP 与 DNS 劫持 | 历史私有 netns/loopback UID 路径已验；不等于当前产物的 LAN、IPv6、加密透明路径或 Nikki 生产接管验收 |

日常显式代理已具备主要功能。路由器使用需要外部提供可支持的静态 `proxies` 配置及相应路由/防火墙；非空 `proxy-providers`、依赖核心自行执行的 TUN `auto-route`/`auto-redirect` 等仍会拒绝。Nikki 若在外部完成这些工作，缺口未必阻断部署，但必须以实际生成配置和设备流量验证。

当前默认及硬上限为 TCP256、UDP64、测速并发8。本机合成DIRECT容量探针已完成四场景各两轮填满、超额拒绝和释放后再填满，采样最高RSS约18–29MiB；不代表真实峰值、加密或透明路径、家庭多设备负载及数日长稳，暂不扩大额度。

Release已采用大小优化与fat LTO：相同完整功能源码的五组对比中，ARM64 musl静态核心从14,148,152B降至8,420,072B（减少40.49%）。当前核心为 **8,499,328B（约8.11MiB）**；保留panic unwind，不裁功能、不加壳。直连及规则驱动DNS TCP/DoT/DoH有界复用已接线，规则路径每次先确定最终节点；HTTP/2仍独占租借，不做同连接并发多路复用。编译内存增加可接受，运行时开销继续独立验证；按当前要求不部署。

分批结果、固定 Go 版本、产物身份及历史未解决项保存在 [COMPATIBILITY.md](COMPATIBILITY.md)，架构边界和依赖选型见 [ARCHITECTURE.md](ARCHITECTURE.md)。历史批次通过不能替代当前产物的 OpenWrt 验收。

## 最近验证

自动组选择修复：URLTest/Fallback支持手动固定、fixed/now分离、解除与持久化；修复Nikki选择自动组时的 `Must be a Selector`。完整门禁 **2611项/65 suites**、相关三库Release **581项**及host/ARM64构建通过；新增 **4组Go/Rust共同合同**覆盖中文组名、实际TCP、故障恢复和重启/重载，所选控制面/TCP/HTTP/HTTP重载回归通过。旧核同设施4功能组失败，新核通过；未部署，未测新RSS。

顶层 hosts 批次：支持精确/通配符、多IP与别名，统一 DNS、TCP/UDP 选路、代理服务器和最终目标，保留运行代与嗅探边界。完整门禁 **2582项/65 suites**、相关五库 Release **980项**、host/ARM64构建通过；新增 **8组Go/Rust共同场景及1项Rust策略**，19个进程正常退出，所选TCP/UDP/DNS/HTTP与重载回归通过。匹配树节点和别名链有硬上限；未部署，未测新RSS。

控制面测速批次：保留8个共享网络槽，增加跨代共享的16个等待位；本地拥塞不写节点失败，单节点延时从实际准入后计量。补齐四类组的整组测速及URLTest配置URL，并在控制连接RST时取消挂起工作，合法FIN保持。完整门禁 **2548项/63 suites**、API Release **174项**、薄IO Release **2项**及host/ARM64构建通过；同一原生设施旧核心 **2过/6失败**、新核心 **8过**，所选Go控制面 **176严格/13策略**及TCP/HTTP/重载回归通过。面板自身批量2秒上限未改，未部署。

CONNECT提前FIN批次：修复空CONNECT在200之前收到FIN而被Hyper取消的问题，保留普通HTTP EOF取消及原预读/半关闭语义。完整门禁 **2530项/63 suites**、app Release **571项**、host及ARM64构建通过；同一进程设施旧核心 **11过/1失败**、新核心 **12过**，另有Go/Rust DIRECT **4共同组/8逐端检查**及常规TCP/HTTP/重载回归通过。首次门禁的旧部分响应EOF-only夹具误报已用独立socket对照修正，失败证据保留；未部署。

TCP建立取消批次：SOCKS4/5、已接管的HTTP CONNECT及内核透明TCP，在等待上游建立时可因客户端明确RST提前取消；合法FIN、排队数据和原10秒建立期限保持。复用既有Tokio错误观察，没有新增监控任务或重复FD。完整门禁 **2519项/63 suites**、app Release **560项**、workspace Release及ARM64 musl构建通过；新Release **12项**本地建立/回收合同、Go对照TCP **176严格检查**、HTTP **30严格检查**及HTTP重载 **11共同组/6 Rust策略**通过。ACK前FIN的首次失败仍单列；真实透明内核/设备和RSS尚未重测，未部署。

HTTP请求运行代批次：修复keepalive跨重载仍走旧规则及空闲可信会话保留旧代的问题；在途body/CONNECT/101保持原代，认证信任保持。app定向及Release各 **547项**、完整门禁 **2506项/63 suites**、Python **700项**通过；Go/Rust HTTP重载 **11共同组/6 Rust策略**、TCP **176严格检查**、HTTP **30严格检查**通过。Go可复用旧上游，本批共同组强制关闭旧上游后比较新拨号；未部署。

REJECT-DROP回收批次：SOCKS4/5、CONNECT与内核透明TCP现可在明确RST/传输错误后提前释放等待，正常FIN仍保留原60秒。无需持续读/丢弃payload，原额度和流量统计保持。完整门禁 **2496项/63 suites**、定向 **21项**、app Release **537项**及主机/ARM64 musl构建通过；真实新核心三入口共 **9轮RST**及再次准入通过，Go TCP **176严格检查**、HTTP **30严格检查**通过。TUN保留原独立aborted通知，真实透明/设备范围见兼容记录，未部署。

HTTP CONNECT响应批次：支持任意2xx成功响应、有界跳过1xx（101除外），累计头限8KiB、最多8个信息响应；保留早到载荷与半关闭，成功后忽略CL/TE正文framing。完整门禁 **2481项/63 suites**、Python **694项**、两包Release **219项**、workspace Release及ARM64 musl构建通过，新Release **30项Rust进程合同**及常规Go TCP **176严格检查**、HTTP **30严格检查**通过。固定Go仍只认200，增强项的Go观察单列，未部署。

默认容量批次：修复8个单节点测速各预留1MiB而挤占控制面的问题，单节点响应构造、预留和收集改为4KiB，组测速仍1MiB、连接快照预留2MiB、总池仍8MiB。完整门禁 **2467项/63 suites**、Python **681项**、API Release **158项**、workspace Release及ARM64 musl构建通过；新Release四场景双轮容量探针通过，Go控制面 **176严格检查/13策略检查**通过。容量释放不等同RSS回落；未部署或设备验收。

TCP前缀释放：HTTP CONNECT越读前缀耗尽后立即释放分配，`prefix()`此后返回空；零容量读取不触底层IO或错误回调，部分读取和半关闭保持。完整门禁 **2463项/63 suites**、outbound Release **66项**、workspace Release及ARM64 musl构建通过；Go TCP **176严格检查**、HTTP **30严格检查**通过，差异观察另列。没有将Vec释放等同RSS下降，未部署或设备验收。

UDP大包修复：补齐DIRECT、SOCKS5出站及Linux透明socket的队列初始化，复用现有只增大小队列的配置函数，不改用户态缓冲或并发额度。完整门禁 **2459项/63 suites**、Release三包 **1078项**、host及ARM64 musl构建通过；真实Release的DIRECT/双Rust SOCKS5 UDP链到IPv4/IPv6目标共 **4组/16次数据报**完整通过。Go UDP **61严格检查**通过，7项策略观察分列；其旧大包观察未实际发送，不计最大包验收。Linux透明路径仅静态审查与cross构建，未部署或设备验收；socket队列请求值不等于RSS。

DoH复用批次：完整门禁 **2449项/63 suites**、Release三包 **1068项**、host Release及ARM64 musl构建通过。成本探针 **70场景**中，HTTP/1和HTTP/2未缓存顺序32/64问均为1条连接/1次TLS握手；C8异键并发仍29/57条，不外推吞吐收益。真实Release进程的H1/H2直连及规则准备型DIRECT路径共 **4项**，各双不同问题仅1次TLS。所选Go对照TCP **176严格检查**、DNS **190严格检查**、DoT **9共同组**、DoH **10共同组**、DNS重载 **6共同组/3 Rust策略**通过。每key1 idle、同DnsBudget共享8 idle、30秒过期及16/8/4工作额度保持；未部署、未重建sanitizer，不代表设备长稳验收。

ELF体积批次：同源码五种优化组合均完成ARM64 musl构建，选择 `opt-level="z"`、`lto="fat"`，普通host Release及cross构建通过。host本地SOCKS5→DIRECT单流ABBA共8次数据校验与正常退出通过；每产物4样本的普通中位吞吐538.53→518.35MiB/s，局部下降约3.75%。该短测含Python锁步成本，不能外推路由器或加密节点吞吐；fat LTO也增加构建内存，详见兼容记录。选定profile的Release三包 **1044项**、DNS成本 **70场景**、Go对照TCP **176严格检查**/DNS **190严格检查**/DoT **9共同组**/DoH **10共同组**/DNS重载 **6共同组与3 Rust策略**通过；未部署。

规则驱动 DNS 复用批次：core **68项**、transport **109项**，合计 **177项定向验证通过**；最终完整门禁 **2425项/63 suites**、fmt及严格Clippy通过。覆盖路由拒绝、手动组/模式/provider变化、命名DoT逐次引导、同计划断流恢复及运行代所有权。后续ELF体积批次已补齐同一Rust源码的Release及所选Go对照；OpenWrt仅构建，未部署或设备验收。

直连 DNS 连接复用批次：完整门禁 **2409项/63 suites** 通过，随后仅加强两项生命周期测试并定向验证、严格Clippy通过；生产源码与门禁/Release逐字一致。Release/ARM64 musl构建通过；两组成本探针 **70场景**、普通DNS **190严格检查**、DoT **9共同组**、DoH **10共同组**、DNS重载 **6共同组/3 Rust策略**通过。真实Release核心两次不同域名查询的TLS握手从2次减为1次；未缓存顺序TCP/DoT在32/64次查询中均只建1条连接。每key最多1 idle、同DnsBudget最多8 idle、30秒主动过期，工作额度仍16；规则驱动/DoH尚未复用。musl静态主程序14,129,008B（约13.47MiB）。无部署、设备长稳或sanitizer重建。

DNS 成本探针批次：Rust 门禁 **2391项/63 suites** 通过；Release 下五种传输各七场景、N32/C8与N64/C8共 **70场景** 通过。两组无缓存顺序场景中，每种DoT/DoH传输分别产生32/64次握手，缓存命中不增加网络请求；关闭后连接归零、网络许可全回收。修复测试夹具同号TCP/UDP端口分配冲突，保留首次失败记录。本批只新增开发探针并修改测试夹具，没有产品运行时行为变更；未重建主程序/musl、sanitizer或部署。

verified TLS 共享批次：Rust 门禁2385项、Python672项通过，transport/core/API/app 四库 ASan、TSan 各1164项通过；选定 TCP/TLS、Trojan/Vision、DNS/DoT/DoH 与重载原生对照最终通过。初次 DoH 端口错误及未关闭 socket 记录已保留，修复共享 DNS 夹具资源回收后重新验收；历史 TSan/errno 等报告仍未关闭。Release/ARM64 musl 构建通过，静态主程序14,044,160B（约13.39MiB）。ASan/TSan 构建缓存和原始日志已按要求清理，保留验证计数摘要。未部署，具体范围见兼容记录。

## 技术栈

- **运行时**：`tokio`（多线程异步调度器）
- **HTTP 数据面**：`hyper` + `hyper-util` + `http-body-util`（HTTP/1）
- **控制面**：`axum` + `tower-http` + 既有 `hyper`（HTTP REST）；`tokio-tungstenite`（周期流与日志事件）；日志桥接、SIGHUP及HTTP配置重载按分批边界接线
- **日志**：`tracing` + `tracing-subscriber` + `tracing-appender`，复用 `file-rotate` 按大小轮转
- **TLS**：`rustls` + `tokio-rustls`（常规代理传输）；`mihomo-tls` 保留精确 TLS 记录供 VLESS Vision 交接原始流，Reality 独立定制 ClientHello 与认证，均保留 rustls 验证引擎
- **DNS**：`hickory-resolver`/Hickory wire 类型（共享有界地址解析、普通 UDP/TCP DNS 服务）；`hyper`/`h2`/`rustls`（DoH）；`lru`（Fake-IP 双向映射）
- **Linux 透明 socket**：`socket2` + `nix`（有界原始目标接收与 Tokio 接线）
- **地理数据**：`maxminddb` 承接本地 MMDB；`prost` + `regex-automata`/`regex-syntax` 承接有界本地 GeoSite，MRS 由规则资源 crate 承接
- **序列化/配置**：`serde` + `serde_yaml`

基础工具优先复用稳定、已验证的 Rust 生态；确实需要定制时再在 `crates/` 下单独建包。详见 [ARCHITECTURE.md](ARCHITECTURE.md) 的依赖映射表。

## 目录结构

```
mihomo-rust/
├── Cargo.toml                 # workspace 根，统一依赖版本
├── rust-toolchain.toml        # 固定 stable 工具链 + rustfmt/clippy
├── build.sh                   # 构建/测试/lint 入口（对齐 cpp 批量验证）
├── crates/
│   ├── mihomo-common/         # FlowMetadata、有界缓冲
│   ├── mihomo-config/         # 顶层 YAML 模型与子集校验
│   ├── mihomo-hosts/          # 有界通配符 hosts 与预编译别名链
│   ├── mihomo-protocol/       # SOCKS/HTTP wire 编解码
│   ├── mihomo-auth/           # 入站认证
│   ├── mihomo-inbound/        # 增量入站握手状态机
│   ├── mihomo-sniff/          # TLS SNI / HTTP/1、HTTP/2 authority 增量嗅探
│   ├── mihomo-rules/          # 规则编译和匹配
│   ├── mihomo-geodata/        # 本地 MMDB 与有界 GeoSite selector 编译/匹配
│   ├── mihomo-dns/            # DNS 服务、过滤、共享 IPv4 Fake-IP 与原子快照
│   ├── mihomo-routing/        # 代理组图、手动成员选择
│   ├── mihomo-outbound/       # 注册表、SOCKS5/HTTP 客户端握手
│   ├── mihomo-shadowsocks/    # 经典 AEAD/SS2022、UDP 和有界重放状态
│   ├── mihomo-vmess/          # VMess AEAD、固定目标 UDP 隧道
│   ├── mihomo-vless/          # VLESS、Vision、有界多目标 XUDP
│   ├── mihomo-tls/            # 共享有界 TLS 记录与双向独立 raw 交接
│   ├── mihomo-reality/        # Reality 认证、固定浏览器指纹、认证连接入口
│   ├── mihomo-tun/            # 有界用户态 TCP/UDP、分片与 PacketIo（私有内核矩阵已验）
│   ├── mihomo-transport/      # Tokio 拨号、有界监听、Linux TPROXY/REDIR 与 WS 字节流
│   ├── mihomo-api/            # HTTP REST、认证/CORS、主动延迟探测（已验子集）
│   ├── mihomo-core/           # 规则/组/出站的统一运行时快照
│   └── mihomo/                # 进程入口和 TCP/UDP 服务编排
├── tools/                     # 合成配置、本地 Go/Rust 互通验收
├── AGENTS.md                  # 开发规则（参照 cpp）
├── ARCHITECTURE.md            # 模块→crate 映射、依赖选型、迁移顺序
└── COMPATIBILITY.md           # 兼容矩阵与验收状态（如实记录）
```

## 构建与验证

需要 Rust stable 工具链（`rustup`）。首次构建会联网拉取依赖。

```bash
./build.sh build        # cargo build --workspace（debug）
./build.sh release      # cargo build --workspace --release
./build.sh test         # cargo test --workspace
./build.sh clippy       # cargo clippy --workspace --all-targets -- -D warnings
./build.sh fmt          # cargo fmt --all
./build.sh check        # 批次门禁：fmt-check + clippy(-D warnings) + test
./build.sh cross        # 已安装工具链的 aarch64 Linux musl Release 构建
./build.sh deploy       # 将已构建的 ARM64 产物部署到 miwifi 的 Nikki，失败回滚
./build.sh deploy --status  # 只读查询部署状态
./build.sh deploy --wait    # 断网恢复后继续等待原部署结果，不重新切换
```

部署准备、备份下载、上传及损坏链接恢复遇到短暂断网会重试，切换服务后由远端独立完成并重连确认。准备/传输与切换后等待各默认 600 秒，可用 `MIHOMO_DEPLOY_WAIT_SECONDS=900 ./build.sh deploy` 调整；单次状态查询、控制命令和 SCP 分别最多等待 15、30 和 120 秒，并受阶段剩余期限限制，避免连接存活但命令卡住时无限等待。超时只清理本地 SSH/SCP 进程，远端任务继续执行；每次重传核对原任务身份，配置校验失败仍停止部署。部署和回滚重启使用已有本地订阅缓存，避免停核心后在线下载订阅依赖代理；通过私有 UCI 配置临时选择本地缓存，保留设备原有更新策略。缓存缺失或配置无法安全隔离时，在停止服务前拒绝切换。未启动的准备任务若超过等待期限，按脚本打印的 `MIHOMO_DEPLOY_REQUEST_TOKEN=...` 原请求恢复命令继续；`--wait` 只观察任务。Nikki 重启期间仍可能短暂断流。

核心和部署脚本每次上传均使用独立暂存目录，完整 SHA 校验后才原子发布，避免断线后旧 SCP 迟到写入正在使用的文件。重试回收前一次暂存；原请求恢复时按开始上传前的快照清理旧残留，新部署则在取得锁后清理，防止重传耗尽 `/tmp`。

切换后的健康检查还按本次 UCI 配置核对透明接管：防火墙表及已启用入口的 hook 链、IPv4/IPv6 的 TPROXY/TUN 策略规则和默认路由、实际配置的 TUN 设备 UP 状态。接管不完整会触发旧核心回滚，避免进程仍在却误报部署成功；关闭代理或仅运行核心时跳过这些检查。失败原因写入设备 `/tmp/mihomo-rust-deploy/job.log`，这些本地检查不代表已验证公网或代理节点连通。

DNS 传输成本开发探针只创建本地合成端点，不读取产品配置，也不接受外部上游地址：

```bash
cargo run --locked --offline --release -p mihomo-transport --example dns_cost_probe -- \
  --samples 32 --concurrency 8 --protocol all --output target/dns-cost-baseline.json
```

输出文件必须不存在。探针覆盖 UDP/TCP/DoT/DoH1/DoH2 的冷查询、缓存命中、真实 TTL 过期后的后台刷新、同键冷并发合并、异键并发、SERVFAIL 和共享预算满载/取消/关闭；JSON 分列成功延迟、错误类别、实际请求/连接/握手数及关闭后资源。`construction_ns` 包含夹具绑定、临时证书和客户端准备；hold 场景包含夹具等待，刷新就绪观察单列，不混入成功延迟分位数。不测分配、RSS、公网 RTT 或设备吞吐，也不代表生产容量验收。

默认容量与运行RSS开发探针复用已有本地夹具，只采样其自有核心进程：

```bash
python3 -Werror tools/runtime_capacity_probe.py \
  --rust-binary target/release/mihomo --output target/runtime-capacity.json
```

输出文件必须不存在，FD软限需至少2048（只检查、不修改）。固定TCP256、UDP64、192 TCP+64 UDP和8并发测速四场景，各独立进程内执行两轮，校验实际载荷、连接计数、超额拒绝、释放及重新准入；UDP控制连接也消耗TCP额度。RSS约每100ms采样，JSON记录窗口、单位、样本数及最大间隔，只报告采样最高值；每owner的8KiB载荷不证明全部缓冲驻留，测速包含人为hold，不作为延迟性能数据。不覆盖加密节点、透明入口、TUN、设备吞吐或长稳。

HTTP CONNECT响应开发探针覆盖2xx、信息响应、累计头边界、早到数据和拒绝路径：

```bash
python3 -Werror tools/connect_response_probe.py \
  --rust-binary target/release/mihomo --go-binary <go-mihomo-binary> \
  --output target/connect-response.json
```

输出文件必须不存在，只使用自有loopback backend及占用保护的合成目标。Rust按上述响应合同严格验收；Go只对200基线要求共同成功，其余记录真实结果，不计共同兼容通过。Go内部失败拨号可占用5秒重试窗口，客户端观察最多8秒，Rust仍4秒；超时不算正常拒绝，不以这些观测推导性能。

本地互通验收只使用合成配置和 loopback 服务；需预先准备固定基线的 Go 二进制，不会读取真实配置：

```bash
python3 tools/tcp_interop.py --rust-binary target/release/mihomo --go-binary <go-mihomo-binary>
python3 tools/http_interop.py --rust-binary target/release/mihomo --go-binary <go-mihomo-binary>
python3 tools/udp_interop.py --rust-binary target/release/mihomo --go-binary <go-mihomo-binary>
python3 tools/tls_interop.py --rust-binary target/release/mihomo --go-binary <go-mihomo-binary>
python3 tools/ss_interop.py --rust-binary target/release/mihomo --go-binary <go-mihomo-binary>
python3 tools/vmess_interop.py --rust-binary target/release/mihomo --go-binary <go-mihomo-binary>
python3 tools/reality_interop.py --rust-binary target/release/mihomo --go-binary <go-mihomo-binary>
python3 tools/vision_interop.py --rust-binary target/release/mihomo --go-binary <go-mihomo-binary>
python3 tools/ws_interop.py --rust-binary target/release/mihomo --go-binary <go-mihomo-binary>
python3 tools/geoip_interop.py --rust-binary target/release/mihomo --go-binary <go-mihomo-binary>
```

脚本将严格功能用例与已知应答差异分别报告，差异不计为通过；进程关闭超时或需要强杀会使验收失败。Go 基线提交和验证范围见 `COMPATIBILITY.md`。

VMess、Reality、普通 TLS Vision 与 WS 工具通过透明 TCP 夹具连接原生 Go 后端，为 Go-facing TCP 源端口临时保留同号 UDP 端口，隔离固定 Go 在同机测试中的跨协议端口误判。夹具不解析或改写协议字节，不终止 TLS，也不关闭 Go 防护。WS 自定义 header/path early-data 的归一化夹具另外标注，不当作 Go 原生入站能力。

测试设施自身可用标准库验证：

```bash
python3 -W error -m unittest discover -s tools -p 'test_*.py'
```

### 运行

```bash
# 配置校验（测试模式），对齐 cpp 的 `mihomo -d <dir> -t`
./target/debug/mihomo -d <run-dir> -t        # 校验 <run-dir>/config.yaml，成功打印 configuration OK

# 正常模式：启动所有启用的代理入口和 DNS；SIGINT/SIGTERM 取消并回收连接
./target/debug/mihomo -d <run-dir>
```

Unix 下向已启动进程发送 `kill -HUP <pid>` 可重读同一 `<run-dir>/config.yaml`。SIGHUP 支持规则、认证、节点/组、provider、模式及兼容 DNS 策略更新，现也支持独立 DNS 监听迁移、文件日志级别/路径/轮转及 runtime 并发容量更新；传统代理端口、controller 和活动 TUN 变化返回固定的需要重启错误，继续保留旧配置。重复信号在重载进行时被拒绝，不排队覆盖；结果写入配置的滚动日志。

HTTP `PUT /configs` 与 SIGHUP 共用单飞协调器，body 可为 `{"payload":"<完整 YAML>"}`、`{"path":"<运行目录内的绝对配置路径>"}` 或 `{}`（重读固定默认文件）。非空 payload 优先于 path，不写回文件。缺省保留传统监听；`/configs?force=true` 可切换常规 HTTP/SOCKS/mixed 监听并保留旧连接，响应204表示资源提交及监听安装已确认。HTTP始终保留现有controller地址、secret/CORS/UI；独立DNS监听无需force即可变更，同地址保留TCP会话，迁移/关闭时完成已准入查询后关闭旧会话，成功响应等待旧端口释放。文件日志级别、路径和轮转参数可随完整PUT更新，不受force限制；活动TUN及透明入口的完整动态变化仍需后续实现，返回400/409/503时响应使用固定原因。HTTP body 上限64KiB，文件读取上限4MiB，显式文件路径不允许目录穿越、symlink或FIFO；这与Go的外部SAFE_PATHS扩展不同。

普通HTTP keepalive按完整请求处理时获取当前运行代，重载成功后同TCP连接的新请求可使用新规则；在途响应body/trailer和已建立的CONNECT/101隧道继续使用原代。认证仍是连接级信任：更改认证配置不撤销既有匿名/已认证HTTP会话，新连接使用新认证；匿名或首次认证成功后不再保留旧凭据表。尚未认证的连接仍保留初始认证规则至认证或关闭。

完整 PUT/SIGHUP 还可调整以下 `runtime` 选项，不受 HTTP force 限制；PATCH 不接收这些字段。这些是 Rust 扩展，不能直接视作 Go 原生配置等价：

| 选项 | 默认值与硬上限 | 有效范围 |
|---|---:|---:|
| `tcp-max-connections` | 256 | 1..256 |
| `udp-max-connections` | 64 | 1..64 |
| `health-check-concurrency` | 8 | 1..8 |

TCP 额度覆盖普通、透明及 TUN 入口；UDP 额度覆盖 SOCKS association、透明及 TUN flow。已有许可继续持有，缩容到低于当前占用时只拒绝或等待新工作，不主动断开存量连接。内部包队列、DNS、每监听器缓冲等独立限制保持。控制面和自动组测速在所有运行代间共用一个健康网络预算；控制器另有跨代共享的16个等待位，单节点与组成员共用，队满/本地等待过期返回503且不将节点判死。单节点获许可后才开始网络deadline，组保持原请求总deadline；自动组仍先获许可再开始网络deadline。旧代退休确认停止新探测后允许原在途探测按原期限排空，全局停止才取消并 join。预算、日志与配置元数据是有序安装，成功回执后均已生效，但不要求 ACK 时存量占用已低于新限额。

`PATCH /configs` 支持 `{"mode":"direct","log-level":"debug"}`，可只提供一个字段；字符串值的 ASCII 大小写不敏感，GET 返回规范小写。支持字段为 null 或 `{}` 时不修改对应状态。先验证整个请求，再应用实际文件过滤与模式；非法组合不会部分修改。实际更新与 PUT/SIGHUP 共用单飞准入，忙时409，过滤器失效503；未附加日志 control 的库嵌入对非 null 级别返回501。PATCH 不写回 YAML，不更改日志路径或轮转参数，不准备新运行代或重读 provider/DNS，也不关闭已有连接。未知字段仍501，重复字段、尾随JSON和错误类型仍400，这些是与Go分别记录的严格策略。

最小 `config.yaml`（端口位于顶层，旧 `general:` 嵌套配置会明确拒绝）：

```yaml
mixed-port: 7890
allow-lan: false
mode: rule
rules:
  - MATCH,DIRECT
```

可配置 `port`（HTTP 转发与 CONNECT）、`socks-port`、`authentication: ["user:password"]`，以及普通 `http`/`socks5` 代理节点和静态 `select` 组。普通 SOCKS5 节点显式设置 `udp: true` 后支持 UDP 代理出站。默认规则未匹配时 DIRECT；本批通过控制 API 接入手动选择，具体支持范围如下。

可选 TCP 嗅探默认关闭，可按 Go 风格配置启用：

```yaml
sniffer:
  enable: true
  override-destination: true
  parse-pure-ip: true
  force-dns-mapping: true
  sniff:
    HTTP: {ports: [80, "8080-8880"]}
    TLS: {ports: [443, 8443]}
  force-domain: ["+.example.test"]
  skip-domain: ["+.private.test"]
  skip-src-address: ["192.0.2.0/24"]
```

仅纯 IP、redir-host 映射或命中 `force-domain` 的连接参与；显式代理目标域名和已知 Fake-IP 映射默认保留，除非 force 命中。`skip-domain` 过滤识别出的新域名，源/目标地址可用 literal/CIDR 过滤。协议可单独覆盖 `override-destination`：false 仍用识别域名匹配 DOMAIN/域名规则集，但保留原目标拨号；true 才替换实际目标。连接记录独立显示 `sniffHost`。未知 Fake-IP 只有识别到合法域名且允许目标覆盖时才可恢复，否则仍拒绝。

空协议列表不会隐式开启嗅探；HTTP/TLS 的空端口列表分别表示80/443。也支持旧 `sniffing` 和 `port-whitelist`，非空 `sniff` 优先。首字节最多等待1秒，随后所有检测共享1秒，不随分片延期；捕获最多64KiB原始字节，TLS另有rustls内部有界缓冲。失败、读取错误、EOF或超时保留原路由和字节，server-first协议可在期限后继续。TLS等待完整合法ClientHello，较Go早期SNI解析可能更晚识别。普通HTTP forward不额外嗅探正文。`HTTP`协议现在也识别明文HTTP/2前言及HPACK authority；配置仍使用`HTTP`，不增加名为`H2`的协议键。QUIC和嗅探失败缓存仍未实现，启用并选择未实现协议会明确拒绝。完整PUT/SIGHUP可更新策略，已有连接保持原代。

HTTP/2嗅探要求前言后首帧为非ACK SETTINGS，单帧最多16KiB，HEADERS/CONTINUATION须连续且同stream。HPACK动态表最多4096B、64字段，encoded name/value各最多8192B，decoded累计32KiB。完整域名字段可在帧尾、padding或END_HEADERS到达前识别；同一当前可用片段内最后的精确小写`:authority`优先于`host`，缺少后续字节时不额外等下一读。这是选路提示，不承担HTTP/2会话或重复头一致性验证；原始wire继续完整中继。

自动代理组支持 `url-test`、`fallback` 和 `load-balance`，可嵌套在手动 `select` 中。`url-test` 使用成功 HEAD 探测的延迟选择成员，并按 `tolerance`（毫秒）保留相近的当前成员；`fallback` 按配置顺序选择可用成员；`load-balance.strategy` 支持 `consistent-hashing`、`round-robin`、`sticky-sessions`。一致哈希采用 rendezvous 算法，保持目的地址分配稳定，但不承诺与 Go 选择相同节点。`url` 支持 HTTP/HTTPS，`interval` 为秒（默认 300），`timeout` 为毫秒（默认及最大 5000）；探测仅在服务运行后启动，跨代共享 `runtime.health-check-concurrency` 额度（默认及最大 8），旧代退休按原期限排空在途探测，全局关闭时取消并回收。首次探测前允许使用候选，全部失败则拒绝连接；成员/URL配置保持静态，proxy-provider、lazy 和其他未列选项仍不支持。

`NETWORK,tcp|udp,目标`、`SRC-PORT,端口表达式,目标`、`DST-PORT,端口表达式,目标`、`IN-PORT,端口表达式,目标` 支持 TCP/UDP，按原规则顺序首个匹配生效。端口可写 `53/80/443/1000-2000`，闭区间支持倒序、最多28个 `/` 片段，值域0..65535；这些规则不触发DNS。`IN-PORT` 使用逻辑代理监听端口，SOCKS UDP使用SOCKS/mixed配置端口，`SRC-PORT`使用实际UDP发送方端口。TUN没有代理监听端口，按0匹配（与Go不同TUN栈的内部端口存在策略差异）。Rust拒绝溢出端口及多余修饰符，详见兼容记录。

`IP-SUFFIX,地址/位数,目标[,src][,no-resolve]` 比较同一地址族的末尾 N 位，与 CIDR 的前缀匹配不同。例如 `IP-SUFFIX,192.0.2.129/9,REJECT` 可以匹配 `198.51.0.129`，不会先把 payload 的 host bits 清零。IPv4 支持0..32、IPv6支持0..128；`/0` 仍要求已知且同族的地址。`src` 或 `SRC-IP-SUFFIX,地址/位数,目标` 匹配来源，不触发 DNS；`no-resolve` 禁止新增解析，但可使用已有目标 IP。支持 classical 规则资源，API保留原始地址拼写和后缀位数；重复/未知修饰符按 Rust 的严格策略拒绝。

`PROCESS-NAME,程序名,目标` 已接入 TCP/UDP 规则。Linux 按本机来源 socket 查询进程 executable 的文件名，HTTP/CONNECT/SOCKS 保留源端口供查询；ASCII 名称忽略大小写。查询使用最多 4 个共享 blocking 许可，并限制 socket/PID/fd 扫描量。路由器转发的远端主机流量、无法识别的进程及非 Linux 平台继续匹配后续规则，不把代理客户端自报名称当作进程身份。本机 UDP 暂无查询缓存，密集数据报性能仍待优化。`GEOIP,CN` 等规则仍需运行目录内有效的本地 MMDB，`-t` 不检查资源存在性。


### 规则资源与 RULE-SET

规则资源支持 `type: inline/file/http`，`behavior: domain/ipcidr/classical`；file/http 可读 YAML、text，domain/ipcidr 另支持 MRS。以下合成配置按域名拒绝连接：

```yaml
mixed-port: 7890
rule-providers:
  local-block:
    type: inline
    behavior: domain
    payload:
      - blocked.example.test
rules:
  - RULE-SET,local-block,REJECT
  - MATCH,DIRECT
```

file 使用相对运行目录的 `path`，始终只读；后台约每秒检查文件元数据，慢下载/文件操作可能延后检查。HTTP 使用 `url` 和可选 `path`，未指定缓存路径时为 `rules/<原始URL的MD5>`；`interval` 为秒，默认0表示不定时下载，仍可手动PUT刷新。有有效缓存时先用缓存；必需来源不可用且没有显式 `payload` 兜底时启动失败。HTTP 的可选 `proxy` 指定下载节点/组，否则沿规则和当前模式选路；冷启动只在私有下载入口临时跳过尚未就绪的集合，普通流量不能绕过资源就绪检查。

`RULE-SET,资源名,目标[,src][,no-resolve]` 保留外层规则身份，classical 内部条目按原顺序匹配并按需解析。`src` 交换来源/目标IP和端口、保留域名，且禁止新增DNS解析；`no-resolve` 仍可匹配已知IP。一次选路固定一代资源，更新不会迁移已建立的隧道；UDP下一包重评规则。坏资源整份拒绝，失败保留已发布规则、HTTP缓存和更新时间。资源最多64份，单份源数据最多4MiB，注册表对当前代和保留代另有预算。

路径不得逃逸运行目录或穿过子目录/文件软链接；HTTP缓存不得覆盖配置、日志、选择/Fake-IP/GeoIP存储或其他可写缓存。文件更新建议采用同目录原子替换；同inode、长度和全部时间戳都未变化的覆写不能由元数据轮询可靠检测，可用手动PUT强制重读。classical provider 内 GEOSITE、proxy-provider动态成员与嵌套RULE-SET仍不支持；本地顶层 GeoSite 规则另见下文，详细边界见 [ARCHITECTURE.md](ARCHITECTURE.md)。

### 顶层 hosts

```yaml
hosts:
  app.example.test: [192.0.2.10, '2001:db8::10']
  alias.example.test: app.example.test
  '*.internal.test': 192.0.2.20
  '+.all.internal.test': 192.0.2.30
```

支持精确域名、整标签 `*`、前导 `.`（仅任意深度子域）及 `+.`（自身和子域）；匹配忽略大小写。单字符串或单项列表可指定 IP 或域名别名，多项列表必须全是 IP；默认 `localhost: 127.0.0.1` 可覆盖。循环别名和非法配置拒绝启动或重载，错误不回显配置内容。

配置同时作用于 TCP/UDP 选路、代理服务器解析和最终出站目标，DNS 关闭时仍生效。`dns.use-hosts` 只控制对外 DNS 应答；开启时 hosts 先于 Fake-IP 和 IPv6 查询抑制，缺少所问地址族则本地空答，不去上游。别名链指向 IP 时直接返回原名的地址记录；最终指向未配置域名时沿原解析角色查询，DNS 应答补 CNAME，CNAME 查询仅返回第一跳。热重载的新连接使用新表，已有连接保留原目标。

每份表最多 1024 条用户配置、每项 64 个 IP、共 4096 个 IP、16384 个匹配树节点，域名最多 253 字节、别名链最多 32 跳。内部路由沿用首地址策略，未复刻 Go 的随机地址选择；`lan` 动态展开、带 scope 的 IPv6 和单标签别名未实现，明确拒绝。Go 的冲突 `+.` 合成项改为由显式域名优先，避免依赖 map 遍历顺序。

### Controller 支持范围与限制

`external-controller` 使用独立的 IP/端口监听；`secret` 非空时要求精确的 `Authorization: Bearer <secret>`，空 secret 关闭认证。`external-controller-cors` 配置来源和私有网络预检，默认来源 `*`、允许私有网络，预检不要求认证。必需控制监听或资源初始化失败使整个启动失败并释放已绑定监听；`-v`/`--version` 输出真实 Rust 版本，不读取配置。

接入 `GET /`、`/version`、`/proxies`、`/proxies/:name`、`/group`、`/group/:name`、`/rules`、`/configs`，以及两个 provider 列表。`GET /providers/rules` 返回真实规则资源库存，`PUT /providers/rules/:name` 手动刷新，成功204、未知404、更新失败503；不返回URL、请求头或inline原文。等待超时或客户端断开不撤销已排队/提交中的更新，资源可能随后成功；可再次GET确认更新时间。proxy-provider列表仍为空，非空 `proxy-providers` 配置继续拒绝。`PUT /proxies/:group` 实时切换直接成员；组的 `now` 保留直接成员名，UDP 能力沿嵌套选择链计算。`PATCH /configs` 仅修改 `mode`；rule/direct/global 大小写规范化，global 使用 `GLOBAL` 组，隐式组按 DIRECT、REJECT、配置节点、配置组的顺序合成。未知有效修改返回 501 且不部分生效，非法输入返回 400。

`profile.store-selected` 默认 true，但仅启用 controller 时初始化运行目录的独立 `selected-cache`；false 不读写选择缓存。文件最多 512 KiB、257 条记录、名称最多 512B；单 writer 每 5 秒合并 dirty 状态，正常停机最终保存。手动选择不等待写盘，保存失败保留 live 选择与 dirty 状态。临时移除的组/成员记录保留；满额时优先保留活动组，显式重新选择会覆盖旧记录。该格式与 Go bbolt 不互读；`store-fake-ip` 仍使用独立的 `fake-ip-cache`。

`PUT /proxies/:name` 的 `{"name":"成员名"}` 支持 Selector、URLTest、Fallback 的直接成员，LoadBalance 和叶节点保持400。自动组仍保留原策略类型，新增 `fixed` 表示手动固定、`now` 表示实际可用成员；向当前 `now` 再次PUT也会建立固定。URLTest固定节点探测失败时暂用其他成员，恢复后重新优先；Fallback失败会解除运行时固定。`DELETE /proxies/:name` 仅对URLTest/Fallback解除固定并清除持久化意图；空字符串PUT仍是无效成员。自动组默认不持久化动态 `now`，避免重启或重载意外固定节点。选择和解除操作均受停写及运行代门禁保护。

`/proxies/:name/delay` 接入真实 HTTP HEAD，经过指定节点或组当前链，绕过普通规则和mode；HTTPS验证证书，不跟随重定向。最多8个网络探测，控制器另有16个FIFO等待位，单节点最多等待min(10秒,30秒减网络timeout)，获许可后开始网络计时，返回delay不含本地排队。队满、等待过期或预算关闭返回503且不改节点健康；实际网络超时504。`/group/:name/delay` 支持Selector、URLTest、Fallback、LoadBalance，测试去重后的直接成员；URLTest使用组配置URL，其他用请求URL。组保持单一最多30秒总deadline，每代最多2个组请求、每组最多8个成员future；全部未入网返回503，有实际失败且无成功则504，部分成功仅返回成功成员。单节点测速保留固定；整组测速对URLTest/Fallback按Go行为在查询参数校验之前解除固定并清除持久化意图，即使参数无效也已解除。Selector选择不变，API测速历史仍不发布自动组选路健康。

历史每项最多10条、每节点最多4个URL、全局最多256个URL。控制连接明确RST会取消挂起测速并释放等待位、上游和响应预算，合法FIN仍可接收应答。控制监听最多32个HTTP连接，头限8KiB/64字段、body限64KiB；单节点delay响应4KiB、组及普通响应1MiB、规则响应4MiB，全局输出8MiB。面板若在批量测试时将timeout截到2秒，服务端仍尊重该网络期限；这类客户端策略需单独调整。完整截止和资源所有权见 [ARCHITECTURE.md](ARCHITECTURE.md)。

`GET /connections` 提供 TCP/UDP 连接快照、实际路由链和应用字节计数；`DELETE /connections/{id}` 与 `DELETE /connections` 请求关闭实际连接，未知 ID 也返回 204。HTTP keepalive 每次请求独立追踪，SOCKS、CONNECT/101、透明 TCP 与 TUN 共用路径均接入。UDP 按规范化后的客户端源 IP/端口聚合，跨目标保留首包元数据、规则和链，后续数据报仍重新选路；删除会关闭该来源的上游通道，SOCKS 控制连接和 UDP 端点继续可用，下一有效数据报建立新 UUID。仅成功发送的应用载荷和成功交回客户端的有效回复计数，不包含协议封装或被拒包。空列表为 null，TCP/UDP 共用累计计数，连接关闭后累计量保留。内部 DNS/资源连接不追踪，GeoIP/ASN/进程路径等未采集字段保持空值，memory 初始为 0，控制器运行后读取最近一次真实 RSS 采样；累计量不代表完整设备流量。

`/connections`支持WebSocket周期快照，`/traffic`和`/memory`提供HTTP逐行JSON及WS统计流。`GET /logs`提供后续日志事件；`level`缺省/空值为`info`，只接受精确的`debug/info/warning/error/silent`，其他值在升级前400；`format=structured`返回本地`HH:mm:ss`发送时间、level/message和空fields数组，其余format回退type/payload。日志流只暴露已审计应用模板，不转发任意tracing文本；没有首帧、历史回放或伪心跳。HTTP无可交付事件60秒关闭，合法写半关闭仍能接收事件；WS可保持静默并处理Ping/Close。普通HTTP query token不作为认证，仅精确WebSocket Upgrade的非空token按Go优先校验。配置重载按上文范围开放，升级等未接线操作仍501；分阶段验证与当前限制见兼容记录，不代表完整Nikki兼容或生产接管。

启用本地 UI 时，在运行目录下预先安装 `ui/index.html` 等资源，并设置：

```yaml
external-controller: 127.0.0.1:9090
external-ui: ui
```

通过 controller 的 `/ui/` 访问。UI 文件按 Go 行为公开提供，`secret` 继续保护 REST。`external-ui-name` 只改变 updater 目录，HTTP 始终服务 `external-ui` 基目录；name-only 不开启 UI 路由。资源目录需可读且非空；需要下载时启动明确失败，`POST /upgrade/ui` 仍返回501。文件流受共享8槽限制；不生成无首页目录列表，multipart range返回416，If-Range返回完整200。`-t` 只校验配置，不读 UI 文件或下载。

Linux 可配置顶层 `tproxy-port`（0 为关闭），启动时同端口同时绑定 TCP 和 UDP；任一必需监听失败使整个启动失败并释放已绑定端口。`allow-lan: false` 固定绑定 `127.0.0.1`；`allow-lan: true` 配合 `bind-address: "*"` 显式建立 IPv4/IPv6 监听，IPv6 使用 v6only；只有地址族不可用才允许省去该族，权限、地址冲突等错误不会被忽略。显式 IP 只绑定该地址。非 Linux 启用时固定返回不支持。

TPROXY 使用内核原始目标，不读取 HTTP/SOCKS 协议或认证前缀，`authentication` 仍用于显式代理入口。TCP 从已接受 socket 的本地地址取得目标；UDP 必须带有效 original-destination 控制消息，截断或缺失元数据直接丢弃。原始来源 IP/端口进入 `FlowMetadata`，先执行既有 Fake-IP 还原和规则，再发送；UDP 合法回复使用原始目标 IP/端口作为源地址，包含 Fake-IP。应用不安装防火墙、策略路由或切换现用服务；实际接管由独立设备验收确认。前一dd7f932产物仍拒绝redir；本批REDIR与前批Linux TUN的验收分别记录，不将新入口结果追溯到旧产物。

Linux `redir-port`（0关闭）同时创建普通TCP REDIRECT监听和同端口透明UDP监听。TCP通过socket2读取内核conntrack原始目标，不回退本地监听地址，不读取代理认证或协议前缀；UDP需要TPROXY提供原始目标控制消息，不能用UDP NAT REDIRECT代替。绑定地址/族规则沿用上述透明入口；Rust要求全部必需TCP/UDP绑定成功，失败整体回滚，与Go在该UDP分支失败时仅告警的策略不同。TCP与UDP自目标保护按实际协议和socket地址族覆盖判断，保留其他同端口本地服务。

Linux TUN 当前只接受 `stack: mixed` 配置名，内部为 smoltcp 驱动的 Rust 用户态 TCP/UDP 栈。设备独占、先 DOWN 后在所有必需监听成功时 UP；关闭或启动失败只回收自有非持久设备。TCP 与其他入口共享256额度，UDP共享32流，DNS共享32请求/16 TCP客户端；源地址和目标进入同一规则/Fake-IP/出站链。已验产物的IPv4/IPv6基本TCP/UDP、UDP分片重组/回包、DNS劫持与本地ICMP echo通过上述私有内核矩阵；分片重叠和IPv6扩展头仅有单元测试范围，未作设备验收。

默认 MTU9000，支持1280..9000；关闭自动路由/重定向/接口探测/GSO/真实ICMP转发，相关有效未实现选项严格拒绝。默认地址取 Fake-IP 主机部分的 `/30`，开启IPv6时另加 `fdfe:dcba:9876::1/126`。显式 `dns-hijack: []` 仍自动截获接口 peer:53，支持 TCP/UDP；wildcard当前仅53。产品不安装策略路由、生产防火墙或调用 resolvectl，赋址自身产生的 connected/local 路由随设备回收。`mixed`、设备名、本地echo及自动路由默认值与Go有明确差异，详见架构记录。上述隔离验收不代表Nikki接管或自动路由已支持。

GEOIP 规则使用 `GEOIP,CN,DIRECT`，可追加 `,no-resolve` 禁止该规则触发域名解析；已有目标 IP 仍参与匹配。`LAN` 本地识别私有、未指定、回环、组播和链路本地地址，不需要数据库；`PRIVATE` 是普通数据库标签。国家/标签规则转小写；支持 GeoIP2 的 `country.iso_code`、sing-geoip 字符串与 Meta-geoip0 单值/多值标签，Meta/sing 保留库内大小写。

非 LAN GEOIP 规则需在 `-d` 运行目录放置最多 64 MiB 的本地 `Country.mmdb`、`geoip.db` 或 `geoip.metadb`：文件名大小写不敏感，多个文件按实际名称词典序选择。正常启动在绑定监听前加载一次，缺失或无效元数据使启动失败；`-t` 仍只校验配置，不读取数据库。加载不代表逐条记录校验，遇到坏记录时匹配报错、连接/数据报失败，不转成未命中或直连；不自动下载。`geodata-mode: true` 与 GeoIP.dat 仍未接入；本地 GeoSite、规则资源及 MRS 分别见下文和上文。

DNS 服务可设置 `dns.enable: true`、`listen` 以及至少一个显式 `nameserver`，支持 `normal`、`fake-ip` 和 `redir-host`。上游支持 UDP/TCP 的 IP 字面量、HTTPS DoH及TLS DoT，可写 `udp://127.0.0.1:1053`、`tcp://[::1]:1053`、`https://dns.example.org/dns-query`、`tls://dns.example.org:853`。DoH 使用 GET，支持验证证书的 HTTP/1 与 HTTP/2；DoT默认端口853，使用TLS1.2/1.3和DNS TCP消息边界，强制证书校验。TCP/DoT可独占租借有界空闲连接，DoH仍每次查询独占连接；不提供公共 DNS 回退。

规则驱动TCP/DoT每次实际上游尝试先按当前mode、规则资源、组健康和手动选择确定最终节点，再按本client、实际IP/端口、DoT身份及最终节点借流；暖连接不能绕过新的REJECT。命名DoT先判域名规则，拒绝时不做引导解析；允许时仍逐次独立引导。每key最多1条空闲连接，同一DnsBudget合计最多8条，30秒主动回收，网络/routed/bootstrap额度仍为16/8/4；不跨client或运行代共享。仅明确支持准备路由的dialer启用规则路径复用，详情见架构记录。

HTTPS/TLS 域名必须配置独立的 `default-nameserver`（仅字面 IP UDP/TCP），不沿用主策略或 Fake-IP；DNS 服务器域名先查顶层 hosts，未命中再经字面根服务器引导，同一次端点尝试共享引导成功/失败结果，新查询仍可重试。DoT适用于各解析角色、fallback和nameserver-policy，main/fallback沿用`respect-rules`；IP地址不触发引导，域名SNI与证书身份不因代理转发而改变。`tls://`仅允许空路径或`/`，不支持证书跳过、名称覆盖、代理fragment或其他URL选项。普通应答保留 CNAME、负答和各记录段，截断 UDP 上游应答转 TCP；普通应答默认启用有界 LRU 缓存，支持正答、带普通 RR 的负答和 stale 刷新；容量与行为见下文。DoQ、HTTP/3 和 URL 原 query/userinfo 仍拒绝；本地 GeoSite policy 见下文。空监听或端口 0 只关闭对外监听，内部解析仍可启用。

`nameserver-policy` 支持按 YAML 顺序的域名、`rule-set:` 和 `geosite:` 选择，接受标量或列表上游；精确域名、整标签 `*`、前导 `.` 和 `+.` 按块内分支优先级匹配。选中的非空组替换主上游及 fallback，失败不会转回主组。规则资源仅支持 domain/classical，查询期间固定同一代。`proxy-server-nameserver-policy` 只作用于显式代理域名解析角色；显式 `direct-nameserver` 默认不跟随主策略，`direct-nameserver-follow-policy: true` 才启用。省略 proxy/direct 列表时继承主解析器。详细顺序、空组和预算见 [ARCHITECTURE.md](ARCHITECTURE.md)。

`dns.cache-max-size` 是每个解析角色的条目上限，默认及 `0` 均为4096，可设1..65536；`0` 不关闭缓存。所有角色共用8 MiB保留存储预算，达到预算时按LRU淘汰或仅返回本次结果；这不包含在途请求、解码、TLS和调用方持有的应答，也不是进程RSS上限。`cache-algorithm` 默认 `lru`；`arc` 当前安全回退到同一LRU实现，不宣称实现ARC淘汰。缓存不写盘，显式main/proxy/direct/default角色分别保存，省略角色沿已有继承语义。

缓存按 Answer/Authority/Additional 中普通RR头部的最短TTL到期（SOA使用头TTL，不读取MINIMUM）；新鲜命中按section最短TTL对齐剩余时间，过期命中返回TTL=1并安排五秒期限内的受监督刷新，失败仍保留旧条目至LRU淘汰。零TTL、无普通RR、普通上游错误及精确小写 `_acme-challenge.` TXT不留存。刷新与miss沿用16个owned工作额度，最多32个不同key的在途合并；调用者取消不释放仍在执行的任务，raw leader取消会唤醒等待者。缓存命中可在刷新额度用尽时继续回答，停机取消并排空刷新。

key包含原query wire（仅清零ID）及实际规则资源代号，隔离RD/CD、DO、EDNS选项/UDP大小、class、type和大小写；响应OPT不缓存，服务按当前请求重新生成。规则资源发布后新同名查询立即使用新代，旧查询保留原选择；地址层也轮换Hickory池，避免加入旧代singleflight。固定Go仅按Question缓存且不会因provider发布清除新鲜旧答，这些明确差异见 [COMPATIBILITY.md](COMPATIBILITY.md)。

`dns.enhanced-mode: redir-host` 返回真实 DNS 地址，并从面向客户端的 IN A/AAAA/CNAME 应答中记录 A/AAAA 地址到原查询域名的映射；CNAME 仍使用原始别名。映射复用有界 LRU，最多 4096 项，域名最多 253 字节；每条地址按记录 TTL 过期，最短 1 秒，查询映射不延长有效期。命中后同时保留域名与真实 IP：域名规则可匹配，IP 规则、DIRECT 和 UDP 使用原地址，TCP 代理握手携带恢复出的域名；未命中时继续按原 IP 处理。内部解析器不写入该映射，规则驱动的 DNS 上游连接及显式 IP 测速也不读取映射。此模式不分配 Fake-IP，也不持久化映射。

`dns.respect-rules: true` 让主上游和 fallback 的连接按当前模式及代理规则选路，匹配对象是 DNS 上游的 IP、端口和 TCP/UDP 类型；HTTPS 域名上游还保留其原主机名供域名规则匹配，而非使用本次查询的域名。必须显式设置非空 `proxy-server-nameserver`；它直连解析代理节点域名，避免引导循环。显式 `direct-nameserver` 同样直连，即使地址与主上游相同也保持独立；省略时沿用规则驱动的主上游。内部 DNS 连接不带客户端来源或进程身份，未知/拒绝/不支持的 UDP 代理路径不会转为直连。UDP 截断后重新按 TCP 规则选路；规则驱动的网络尝试最多 8 项，与引导和其他 DNS 角色共享原有 16 项总额度。

`fallback` 支持同样的 UDP/TCP/HTTPS/TLS 上游和 `fallback-lazy-query`，`fallback-filter` 已接 GeoIP、IP CIDR、domain 与本地 GeoSite；GeoSite/domain 命中直接选择备上游，不作为应答 IP 排除条件。默认活动 GeoIP 为 CN，需要运行目录内有效数据库；`geoip: false` 或 `geoip-code: LAN` 免库。主答含至少一个 IP 且所有 IP 均合格时保留完整主答；强制域名、无 IP、任一 IP 拒绝或主查询失败时取完整备答，备答失败不恢复被拒主答。显式 proxy/direct 列表即使与主列表相同也不继承 fallback，省略才继承。两组各最多8上游，共享16次网络尝试和5秒总期限。空 fallback 不编译过滤语义或读取其资源，解码后存储预算仍生效；未列出的其他高级 DNS 策略未开放。服务仍限 IN 类请求。

本地 GeoSite 使用 `-d` 目录的 `GeoSite.dat`（文件名 ASCII 忽略大小写；存在多个别名时按实际名称词典序选择）。顶层规则写作 `GEOSITE,category,target`，DNS policy key 写作 `geosite:category,other@key`，逗号为 OR；`fallback-filter.geosite` 为 selector 列表。`!category@key` 反选满足属性筛选后的集合；多个 `@key` 为 AND，只检查 key 存在，值为 false 或整数0仍算存在，`@!key` 是字面属性名。类别/属性名沿 Go Unicode EqualFold；Plain/Regex 对原始 host 默认大小写敏感，Full/Domain 使用 Go 单标量小写。DNS、HTTP、SOCKS 各入口的域名规范化仍先于匹配，不能由原串 matcher 推导所有入口都保留原始大小写和尾点。

顶层规则和启用 DNS 合计最多64个不同 raw selector；源文件最多64MiB、catalog 保留预算32MiB，详细正则和记录边界见 [ARCHITECTURE.md](ARCHITECTURE.md)。正常启动/完整重载先准备所需 catalog，缺文件、缺类别、坏库或不支持正则使启动/候选失败；失败候选保留现役运行代。DNS禁用及空 fallback 不激活各自 selector；没有引用时不扫描目录或读取库。`geosite-matcher` 仅接受缺省、空或 `succinct`，`mph` 与其他 matcher 明确拒绝；不自动下载或定时更新 GeoSite，classical provider GEOSITE 仍不开放。启用 Fake-IP 时，`fake-ip-filter` 的 GeoSite selector 也计入同一资源预算。

Fake-IP 本批仅合成 IPv4 A，默认范围 `198.18.0.1/16`，从 `.4` 顺序分配；命中合成策略的 AAAA/HTTPS/SVCB 返回空应答，其余类型及被过滤域名走真实上游。`fake-ip-filter` 支持精确域名、单标签 `*`、前导 `.`、`+.` 和 `geosite:` selector，黑白名单模式为 blacklist/whitelist，另支持 `rule-set:provider1,provider2`。规则集名称大小写敏感，`@`/`!`为名称字面内容，第二个冒号后的段忽略。仅支持现有domain/classical provider，拒绝IPCIDR provider；最多64个不同引用，资源必须在服务前准备成功。Classical以域名/TCP/零端口匹配已有规则，不解析目标IP或获取进程；普通域名、GeoSite和rule-set取OR后统一应用黑白名单，动态更新重新匹配且不删除已有reverse映射；仅启用 Fake-IP 时绑定 GeoSite 资源，normal/redir-host 不要求库。兼容 Go 的前缀大小写、逗号 OR 及第二个冒号后内容忽略规则；每条源文本最多253B、最多1024条，启用 DNS 的 malformed selector 仍严格拒绝。池最多 1000 条且不超过网段可用地址数，正反查刷新同一 LRU，DNS TTL 不使映射过期。DNS 响应与 TCP/UDP 路由共享同一池，路由先恢复域名再匹配规则/发送；整个配置 CIDR 内的未知地址均拒绝，不能回退 DIRECT。

`fake-ip-filter-mode: rule` 使用有序规则，首个命中的动作决定是否合成，未命中或列表为空默认 fake-ip。支持 DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD、DOMAIN-REGEX、DOMAIN-WILDCARD、GEOSITE、RULE-SET、MATCH；RULE-SET 和 GEOSITE 各接收一个原样 payload，不采用黑白名单 classifier 的逗号 OR 或冒号截断。普通域名规则保留查询大小写、payload 转小写，正则默认忽略 ASCII 大小写；这些行为按固定 Go 参考对照。示例：

```yaml
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver: ['udp://127.0.0.1:1053'] # 本地 DNS 上游示例
  fake-ip-filter-mode: rule
  fake-ip-filter:
    - 'DOMAIN-SUFFIX,internal.test,real-ip'
    - 'DOMAIN-REGEX,^(api|www)\.example\.test$,real-ip'
    - 'MATCH,fake-ip'
```

rule 源最多1024条、每条4096B、合计1MiB，活动 provider 最多64个；全部规则和引用在 Fake-IP 池/持久化 IO 前校验。provider 每次查询固定同一资源版本，重复引用仅匹配一次，下次查询能看到更新；资源不可用或匹配越限会返回错误，不能降级成真实 DNS 查询。正则复用独立的有界 fancy-regex 适配，支持常用 lookaround/后向引用，明确拒绝 Unicode 模式、变长 lookbehind、前向/自引用等未对齐语法，不表示完整 regexp2 支持。启用 normal/redir-host 时只校验过滤语法与正则 profile，不绑定过滤资源；禁用 DNS 仍保持惰性。IPv6 Fake-IP 与自动地理资源下载未实现。

`profile.store-fake-ip: true` 将同一有界池保存到运行目录的 `fake-ip-cache`，文件限 512 KiB；启动严格加载并验证写入，缺失文件可新建，坏缓存或 IO 失败阻止启动。唯一 writer 每 5 秒合并变化，使用同目录临时文件、同步和原子替换，正常停止服务后最终保存；不逐请求写盘。`-t` 不读取 hosts/缓存或验证写权限。持久化格式为 Rust 本项目版本化快照，不读取 Go 的 bbolt 缓存文件；选择持久化见当前 controller 批次，IPv6 Fake-IP及其他未列的 DNS 缓存能力仍待实现。

日志统一放在 `config.yaml` 的 `log` 配置段：

```yaml
log:
  log-level: warning
  log-file: logs/core.log
  log-max-size: 1048576  # 字节，64 KiB..1 MiB
  log-max-backups: 2     # 0..32，不含活动文件
```

旧顶层 `log-level`、`log-file`、`log-max-size`、`log-max-backups` 继续兼容；同时配置时，`log` 下的非 null 同名字段优先。CLI 的完整 PUT/SIGHUP 支持级别、路径、大小及备份数热更新；级别在事件产生时过滤，排队记录使用 worker 实际写入时的目标，成功响应不会排空或重新过滤队列。缩小大小/备份数在下一次非空写入或轮转时生效，不立即截断既有文件或清理全部旧备份。日志文件及数字备份不得与配置、provider、缓存、GeoIP资源或其目录命名空间冲突；拒绝叶子软链接、硬链接和特殊文件，允许父目录软链接。`PATCH /configs` 现支持独立修改 `log-level`，用法见上方控制面说明。

合并后的日志路径未设置、为空或为 null 时使用 `<运行目录>/mihomo.log`；相对路径按 `-d` 运行目录解析（默认 `.`），父目录按需创建。路径禁止控制字符且最多 4096 字节。默认按 1 MiB 切分，保留两个数字备份 `mihomo.log.1`、`mihomo.log.2`；`log.log-max-backups: 0` 只保留活动文件。正常 I/O 下默认文件容量合计约 3 MiB。切分按字节进行，记录或 UTF-8 字符可能跨文件；既有超限文件在下一次写入时轮转，原内容可能超过当前限制。同名数字旧备份在轮转时按保留数量清理，旧的按日命名文件不自动迁移。

日志使用 `tracing` / `tracing-subscriber` 格式化和过滤，`tracing-appender` 提供 1024 条有界异步队列，`file-rotate` 负责大小切分和备份清理。队列满时丢弃日志，不阻塞数据转发；条数限制不等于内存字节上限。日志目录、文件打开或备份路径检查失败会阻止启动；`-t` 只校验配置，不创建日志文件。正常退出由库的 guard 请求有限时排空。运行期 I/O 故障沿用上游行为，可能丢失日志；本批不承诺存储故障后自动退出、恢复或严格容量保证。不同进程须使用不同文件，不与外部 logrotate 共同管理同一文件。验证范围见 [COMPATIBILITY.md](COMPATIBILITY.md)。

mixed/HTTP/SOCKS 与透明 TCP 共用 256 个连接额度。协议探测与 SOCKS 握手共 15 秒，HTTP 每次请求头读取另有 15 秒期限；原始首部上限 8 KiB/64 字段，HTTP 兼容适配额外使用约 16 KiB 有界缓冲。共享 Hickory 地址解析每角色最多 16 项在途工作，单查询 5 秒、最多 64 个结果；DNS 服务最多 32 个请求和 16 个 TCP 客户端，显式上游各角色共用最多 16 个网络尝试、每角色最多 8 个端点。调用者取消不能绕过工作额度。拨号最多两个错峰尝试，DNS/拨号/出站握手期限共 10 秒，HTTP 上传不套用整个请求的总时限，正文由背压控制流式传输。不支持的代理节点保留名称、记录固定隔离原因，选中时失败，绝不静默直连。未实现代理组策略会明确拒绝；REDIR、TPROXY与TUN仅在上文明确的私有拓扑范围验收。其他 UDP 代理出站、https 绝对 URL 转发、尚未列出的加密代理协议、proxy-provider、完整控制面和完整 OpenWrt 验收仍待后续批次；HTTPS 可通过 CONNECT 传输。

HTTP代理出站（含既有TLS包装）接受任意2xx CONNECT成功，最多跳过8个非101信息响应；累计响应头限8KiB。最终头后的数据立即进入隧道，Content-Length/Transfer-Encoding不作为正文framing。101和最终非2xx仍拒绝；固定Go只认200，这些增强按Rust独立合同验证。

SOCKS5 UDP 随认证 TCP 会话建立独立临时端口，与 TPROXY/REDIR/TUN UDP 共用默认/硬上限 64 个关联/流额度，空闲 60 秒回收。客户端 IP 必须与 TCP 对端相同，首个合法数据报固定来源端口；只接收已发送目标的回包，目标记录最多 64 条。每关联的 DIRECT 路径最多三个 64 KiB 堆缓冲，逐数据报重评规则和 select，坏包、拒绝和未支持的代理目标静默丢弃。支持 IPv4/IPv6、域名及空载荷；不支持 SOCKS UDP 分片或 HTTP CONNECT-UDP。TCP 关闭、服务关闭和取消都会释放 UDP 端口与额度。SOCKS5、SS、VMess、VLESS、Trojan 每关联共用最多 4 条 UDP 通道，每槽有 64 KiB 接收缓冲及最多 64 个授权目标；SOCKS5/SS 使用 connected UDP socket；SOCKS5 另持有 TCP 控制连接，SS 不需要控制连接；按活跃时间淘汰、空闲 60 秒回收。代理握手上限 10 秒，失败静默丢弃而不直连。合法下行也更新来源有效期，连续回包不再被最后一次上行后的 60 秒期限切断。

DIRECT和SOCKS5出站的大包能力受外层UDP家族及SOCKS地址封装限制，不能把64KiB缓冲当成wire上限。例如IPv4 SOCKS外层到IPv4/IPv6目标的最大应用载荷分别65497/65485B，其他组合见架构记录。socket只在队列小于131072B时请求增大，保留较大默认值，不改sysctl；超出回包封装能力的整包丢弃，后续正常包继续可用。该能力是Rust独立策略，不能由Go普通包互通推导最大包等价。

Fake-IP UDP 的回复别名也纳入上述四槽：DIRECT 按真实目标与 Fake-IP 别名隔离 connected socket，代理通道缓存键包含别名，避免两个域名落到同一真实端点时互相覆盖。先按真实来源授权，再恢复客户端看到的 Fake-IP；四槽满时按活跃时间淘汰，不能视为无上限 NAT。

透明 UDP 按来源与原始目标的完整地址对隔离流，每流一个串行任务和容量 1 的入站队列；满额/满队列立即丢弃，不逐包建任务。成功上行或经授权下行刷新 60 秒空闲期限；未知 Fake-IP、拒绝和失败不会回退 DIRECT 或改用其他回复源。每 listener 最多复用 64 个 64 KiB 入站载荷缓冲；按当前64流上限，单入口双栈两个 listener 加共享流接收缓冲为 **194×65536B=12.125MiB**；TPROXY与REDIR同时双栈最多4个listener，为 **324×65536B=20.25MiB**。这是按需分配的载荷容量，不含协议/TLS、内核、TUN或其他服务，不是RSS或全进程内存上限。回复 socket 当前采用未 connect 的 `send_to`，与 Go 的 connected socket＋接收入包循环不同；同流连续包、双客户端及延迟回复已在设备loopback-uid/NAT隔离拓扑验证；Rust保持两个Fake-IP别名，Go基线返回首别名的差异单列。LAN/veth和其他部署路径仍需验收。

HTTP/SOCKS5 节点可设置 `tls: true`，支持 TLS 1.2/1.3 和 SOCKS5 UDP 的 TLS 控制连接；UDP 数据仍使用标准 SOCKS5 UDP 报文。默认使用系统证书加内置根进行校验；可显式设置 `skip-cert-verify: true`，握手签名仍验证。HTTP 可用 `sni` 覆盖服务器名，SOCKS5 按 Go 固定使用 `server`。系统信任加载失败会在监听前终止启动，`-t` 不读取信任资源；客户端 TLS 配置共享、禁用会话缓存，16 KiB 发送缓冲限制不代表 TLS 总内存。mTLS 和特殊证书指纹尚未接入；VLESS Reality 使用下述独立传输。

Trojan 节点使用 `type: trojan`、服务器地址/端口和 `password`，始终启用TLS，支持 `sni`、`skip-cert-verify`、`alpn`及 `network: ws` / `ws-opts`。缺省/空密码按Go对空字节求SHA224。默认验证证书，TCP默认ALPN为h2/http/1.1、WSS为http/1.1；`alpn: []`关闭声明，列表最多16项/2048B。WebSocket支持有界early-data；普通client-fingerprint请求回退Rustls，证书pin/mTLS及gRPC等未接线选项仍隔离。

显式 `udp: true` 开启Trojan多目标UDP，复用上述四槽和来源授权。每帧最多8192B；更大的发送拆成独立数据报，8193B会得到8192B和1B两包，不重组。发送最多65527B；拒绝畸形帧、域名回复源和未授权来源。`udp: false`在Rust中拒绝转发；Go基线可能跳过该UDP规则后回退DIRECT，这项差异单列。当前没有Trojan入站或设备运行验收。

Shadowsocks 节点使用 `type: ss`、`cipher`、非空 `password` 与服务器地址/端口。支持经典 `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`，以及 `2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`、`2022-blake3-chacha20-poly1305` 的 TCP 和显式 `udp: true` 出站。SS2022 密码为带 padding 的标准 Base64 PSK，解码长度分别严格为16、32、32字节，不做密码散列或截短；按 Go `StdEncoding` 接受 CR/LF 与非零尾部 padding bits，拒绝空格、URL-safe 和缺少 padding 的编码。AES 可按 `身份密钥:…:用户密钥` 顺序提供最多8个总密钥，即最多7个EIH；ChaCha只接受单密钥。

TCP 保留远端域名，UDP 目标由共享 DNS 解析；连接建立不表示服务端已确认密钥。UDP 与 SOCKS5 共用每关联4条通道预算，无额外TCP控制连接，坏包静默丢弃且不续期，禁用UDP不回退直连。经典AEAD每快照共享约90KiB的有限盐重放过滤器；SS2022每关联只保留两个服务端会话及固定重放窗口。UDP完整wire上限65507B，超限整报丢弃。其他cipher、插件、UOT、smux及额外协议选项仍隔离，SS入站尚未开放；原生Go CLI与独立Go库fixture的互通范围分列于兼容记录。

VMess 节点使用 `type: vmess`、`uuid`，支持 TCP 和 `tls: true`，TLS 可配 `servername`、`skip-cert-verify`。仅支持 AEAD 请求头和 `alterId: 0`，`cipher` 可选 `auto`（默认）、`aes-128-gcm`、`chacha20-poly1305`、`none`、`zero`，可配 `global-padding`；显式 `udp: true` 开放固定目标 UDP 隧道。每个目标占用一个共享 UDP 缓存槽，不复用到其他目标；`none`/`zero` 空 UDP 明确拒绝；AEAD 空包可送达目标，但固定 Go 回程不返回空包，相关送达/恢复行为单独验收。H2/gRPC、旧 alterId 与 authenticated-length 尚未接入，相关节点隔离。

VLESS 支持普通 TCP、常规 TLS，以及 Reality。常规 TLS 无 flow 时支持 TLS 1.2/1.3；设置 `flow: xtls-rprx-vision` 时要求 `tls: true`、`network: tcp`（或省略 network）及 TLS 1.3，TCP 和显式开启的 XUDP 共用通过认证的记录传输。可配 `servername` 和 `skip-cert-verify`，默认校验证书；TLS 认证完成前不发送 VLESS 身份或应用数据。普通 PKI Vision 节点沿用下方示例的 `tls`、`flow`、`uuid`、`servername` 等字段，省略 `reality-opts`。普通 TLS/WSS 的 `client-fingerprint` 是可选元数据：当前默认关闭浏览器伪装，使用原生 TLS，保留 SNI、证书校验和 WebSocket 行为；订阅带有该字段不会因此隔离节点。

Reality 支持无 flow/`xtls-rprx-vision`，必须 `tls: true`，通过 `reality-opts.public-key`、`short-id` 和 `servername` 认证；`client-fingerprint` 使用 `chrome`/`chrome120`（固定 Chrome120）及 `firefox`/`firefox120`。缺省、空值或未实现的指纹（如 `safari`、`ios`）默认回退 Chrome120，不因此隔离节点或记录逐节点告警；这不代表实现了 Safari、iOS、当前 Chrome Auto 或 PQ 指纹。SNI、认证公钥、short-id、证书校验和字段类型仍严格检查。显式 `udp: true` 开放 Command3 XUDP，可在一个通道内访问多个目标。XUDP 空帧在 codec 中保留，固定 Go mux 服务端会丢弃空包，空包回显不计为互通通过。Vision＋WS、普通 TLS 的显式 ALPN、H2/gRPC 和 packetaddr 等无法安全降级的功能仍隔离；本批不提供 VMess/VLESS 入站。

```yaml
proxies:
  - name: reality-example
    type: vless
    server: proxy.example
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811 # 替换为服务端身份
    tls: true
    servername: camouflage.example
    client-fingerprint: chrome120
    flow: xtls-rprx-vision
    udp: true
    reality-opts:
      public-key: "<服务端的 base64url X25519 公钥>"
      short-id: "<服务端十六进制 short ID，可为空>"
```

上述配置是字段示例，须替换服务器、身份和认证字段。VMess/VLESS 与既有 SOCKS5/SS 共用每关联 4 条 UDP 通道限制及来源授权表；新增协议另有有限帧缓冲，不能将旧 UDP 缓冲估算视为总内存。认证、帧错误或超时丢弃通道，选中失败节点不会直连。

VMess 和无 flow 的 VLESS 可设置 `network: ws`，与 `tls: true` 组合为 WSS；TCP 和显式开启的 UDP/XUDP 共用此传输。`ws-opts` 支持 `path`、`headers`、`max-early-data`、`early-data-header-name`；相对路径自动补 `/`。`?ed=N` 按 Go 覆盖 early-data 设置并使用 `Sec-WebSocket-Protocol`，该 query 字段不发送给服务端；自定义 early header 为空时把 early data 追加到路径。WSS 只声明 HTTP/1.1，SNI 优先 `servername`、非空 WS Host、服务器名，实际拨号仍使用 `server`。Reality/Vision＋WS、V2Ray HTTP Upgrade、WebSocket 压缩及其他不支持选项继续隔离。

```yaml
proxies:
  - name: vmess-wss-example
    type: vmess
    server: proxy.example
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811 # 替换为服务端身份
    alterId: 0
    cipher: auto
    tls: true
    servername: tls.example
    network: ws
    udp: true
    ws-opts:
      path: /proxy?ed=2048
      headers:
        Host: virtual.example
```

握手请求/响应分别限 8 KiB、64 字段；early-data 只取 HTTP 头容量容纳的首段，剩余数据继续用普通帧发送。巨帧流式读取，不按声明长度分配完整消息；不支持的压缩扩展明确拒绝。保留半关闭后尾回复、Ping/Pong 和分片处理；服务停止或取消拥有者会回收握手与 socket。正常客户端 FIN 可以是合法半关闭，不会单凭它中断尚未完成的上游握手，建立阶段仍受 10 秒总期限限制。

## OpenWrt 交叉编译

入口复用已安装的 musl 工具链，默认构建 `aarch64-unknown-linux-musl`：

```bash
rustup target add aarch64-unknown-linux-musl
./build.sh cross
```

工具链发现、显式 linker/CC/AR、产物检查及独立设备验收步骤见 [tools/openwrt-build.md](tools/openwrt-build.md)。入口不安装 SDK、不上传或替换现用服务。已完成 aarch64 musl 静态构建及 miwifi 隔离实例的合成 GEOIP、认证、HTTP/SOCKS/CONNECT 基础运行。详细范围见 [COMPATIBILITY.md](COMPATIBILITY.md)；已补透明入口的设备隔离loopback-uid验收，LAN/veth、Nikki、真实数据库、设备加密透明路径与负载/长稳仍待验收。

前述 DNS/Fake-IP 版本已完成 aarch64 musl 静态构建及 miwifi 隔离 TCP DNS、域名选路、70001B 传输和重启映射恢复。前一 TPROXY 批次已通过Linux cross和设备私有namespace内11项平台测试：主机Release **7,199,840B**、aarch64 musl **7,206,880B**。设备另有6项启动/回滚/自身守卫/DROP专项通过；最终80项loopback-uid/NAT矩阵通过并清理，veth不可用且不计LAN验收。Rust启动单样本DIRECT 4020KiB、SOCKS lane 4028KiB，各4threads，不是负载峰值。设备UDP DNS、完整IPv6/Nikki接管及负载长稳仍未验收。

## 许可

GPL-3.0-or-later，与上游 mihomo 一致。
