# 兼容矩阵（mihomo-rust）

当前能力摘要见 [README](README.md#当前能力与使用边界)。本文件保留逐批验收历史：早期矩阵、测试数量及“本批/尚未实现”描述属于对应时点，当前实现与验证范围以最后相关章节为准。后续通过不自动关闭前批失败，也不能把旧设备验证外推为当前产物的生产验收。

本文件如实记录 mihomo-rust 相对 Go mihomo / mihomo-cpp 的支持与验收状态。所有“对齐”结论必须同时通过：配置语料测试、协议 wire format 测试、Go/Rust 差分或互通测试以及 OpenWrt 目标机资源测试。仅能解析字段不计为功能已完成。

区分四个层级并如实标注：**用例已编写** / **定向验证通过** / **全量回归通过** / **真实 Go 互通通过**。当前处于 0.1 TCP/UDP 运行时切片阶段；主机回归通过不代表完整 Go 兼容或设备验收完成。

## 当前状态（2026-11-14）

本轮接入 Fake-IP 黑白名单中的 `rule-set:`：复用 domain/classical 规则资源，支持 inline/file/HTTP 及既有 domain MRS，动态发布后重新匹配过滤，兼容重载保留活跃池、游标及旧地址反查。前缀忽略大小写，provider 名原样匹配；普通域名、GeoSite 与规则集 OR 后统一应用黑白名单。`rule` 模式仍明确拒绝。

最终门禁 **2236项 Rust（61 suites，0失败/忽略）**、Python **636项**、五库 **ASan/TSan各1287项（无报告）**、Release/ARM64 musl通过；新功能 **27组Go/Rust共同场景、5组启动拒绝对照、1项Rust保旧策略**通过，相关七工具回归及CLI3项通过。musl静态主程序 **13,888,704B（约13.25MiB）**。Go在未持久化重载时会重用旧地址，独立源码/运行观察与Rust强策略分列，原失败完整保留；没有部署或设备运行验收，历史未解决项不关闭。详见[兼容记录](COMPATIBILITY.md)。

前一批让同一运行代的代理与加密 DNS 复用 TLS 客户端配置：按启用功能合并验证需求，DNS 始终验证证书，代理 skip-verify 独立；失败缓存、候选隔离和取消均有边界验收。先完成信任初始化再进入 DNS 缓存 IO，普通节点/禁用 DNS/Reality 本身不触发原生信任。复用现有 rustls Arc 配置，没有新增依赖。

`./build.sh check` **2217项 Rust（61 suites，0失败/忽略）**、相关四库 **ASan/TSan各1090项（无诊断）**、Release、十个本地互通工具及 CLI **3项**通过。ARM64 musl 静态主程序 **13,880,496B（约13.24MiB）**。本轮仅验证了共享行为与兼容边界，尚未量测启动耗时/峰值RSS；测速/API/资源下载的TLS owner仍独立。未部署或访问路由器，历史失败未关闭，迁移继续进行；证据见[兼容记录](COMPATIBILITY.md)。

前一批完成实现质量 review 的五项修复：WebSocket 握手双向唤醒、安全配置/重载诊断、出站能力查询集中、DNS 端点共用语法和 DNS 服务循环可读性。新增纯叶包复用既有 URL 与 PKI 类型；重载接口及正常配置接受范围保留。后续架构收敛建议见 [架构记录](ARCHITECTURE.md)。

最终 `./build.sh check` **2205项 Rust（61 suites，0失败/忽略）**、Release、相关六库 **ASan/TSan各1259项（无诊断）**、八组本地互通工具和 CLI **3项**通过；ARM64 musl 静态主程序 **13,880,688B（约13.24MiB）**。仅本轮所选检查全绿，历史 TSan、SS2022 夹具及 TUN helper.pid 失败未关闭；Python设施本轮未重跑。按要求未访问或部署路由器，未进行本轮 OpenWrt 运行验收，迁移仍在进行。详见[兼容记录](COMPATIBILITY.md)。

前一Fake-IP GeoSite批次：本地selector黑白名单、运行代隔离及持久化前资源绑定已接线。Rust门禁2169项、Python619项、Release/ARM64 musl、四库ASan1060项通过；新增Go/Rust88组共同对照、主机CLI5项通过。**整体验证未全绿**：TSan1058通过/2失败并有2处errno竞争；扩展SS2022为116严格通过/1项Go库夹具在就绪前退出，原因未知且未重跑。musl静态主程序13,717,240B（约13.08MiB），本批不部署、不做OpenWrt运行验收；各层范围及原始失败见文末。

前一本地GeoSite批次：顶层GEOSITE、两种DNS policy/direct-follow与活动fallback已接线，默认succinct四类型及显式受限Go正则子集；仅编译引用selector。最终Rust门禁 **2143项（58 suites，0失败/忽略）**、Release通过；原生Go/Rust **146组共同对照、2项Rust资源策略**通过，另14工具范围见文末（单位不混加）。Python **603项中602通过、1失败**，既有TUN supervisor未发布helper.pid的原因未知，诊断单项通过不关闭原失败。相关八库ASan/TSan各1324项无诊断通过，ARM64 musl静态构建通过（13,716,456B）；没有GeoSite设备操作或运行验收，整体验证仍非全绿。classical provider/fake-IP GeoSite与mph仍拒绝，下载/更新未实现，整体迁移未完成。

前一SS2022批次接通三method的TCP/UDP出站及AES最多7个EIH；Rust门禁2097项、Python583项、相关四包ASan/TSan各945项、Release与ARM64 musl静态构建通过。SS2022互通117项严格、6项Rust策略通过，另19项观察；原生Go CLI和独立Go库fixture分列，设备及Rust入站未验收。以下历史批次的数字和设备范围保留各自时点，最新结果见文末。

动态容量与探测退休的本批行为见文末同名章节；下列历史批次的固定容量、旧后台排空及验收数字保持各自时点，不表示该 Rust 扩展已取得 Go 原生等价或设备运行验收。

最新RULE-SET运行时批次：workspace **1435项Rust**、**312项Python**、六包ASan/TSan各**669项**通过，Zstd C解码代码继续显式插桩；workspace Release与ARM64 musl构建通过。inline/file/http规则集初载、更新、缓存、TCP/UDP路由与API已接线；主机Go/Rust **TCP 34组、UDP 12组共同严格对照**通过，另有Rust策略6项及Go差异观察。miwifi私有namespace **79项库测试＋11项真实CLI功能检查**通过，生产核心、配置和宿主网络保持不变并完成清理。musl主程序 **10,215,904B（约9.74MiB）**，CLI单样本RSS7520KiB/5threads；非生产Nikki/LAN、真实代理节点或负载长稳验收，详见末节。

最新普通DNS fallback批次已完成配置、服务/内部角色与资源初始化接线：**1189项Rust、300项Python、十二包ASan/TSan各795项**通过，Release/musl与Linux严格clippy通过。固定二进制主机Go/Rust **64组共同严格对照**，原DNS190/GeoIP122/TCP80严格回归通过；miwifi私有CLI五条路径各UDP/TCP/HTTP、两项资源启动策略及Linux库**497项**通过，两轮清理与宿主网络不变。musl主程序**9,097,088B（约8.68MiB）**。仅普通literal-IP UDP/TCP fallback，非生产Nikki或完整DNS兼容，证据与局限见末节。

本批 Linux REDIR TCP＋同端口透明UDP已接线并通过最终私有内核矩阵：**88次功能尝试、76共同严格/13Rust策略/6Go观察**，另**2项Rust地址族回归**；全部身份清理及宿主网络指纹不变通过。最终473项冻结输入的门禁**1057项Rust、207项Python、十包ASan/TSan各604项**通过，Linux库493项与独立probe12项通过，固定主机产物普通12个Go工具1752严格/59Rust策略/4Go控制面观察通过。musl主程序8,701,592B，SHA256 `bfa2052618c0a5617958036e9028c8dad94e7b458ae5af51b5302486f5dd85ba`。UDP NAT-only的4项是supported=false诊断；生产Nikki/LAN/真实加密节点/长稳仍未验。最终证据及历史失败见末节。

前一已验提交 `dd7f932` 合并基本TUN与Reality惰性兼容选项，**1036项Rust门禁、172项Python设施、ASan/TSan各583项**通过。固定产物12工具分项回归1752共同严格/59Rust策略/4Go控制面观察通过，初轮Go UDP超时仍未归因。miwifi私有namespace完整TUN矩阵与MTU1280边界退出0，范围限loopback UID拓扑下DIRECT/SOCKS、`stack: mixed`基本用户态TUN；尚无LAN/veth、生产Nikki接管、实际加密节点或长稳结论。该TUN/Reality旧产物不包含本批REDIR改动，两批证据分开记录。最终范围、完整SHA、统计及历史失败见末节。

前一controller阶段的基础控制 REST、手动选择/持久化、rule/direct/global 和真实 HTTP/HTTPS HEAD 探测已接线。该阶段 **940 项 Rust 门禁、68 项 Python 设施**通过；主机/musl Release、Linux严格clippy、八包 ASan/TSan 各 **476 项**通过。固定产物 Go 验证为旧11工具1512共同严格/47Rust策略及控制接口176共同严格/12Rust策略/4Go策略观察，共 **1688共同严格、59Rust策略、4Go观察**；Go自身组集合顺序设施失败与修后结果分别保留。miwifi 私有实例 **8组短测通过**，真实3次HEAD、正常退出与同端口重启恢复选择，已清理；无生产Nikki切换，不能据此称UI/WS/重载或完整Nikki兼容。

前一Linux顶层TPROXY批为 **875项Rust测试**与fmt/clippy、Linuxcross/严格clippy、设备平台11项＋启动专项6项、Python57项、11个普通Go工具1512严格/47策略通过。设备私有namespace **loopback-uid/NAT矩阵80项通过**（76共同严格、2Rust策略、2Go观察），退出0并清理；不包括LAN/veth、Nikki接管或设备加密透明协议。该批六包ASan/TSan各 **388项通过**。中途两项process原3秒断言偶发失败及未明根因保留，测试只增强失败诊断，未改变阈值或产品实现；后续通过不等于历史原因已修复。

上一 DNS/Fake-IP 批次修后850项Rust、34项Python设施、Release/musl、Go DNS190/190、ASan/TSan各352项及miwifi隔离TCP DNS/Fake-IP选路传输/重启短测通过，不覆盖新透明路径。该DNS批普通10工具992严格/15策略通过，VMess仅在诊断条件通过，未合并称其普通整轮通过。后续普通VMess520/32通过，不解释或关闭历史失败。该DNS阶段未验设备UDP；后续 `dd7f932` 已验私有TUN的TCP/UDP DNS劫持，生产IPv6/DNS接管与负载长稳仍未验收。

| 领域 | 能力 | 状态 | 说明 |
|---|---|---|---|
| 运行时/工具链 | Cargo workspace、Tokio、fmt/clippy/test 门禁 | 🟡 主机全量回归通过 | 本批2143项Rust、Release、八库ASan/TSan各1324项及ARM64 musl构建通过；Python603项中1失败，原因未知，整体验证非全绿；历史TSan问题及设备范围另列 |
| common | FlowMetadata、Network、Destination、BoundedBuffer | ✅ 定向验证通过 | 12 项测试；容量检查、紧凑、复用，source_port/with_source_addr |
| config | Go 顶层 port/socks-port/mixed-port/tproxy-port/redir-port、tun、controller、mode、认证、节点和 select 组 | 🟡 主机全量回归通过 | 本批128项config库测试；TUN仅Linux基本子集，三mode大小写规范化、secret/CORS与profile；4MiB文档上限及集合容量，旧general嵌套拒绝；rule-provider已接线；非空proxy-provider等明确拒绝，其他未建模顶层仍有容忍范围 |
| config | DNS/profile 子集 | 🟡 主机全量回归通过 | normal/fake-ip/redir-host、普通 IP 上游/角色、IPv6 真实解析选项、filter、store-fake-ip；Vec<String> 严格拒绝数值/bool，未支持选项明确拒绝 |
| app | 启动全部必需 listener、编译完整快照、-t/-v、信号关闭 | 🟡 主机全量回归通过 | 本批主机193项app库及进程/controller集成通过，Linux provider相关app库38项另验；必需资源失败回滚已绑端口，TUN/显式入口共享配额；-t不绑定/读缓存，-v不读配置 |
| 日志 | tracing + file-rotate 大小滚动 | 🟡 主机验证通过，设备待验收 | 开源库直接负责大小切分/数字备份；默认 1 MiB / 2 备份，支持路径和保留数量配置；1024 条异步队列，满时丢弃。正常 I/O 按字节切分；日志级别和第三方过滤保持不变，异常存储故障不保证日志完整或自动退出 |
| inbound | mixed、HTTP CONNECT、SOCKS4/4a/5 TCP | 🟡 主机全量回归通过 | 77 项值握手测试，另有运行时端到端测试；纯 HTTP/SOCKS 端口拒绝异类协议；成功应答时机/BND/HTTP 版本已对齐下述固定 Go 契约 |
| inbound | HTTP absolute-form forward、keep-alive、101 Upgrade | 🟡 本地真实 Go 互通通过 | Hyper 流式 body、chunked/trailers、Host 选路、认证缓存及取消；不支持 https 绝对 URL；资源策略差异单独记录 |
| inbound | SOCKS5 UDP ASSOCIATE | 🟡 本地真实 Go 互通通过 | 已接入 mixed/SOCKS 认证、规则/select → DIRECT/REJECT/SOCKS5/经典 SS/SS2022/VMess/XUDP；双栈/域名/空报文；32 关联、60 秒空闲、客户端及上游源过滤 |
| inbound | Linux TPROXY TCP＋UDP，同端口原始目标入口 | 🟡 设备隔离内核路径与Go对照通过 | 前批设备平台11及启动6项、loopback-uid/NAT矩阵76共同严格＋2Rust策略＋2Go观察通过；非LAN/veth/Nikki或加密透明验收；TUN与本批REDIR单独列示 |
| inbound | Linux REDIR TCP＋同端口透明UDP | 🟡 私有内核路径与Go对照通过 | 双栈TCP NAT REDIRECT＋UDP TPROXY，76共同严格/13Rust策略/6Go观察，另2项地址族回归；原始目标失败不回退，必需绑定原子回滚；UDP NAT REDIRECT未支持；非LAN/veth/Nikki/真实加密节点或长稳验收 |
| inbound | Linux TUN基本TCP/UDP、DNS劫持、本地ICMP echo | 🟡 私有内核矩阵与Go对照通过 | dd7f932/2af694…，loopback UID下DIRECT/SOCKS、stack:mixed；MTU9000完整224次尝试/168共同严格，MTU1280边界48次/16共同严格；Rust过MTU回包已验，Go未验；非生产/LAN接管、自动路由、设备分片重叠或IPv6扩展头验收 |
| auth | 用户名/口令、HTTP Basic | 🟡 已接入 TCP/UDP 会话 | 21 项测试及运行时认证用例；Debug 隐藏配置凭据，错误不回显认证项 |
| outbound | 注册表、普通 SOCKS5/HTTP CONNECT、TunnelStream | 🟡 主机全量回归通过 | 75 项测试；凭据/自定义 HTTP headers、早到下行重放、错误码及下述有界CONNECT响应序列；mTLS/pin/未知协议/额外语义固定原因隔离，选中失败而不直连 |
| outbound | 普通 SOCKS5 UDP ASSOCIATE | 🟡 本地真实 Go 互通通过 | 仅显式 udp:true；支持认证/异端口 BND/未指定地址/双栈，域名 BND 为 Rust 扩展；每关联 4 条 LRU 通道，取消/EOF/空闲回收 |
| outbound | HTTP/SOCKS5 TLS、SOCKS5 UDP 的 TLS control | 🟡 本地真实 Go 互通通过 | ring + rustls/Tokio；TLS12/13、HTTP SNI、默认 roots、skip-verify 保留签名检查；mTLS/pin/uTLS 尚未实现 |
| outbound | 经典 Shadowsocks AEAD TCP/UDP | 🟡 本地真实 Go 互通通过 | 三 cipher，9 组独立 codec 测试及 core/relay 验收；仅显式 udp:true；bounded replay 和 fail-closed 策略单列 |
| outbound | VMess AEAD TCP/TLS 与 UDP | 🟡 本地真实 Go 互通通过 | 13 组独立 codec 测试，alterId0、五种 security/global-padding；UDP 固定目标，route+target 缓存，真实 Go 结果见阶段记录 |
| outbound | VLESS TCP/TLS、Reality、Vision、XUDP | 🟡 本地真实 Go 互通通过 | VLESS 30组、Reality 12组独立测试；固定Chrome120/Firefox120，Reality惰性ALPN列表/PQ布尔字段不改变profile或添加PQ；普通PKI TLS13+Vision已接线；Vision+WS、实际PQ/Auto/133仍未支持，互通及历史失败见阶段记录 |
| transport/outbound | VMess/VLESS WS、WSS 与 early-data | 🟡 本地真实 Go 互通通过 | 无 flow 的 VLESS/VMess TCP 与 UDP/XUDP；HTTP/1 ALPN、Host/SNI、partial ED、stream framing；原生/本地适配设施与独立策略分列，下文有验收边界 |
| outbound | DIRECT、REJECT、REJECT-DROP | 🟡 已接入 TCP/UDP | DIRECT 支持共享异步地址解析；REJECT 成功握手后 EOF，REJECT-DROP 60 秒可取消延迟；普通 HTTP 延迟后 502；UDP REJECT/DROP 都静默丢弃 |
| transport | 泛型中继、有界跨监听器共享配额、取消与显式停机 | 🟡 主机全量回归通过 | 本批98项主机库测试、119项Linux库及独立probe12项，非Linux透明bind拒绝；Linux透明socket/cmsg与TUN基本路径另有私有设备证据；含DNS完整消息/资源/角色解析、WS、普通Vision TLS13、部分写入/背压/半关闭与停机清理；REDIR本批私有内核范围另列 |
| protocol | SOCKS4/5、HTTP CONNECT、HTTP forward/body framing | ✅ 定向验证通过 | 合计 144 项；握手与 body 边界观察已接线，HTTP runtime framing 主要由 Hyper 承接 |
| rules | MATCH、DOMAIN/SUFFIX/KEYWORD、IP-CIDR/6、SRC-IP-CIDR、GEOIP/LAN、GEOSITE、no-resolve | 🟡 已接入 TCP/UDP | 41 项测试；无分配匹配、Unicode 后缀边界；按规则顺序触发目标 IP 解析，保留解析结果供 DIRECT 使用 |
| routing | 有界组图、select/url-test/fallback/load-balance、隐式GLOBAL | 🟡 主机及Linux设备定向通过 | 256用户组/16384用户边；自动组定时HEAD健康检查、容差/顺序/哈希/RR/sticky策略，TCP/UDP能力过滤；全部失败拒绝；静态成员，proxy-provider/lazy未支持；未验真实节点自动切换 |
| core | 规则/RouteId/注册表/组图/连接设置同代构建 | 🟡 已接入 TCP/UDP | 三mode每入口一次原子读取、强制节点不绕过Fake-IP保护、选择缓存与并发保存；隔离节点不直连；TCP连接追踪按下节限定范围接入，重载与UDP追踪待接入 |
| sniff | TLS SNI、HTTP/1与HTTP/2 authority | 🟡 主机 Go/Rust 对照通过 | rustls/httparse/hpack；H2仅明文prior-knowledge，透明/TUN共享适配器仅主机库测试；不含QUIC、H2代理传输或设备运行验收 |
| DNS 客户端 | 有界共享地址解析、UDP/TCP、取消关闭 | 🟡 主机全量回归通过 | Hickory 0.26.3；每角色 16 查询/5 秒/64 结果/cache0；显式 main/proxy/direct，跨角色 16 个网络尝试 |
| 加密DNS上游 | HTTPS DoH、TLS DoT | 🟡 主机Go/Rust对照通过 | DoT默认853、强制证书验证、各角色/策略/fallback与规则拨号；字面UDP/TCP根引导，查询独占连接；DoQ、证书覆盖、连接复用和设备验收未支持或未完成 |
| geodata | 本地 MMDB GEOIP、LAN、GeoIP2/sing/Meta | 🟡 本地真实 Go 互通通过 | 18 组资源/格式测试；TCP/UDP 接线；64MiB 原始文件、每解码 65536 步/1MiB payload、256 Meta 标签；非全库预校验 |
| DNS/Fake-IP | 普通 UDP/TCP 服务、IPv4 合成/反查/filter/持久化 | 🟡 本地Go与隔离设备路径通过 | 本批DNS包主机36项/Linux40项及core/app接线；Go DNS190/190、旧设备TCP持久化短测；dd7f932私有TUN矩阵已验双栈TCP/UDP劫持；1000条/512KiB快照/5秒单writer；IPv6 Fake-IP及生产DNS接管仍未实现或验收；普通cache及DoH/DoT见后续批次 |
| storage | 手动选择持久化 | 🟡 本地Go与设备重启短测通过 | 默认store-selected=true，当前仅controller启用时初始化；独立512KiB/257记录缓存，5秒合并与正常停机保存；失败不回滚live选择，非Go bbolt兼容 |
| 控制面 | 认证/CORS、查询、手动切换、mode、指定节点/组HEAD | 🟡 本地Go与设备基础短测通过 | 本批33项主机/37项Linux API库测试；真实强制节点路径与verified HTTPS，历史/取消/并发有界；设备为HTTP合成路径，UI/WS/遥测/重载/通用storage仍501 |
| 控制面 | TCP连接REST快照、累计字节与实际关闭 | 🟡 本地Go与设备私有验收通过 | SOCKS4/5、HTTP/CONNECT/101、透明TCP/TUN共用路径；同次真实链、按成功应用IO计数、有界注册表；UDP/内部DNS连接、WS与traffic/memory流、GeoIP/ASN/进程路径等采集仍未接线，限定范围见末节 |
| geodata/rules/DNS | 本地GeoSite.dat、顶层GEOSITE、policy与fallback | 🟡 主机真实Go共同对照通过 | 146组共同对照、2项Rust资源策略；只编译引用selector，默认succinct四类型/受限Go正则，32MiB保留预算；设备未验收，完整边界见文末 |
| proxy-provider/geo | 动态代理成员、GeoIP.dat、地理资源下载 | ⬜ 尚未接线 | 非空proxy-provider、geodata-mode:true明确拒绝；classical provider GEOSITE仍拒绝；fake-IP本地GeoSite由后续独立批次接入，不能推导动态资源已支持 |
| rule-provider | inline/file/http、YAML/text/MRS、RULE-SET、初载/刷新/API | 🟡 本地Go对照及设备隔离验收通过 | TCP 34组/UDP 12组共同严格；按流pin、classical懒DNS、src/no-resolve、缓存事务与资源预算；设备库79项＋CLI11项。明确Go策略差异、元数据轮询与串行IO边界，非生产/负载长稳 |
| rules | PROCESS-NAME | 🟡 主机及Linux设备定向通过 | Linux本机TCP/UDP来源查询，未知及转发来源继续后续规则；miwifi真实本机socket识别2项通过；ASCII忽略大小写，非Linux平台查询、完整Unicode及缓存未实现 |
| outbound | Trojan TCP/UDP、TLS/WSS、early-data | 🟡 本地真实Go互通通过 | SHA224复用sha2，TLS默认验证、ALPN有界、多目标UDP显式开启；8192B帧与大报文独立拆包，Rust拒绝udp:false回退；52严格/2策略/2Go观察，设备及Trojan入站未验收或未实现 |
| outbound | SS2022 TCP/UDP | 🟡 本地Go CLI及独立Go库互通通过 | 三method、AES最多7个EIH；原生CLI单用户54严格，独立Go库63严格（含EIH36）；另6Rust策略/19观察；原生CLI EIH、Rust SS入站及设备未验收 |
| OpenWrt | aarch64 musl构建与隔离设备基本运行 | 🟡 构建及私有内核矩阵通过 | 本批bfa205…/a6b153…完成REDIR私有内核矩阵、地址族回归及清理；miwifi旧HTTP/SOCKS/CONNECT/GEOIP、TCP DNS/Fake-IP持久化及TPROXY短测保留；dd7f932/2af694…通过loopback UID的TUN完整/MTU1280矩阵，含双栈基本TCP/UDP与DNS劫持；旧54平台/3启动专项另属原阶段；LAN/veth/Nikki、生产IPv6/DNS接管、设备TLS/真实加密节点/真实数据库及负载长稳未验收 |

## 固定 Go 基线与已知差异

参考提交：MetaCubeX/mihomo `ac017cdd246ce8bd547653d927e7bf77d7ee73d5`。本批已取回该提交并核对源码，不将 cpp 的行为视为 Go 的完整规范。

- SOCKS5/HTTP CONNECT 先成功应答再拨号、SOCKS5 入站 BND、HTTP/1.0/1.1 版本及 REJECT/DROP 契约已修复并有 80 项 TCP 工具用例覆盖；此前切片的差异保留在历史记录中，不再是当前行为。
- HTTP 工具的 30 项严格用例覆盖真实转发和取消；3 项观察仍不同：Go 接受测试中的 16 KiB 首部而 Rust 返回 431；Go 混合 `Connection: X-Hop, close` 路径泄漏命名字段而 Rust 剥离；Go 升级半关闭无法交付尾回复而 Rust 可交付。它们明确记录为资源策略/安全/能力差异，不算“差分相同”。
- 默认 localhost hosts → 127.0.0.1 在规则前填入 IP，no-resolve 可匹配；顶层自定义 hosts 已接入，格式、别名、通配符与本批验收边界见文末。IP 规则沿用首地址策略；未被 IP 规则固定的域名拨号可有界回退地址，但不具备完整 IPv6/NSS/mDNS 策略。
- 非 UTF-8 认证/域名、部分 malformed wire 输入等仍有显式收紧。控制 API、完整DNS策略及设备资源验收尚未完成，不据已验普通DNS/本地互通宣称完整Go兼容。
- TPROXY将原始来源IP/端口写入metadata并在消费应用字节前执行Fake-IP/规则。UDP按(source,original-destination)隔离，32流/60秒/单槽队列是Rust资源策略；回复socket未connect、仅send_to，与Go connected socket＋接收入包循环不同，连续包/双客户端/延迟回复已在设备loopback-uid/NAT矩阵验证；LAN/veth、Nikki和设备加密透明协议仍待验。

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
- 第十批及之前尚未执行 Go/Rust 互通；最新批次见下文。仍未执行 musl 交叉构建、sanitizer 和 OpenWrt 设备验收。

## 已知约束与后续

- `serde_yaml` 上游标记 deprecated，当前功能正常；若维护状态恶化，迁移到后继 crate（受测的兼容迁移）。
- 配置模型仍仅覆盖子集。controller与手动select、Linux基本TUN、顶层自定义hosts已接线；TUN未支持模式/自动路由等有效未实现选项、非空listeners、proxy-provider等明确拒绝，其他未建模顶层仍有容忍范围。此处早期DNS/REDIR缺口的后续实现与验收以文末各独立批次为准，不将主机通过外推设备。
- VLESS Reality 使用独立 crate 与当前 rustls 的六文件补丁；支持边界及阶段验证见下文，不据固定指纹宣称完整 uTLS/当前 Chrome Auto。

## TCP 运行时阶段验证（2026-11-07）

- `./build.sh check`：fmt-check、clippy `-D warnings`、workspace 测试全部通过，共 465 项（包括 15 项新运行时测试、2 项进程测试，以及既有工作区中新协议/出站/路由切片）。
- `./build.sh release`：主机 `aarch64-apple-darwin` Release 构建通过。
- 覆盖 TCP mixed/专用入口、认证、SOCKS4/5 与 HTTP CONNECT、早到数据、分片头、双向半关闭、select 链、节点隔离、超时、共享容量、关闭回收和启动失败。
- 同配置 Go/Rust 选路验收复现 localhost 的 IPv4/IPv6 差异后，依据固定 Go 源码修复默认 hosts，并增加 4 组 core 回归和自定义 hosts 拒绝用例；没有删除失败用例。
- 修复既有 SOCKS5 出站测试端读取域名长度字段后重复计入 1 字节的死锁；准确消费帧并为该设施添加超时，没有跳过用例或降低断言。
- 本批新实现为安全 Rust/Tokio，无新增 unsafe/FFI；未执行 sanitizer，不将普通测试当作 sanitizer 验证。
- 固定 Go 基线使用 Go 1.27.3 构建，build info 确认 `vcs.revision=ac017cdd246ce8bd547653d927e7bf77d7ee73d5`、`vcs.modified=false`，参考 go.mod/go.sum 未改动。
- `python3 tools/tcp_interop.py --rust-binary target/release/mihomo --go-binary target/mihomo-go-reference-bin`：退出码 0，46 项严格功能用例全部通过。包含 20 项各端入口/认证/早到数据/半关闭、4 种 Rust→Go/Go→Rust 的 SOCKS5/HTTP 带认证及 select 组链，以及 22 项同配置基础规则结果检查；只连接 loopback。
- 4 项独立观察中，localhost/no-resolve 修复后相同；剩余 SOCKS5 失败应答时机、HTTP 失败应答时机、SOCKS5 BND 共 3 项差异仍存在，不计为严格通过。不以此宣称配置/异常输入/全部 wire 完全兼容。
- 互通脚本要求候选进程收到 SIGTERM 后 5 秒内以 0 退出；超时强杀仍清理资源，但验收失败。本次未触发强杀。

## HTTP 生态与 Go 应答对齐阶段验证（2026-11-07）

- `./build.sh check`：格式、clippy `-D warnings` 与 491 项 workspace 测试通过；`./build.sh release` 主机 Release 通过。
- 同一固定 Go 基线（build info 的 vcs.revision 已复核、vcs.modified=false），`tools/tcp_interop.py` 退出码 0：80 严格用例通过，包含先应答/BND/版本/REJECT/DROP；localhost 观察相同。
- `tools/http_interop.py` 退出码 0：30 严格用例通过，另有上述 3 项策略/能力差异。覆盖流式 CL 与 chunked/trailers、有效 CL+TE 的 chunked 消歧、HEAD、跨 origin keep-alive、trusted 认证、头剥离、101 预读与真实客户端断开取消。所有 endpoint/凭据/配置均为本地合成数据。
- 未删除原无 TE 响应 trailers 断言；由首轮失败定位 Hyper 的私有 trailer capability 限制，以窄有界适配解决，并补第 2 次持久请求、伪首部 payload、首部容量及升级 opaque 回归。
- 修复普通 HTTP GET 客户端断开后等待 origin 可残留的生命周期问题；移除会截断慢上传的全请求 10 秒时限，连接建立仍 10 秒。虚拟时钟测试覆盖 11 秒后继续上传和 DROP 59 秒无头/61 秒 502，真实取消用例覆盖上游与延迟等待。
- OpenWrt、sanitizer、完整 DNS 和加密代理仍未验收；当前记录仅证明主机上的本批范围。

## 地址解析资源边界阶段验证（2026-11-07）

- `./build.sh check`：格式、clippy `-D warnings`、510 项 workspace 测试通过。新增本地 DNS fixture、重复取消工作额度、整体截止、UDP 截断转 TCP、结果上限、保持 resolver 本体时关闭 TCP 池、并发/可取消关闭、非 localhost 规则/代理拨号接线与初始化错误传播测试。
- 本批不使用系统 getaddrinfo/lookup_host，避免连接取消后残留阻塞工作突破预算。应用源文件检索无 lookup_host/ToSocketAddrs/spawn_blocking；外部库的系统配置/hosts 文件只在正常服务启动时读取，-t 保持纯配置编译。
- 保留失败断言：需真正发本地 DNS 的 fixture 从 RFC 特殊用途 .invalid 改成 .test；不应解析的远端 .invalid 仍保留。首地址挂起后第二地址必须成功的原 2 秒断言通过，未延长或跳过，用最多两个错峰尝试修复真实拨号饥饿。
- 新增应用日志过滤回归：第三方 DNS 逐包事件不落运行时日志，应用 info/warning/error/silent 级别仍正确。
- `./build.sh release`：本批主机 Release 构建通过（中断后确认旧进程已终止，重新完成构建）。新二进制复跑 TCP 工具 80 项、HTTP 工具 30 项严格用例均通过，两个脚本退出码均为 0；HTTP 的 3 项已记录策略/能力差异仍单列。
- 本地 DNS 黑洞、UDP 截断转 TCP、64 地址上限及关闭等由合成 fixture 验证；未把它们称为完整 Go DNS 服务互通或 OpenWrt 设备验收。

## SOCKS5 UDP 阶段验证（2026-11-07）

- `./build.sh check`：fmt、clippy `-D warnings`、542 项 workspace 测试通过；`./build.sh release`：主机 Release 通过。本批增加 core 15、UDP relay 16 和 runtime 1 项测试，覆盖双栈/域名/空报文、9KB 完整性、错误 RSV/FRAG/地址/端口、源锁定、反射防护、select 重评、无支持目标不回退 DIRECT、TCP EOF/取消/服务关闭、空闲期限和额度回收。
- 保留取消后关闭 DNS 的错误断言，将该测试的末尾策略改为 DIRECT，以准确区分“关闭的 resolver 必须报错”与“后续 REJECT 覆盖 DNS 失败并静默丢弃”；后者有独立用例。未跳过测试或降低断言。
- 固定同一 Go 基线，`tools/udp_interop.py --rust-binary target/release/mihomo --go-binary target/mihomo-go-reference-bin` 退出 0：25 项严格通过，包含真实 **Go SOCKS5 UDP 出站 → Rust 带认证入站 → 本地 UDP echo**。尚未实现 Rust UDP 代理出站，不宣称双向代理链互通。所有进程正常限时 SIGTERM 关闭，未强杀。
- 7 项独立观察中有 6 项明确不同：Go 允许无 TCP 关联的 UDP、TCP 关闭后继续转发、不同源端口接管、陌生上游反射、33 个关联全部接受，以及首个 DIRECT 目标后绕过后续目标 REJECT；Rust 分别执行关联所有权、源端口固定、上游白名单、32 关联上限和逐数据报规则。它们属于明确的安全/资源/路由策略差异，不能计为差分相同。
- 大包观察：两端 8192B 完整性基线通过；24000B 探针在本机发送时即被系统 `EMSGSIZE` 拒绝，`oversize_exercised=false`。未修改系统限制，也未声称实测到 Go 的 16KiB 截断路径或完整 64KiB 端到端能力；Rust 另有 9000B 本地回归及固定容量/封装长度检查。
- 同一新 Release 二进制复跑 `tools/tcp_interop.py`（80 项）和 `tools/http_interop.py`（30 项），严格用例均通过、退出码均为 0；HTTP 的 3 项已知策略/能力差异仍单列。日志见 `target/udp-check.log`、`target/udp-release.log`、`target/udp-interop.log`、`target/udp-tcp-regression.log`、`target/udp-http-regression.log`。
- SOCKS UDP 分片、UDP 代理出站、独立 UDP 入口/透明入口、完整 DNS 服务和 OpenWrt 设备仍待后续批次。本批无新增 unsafe/FFI，未执行 sanitizer。

## SOCKS5 UDP 代理出站阶段验证（2026-11-07）

- `./build.sh check`：fmt、clippy `-D warnings`、573 项 workspace 测试通过；`./build.sh release` 主机 Release 通过。本批新增协议 2、outbound 9、core 10、app 10 项测试；覆盖共享握手精确读写、应答分片/合并、认证、REP/RSV/ATYP/BND 错误、取消、目标解析固定、IPv4/IPv6/未指定/域名 BND、异端口 BND、来源过滤、4 槽 LRU、独立通道空闲和多目标并行回包。
- 修复 DIRECT 与代理两条路径的来源 TTL：合法下行成功转发后续期，防止持续回包在最后一次上行 60 秒后被切断。两项虚拟时钟回归均只发送一次上行，在 t=50、t=100 秒继续交付；查询与非法流量仍不刷新来源记录。
- `tools/udp_interop.py` 在同一固定 Go 基线上退出 0：39 项严格通过，包含 **Go → Rust、Rust → Go、Rust → Rust** 的 plain SOCKS5 UDP 认证代理链；各链覆盖 IPv4/localhost/空载荷/8192B。另验证 Rust 节点 udp:false、不可达、认证错误均不回退 DIRECT，关联可继续处理合法 DIRECT 报文。
- 同一新 Release 二进制复跑 TCP 80 项、HTTP 30 项严格用例全部通过，两工具均退出 0；HTTP 3 项已知差异仍单列。记录：`target/udp-proxy-check.log`、`target/udp-proxy-release.log`、`target/udp-proxy-interop.log`、`target/udp-proxy-tcp-regression.log`、`target/udp-proxy-http-regression.log`。
- 本批只放开 plain SOCKS5 的显式 `udp: true`；BND 域名解析是 Rust 扩展，Go 不支持该 BND 类型，故只做本地合成 fixture 验证，不计为 Go 同行为。与 Go 仍有已记录的 6 项安全/资源/逐报策略差异；4 通道缓存上限及其 LRU 生命周期也不宣称与 Go 完全一致。
- 24KB 报文仍受本机发送 `EMSGSIZE` 限制；未将容量检查、9KB 本地测试或 8KB 代理链验证宣称为完整 64KB/截断路径验收。本批无新增依赖、unsafe 或 FFI，未执行 sanitizer；musl/OpenWrt、TLS/UDP-over-TCP、其他 UDP 代理协议和完整 DNS 服务仍待后续批次。

## 常规 TLS 代理传输阶段验证（2026-11-07）

- `./build.sh check`：fmt、clippy `-D warnings`、603 项 workspace 测试通过；`./build.sh release` 主机 Release 通过。新增 transport 14、outbound 6、core 8、进程 2 项测试，覆盖临时 CA、正确/错误名称与 IP、过期/不信任证书、skip-verify 仍拒绝伪签名、TLS12/13、SNI/IP 无 SNI、认证、预读、64KiB 与半关闭、写缓冲限制、超时/取消/引用回收、超大握手声明、根导入与启动错误传播。
- 进程测试使用不存在的 SSL_CERT_FILE/DIR 路径，确认 `-t` 不读系统信任且不写日志；正常 verified TLS 启动在监听前失败，固定诊断不回显信任路径。正常启动默认读 roots、全 skip-verify 不读 native；测试未全局修改环境或系统信任。
- `tools/tls_interop.py` 退出 0：25 项严格通过。其中 22 项覆盖 Go/Rust TLS 出站经同一 loopback Python/OpenSSL TLS bridge 进入另一候选的真实认证 HTTP/SOCKS 入站，含 TLS12/13、早到负载、半关闭、错误证书、错误代理认证不回退直连、HTTP CL/chunked 流式上传及响应 trailers、SOCKS UDP TLS control/域名/空报文/8192B。其余 3 项为 Rust 子进程指定临时 CA 文件后的 verified HTTP、SOCKS TCP 和 SOCKS UDP，证明真实 native roots 初始化和证书校验接线；不计为 Go 平台信任行为相同。
- 同一 Release 二进制复跑 TCP 80、HTTP 30、UDP 39 项严格用例全部通过，工具均退出 0；既有 HTTP 3 项与 UDP 6 项策略差异仍独立记录。日志：`target/tls-check.log`、`target/tls-release.log`、`target/tls-interop.log`、`target/tls-tcp-regression.log`、`target/tls-http-regression.log`、`target/tls-udp-regression.log`。
- TLS 终结端由 Python/OpenSSL 合成 fixture 提供，后端 Go/Rust 入站仍为 plain；当前验收范围为 TLS 代理出站，TLS 入站待实现。SOCKS5 的 UDP 数据仍走标准 UDP 封装，TLS 只保护控制连接。mTLS、特殊证书链 pinning、Reality/uTLS、UDP-over-TCP 尚未开放。
- 显式策略差异：系统信任导入失败会拒绝启动，而 Go 会回退内置根；内置根集合与平台信任语义也不同。HTTP 使用 sni/server；SOCKS5 固定 server；未支持的 sni/servername/其他组选项按隔离策略处理，不据此宣称完整配置兼容。
- 依赖锁定 rustls 0.23.46、tokio-rustls 0.26.6、native-certs 0.8.5、webpki-roots 1.0.11、ring 0.17.14；实际 runtime tree 无 aws-lc、rcgen 或 x509-parser，后两者属于测试/锁文件范围。主机 Release 文件从 3,814,256B（225cc8c）到 5,009,904B，增加 1,195,648B（约 1.14 MiB）；记录在 `target/tls-binary-metrics.json`。该数字是本批代码与依赖的主机文件增量，非 OpenWrt 体积或 RSS。
- 16KiB 只限制 TLS writer，rustls 另有 64KiB 握手消息上限与记录缓冲，未把它们称为整连接总内存。业务 crate 无新增 unsafe/FFI 实现；ring 与 macOS 系统信任依赖包含底层 C/平台 FFI。本批未执行 sanitizer、musl/OpenWrt 或设备资源验收。

## DNS 依赖安全升级（2026-11-07）

- 根据 [RUSTSEC-2026-0119](https://rustsec.org/advisories/RUSTSEC-2026-0119.html)，hickory-proto 的 DNS 消息编码名称压缩存在 O(n²) CPU 放大，修复版本为 >=0.26.1。本批将 resolver/proto 升至锁定的 0.26.3，并使用其新拆分的 hickory-net；当前 stub 仅编码有限查询、不转发不可信 DNS 响应，本记录证明移除了受影响依赖版本，不宣称复现了本应用的远程攻击路径。
- 适配新版 fallible builder、网络错误类型和 DNS fixture 元数据 API；nameserver 工厂现在返回初始化错误，空服务器列表及零端口明确拒绝。容量仍按每个 UDP/TCP 连接配置计算，8 对到界、9 对拒绝，避免 API 从旧协议记录改成 IP 分组后隐式放宽限制。
- 新版 UDP 内部默认可保留三个并发发送 future，本项目通过小型 ConnectionProvider 限制为一个；不 fork 库，不新增运行时或 detached 任务。保持 16 owned jobs、5 秒总截止、64 个结果、cache0，明确 EDNS=false 与 TCP max_active_requests=16；系统负答继续向后续 nameserver 回退，显式单 nameserver 仍信任负答。
- 新增 6 项测试：缺失/零端口、双协议容量、系统 domain/search/负答保留、固定 opts、实际 UDP 不带 EDNS 且不内层重发，以及 16 并发 UDP 截断转 TCP 后全部连接 EOF。保留原取消、反复取消后工作额度、关池、结果上限及共享 DNS 接线断言。`./build.sh check`：fmt、clippy `-D warnings`、609 项测试通过。
- 新版 TCP pool 可能缓存每 nameserver 多个冷启动并发连接，按当前固定查询/配置预算保守界限约 128 个 socket；新回归验证回收全部已接受连接。未将 16 活动查询额度描述为 16 个总 DNS socket。Unix 系统 resolv.conf 对部分无效行改为忽略有效部分，应用 YAML 校验范围未因此放宽；无 nameserver 仍失败，无公共 DNS 回退。
- `./build.sh release` 主机 Release 通过；同一二进制复跑 TCP 80、HTTP 30、UDP 39、TLS 25 项严格用例均通过，四工具退出 0。记录在 `target/dns-security-check.log`、`target/dns-security-release.log` 与 `target/dns-security-*-interop.log`，既有策略差异继续单列。
- 日志过滤新增 hickory_net，与 proto/resolver 一并关闭第三方逐包事件，应用日志级别保留。Shadowsocks 的新代码和工具仍在准备阶段，本次安全升级不计其功能完成。

## 经典 Shadowsocks AEAD 阶段验证（2026-11-07）

- 支持 `type: ss` 的 aes-128-gcm、aes-256-gcm、chacha20-ietf-poly1305 TCP，以及显式 `udp: true` 的 UDP。缺失/空密码、未知 cipher、插件/UOT/smux/TLS 等额外语义按固定原因隔离；非法端口仍在配置阶段严格拒绝。未开放 SS 入站、AEAD2022 或其他 cipher。
- `./build.sh check`：fmt、clippy `-D warnings`、635 项测试通过；`./build.sh release` 主机 Release 通过。新增独立 SS crate 9、core 9、app UDP relay 8 组测试，覆盖三种 cipher、远端域名与 DNS pin、server-first、首次 256KiB 写入、1MiB 背压、分片/部分写入/半关闭、错误标签/密码/重放/截短地址、空报文、原地 offset/65507 wire 边界、来源与通道隔离、4 槽淘汰、取消和 100 秒持续下行。
- 保留原配置校验契约：首轮新测试将 port0 误列为节点隔离，现分别断言 port0/65536 在解析校验阶段拒绝；未放开生产校验或跳过测试。新增包日志过滤与主进程回归，第三方盐/逐包事件不进入应用运行日志，应用日志级别不受影响。
- `tools/ss_interop.py` 退出 0：**84 项共同严格通过（42 项 Rust 出站 → 固定 Go 原生 SS 入站，及同组 42 项 Go → Go 对照）**。覆盖各 cipher 的 TCP 早到数据、localhost、70001B 分片、半关闭、先发 banner，HTTP CL/chunked 上传及请求/响应 trailers，UDP IPv4/域名/空载荷/8192B，错误密码无目标直连。未将 Go → Go 对照计为 Rust SS 入站互通。
- **6 项 Rust 单侧策略断言通过，独立计数**：每 cipher 的禁用 UDP 不回退直连，以及错误代理后的同关联 DIRECT 恢复。9 项观察中，三种 cipher 的错误密码快速关闭相同；另 6 项（两类策略×三 cipher）不同：Go 禁用 UDP 节点可能最终 DIRECT，且首包固定路由后不逐报恢复；Rust 保持 fail-closed 与逐报规则。它们不算 Go 等同行为通过。
- 协议与资源差异：TCP 按标准 0x3fff 帧上限，Go 完整 16 位长度/零长块接收扩展未列入等同验收；UDP wire 上限 65507B，超限完整丢弃，尚未在本机系统限制下验收完整 64KiB 端到端。Go classic 不检查盐重放，本项目使用每快照约 90KiB 的共享有限窗口；UDP 必须认证成功后才登记盐，坏包不破坏后续合法包或续期会话。
- 生态固定 shadowsocks 1.24.0 / shadowsocks-crypto 0.6.2，复用 ring；实际 runtime tree 无 aws-lc、QUIC、AEAD2022 或第二 DNS resolver。适配显式发送首地址以规避库大首写假设，并以 checked parser 规避其高层 UDP 域名端口截短路径，均有独立回归。主机 Release 从 4,993,424B（a1eea66）至 5,062,400B，增加 68,976B（约 67KiB），见 `target/ss-binary-metrics.json`；不据此推断 OpenWrt 体积/RSS。
- 同一 Release 复跑 TCP 80、HTTP 30、UDP 39、TLS 25 项严格用例均通过，四工具退出 0；已知观察差异保留。日志：`target/ss-check.log`、`target/ss-release.log`、`target/ss-interop.log`、`target/ss-*-regression.log`。本批无自定义 unsafe/FFI；未执行 sanitizer、musl/OpenWrt 或设备资源验收。

## VMess AEAD、VLESS/Reality/Vision 阶段验证（2026-11-07）

- `./build.sh check`：格式、严格 clippy 与 **700 项** workspace 测试通过；主机 Release 构建通过。独立协议测试为 VMess 13、VLESS/Vision/XUDP 30、Reality 11；core 共 90 项。所有测试使用合成配置、临时密钥和本地端点。
- VMess 开放 AEAD 请求头、alterId=0、auto/aes-128-gcm/chacha20-poly1305/none/zero、global-padding、TCP/常规 TLS，以及显式 udp:true 的 Command2 固定目标隧道。非空文本身份按 Go UUIDv5(nil,UTF8) 映射。WS/H2/gRPC、旧 alterId、authenticated-length、packetaddr/mux 仍未开放。
- VLESS 开放 TCP、无 flow 的普通 TLS，以及 Reality 无 flow/xtls-rprx-vision；UDP 为 Command3 XUDP，可在同一通道内多目标收发。普通 TLS+Vision、WS/H2/gRPC、packetaddr、真实 ECH、PQ、其他指纹仍隔离。chrome/chrome120、firefox/firefox120 是固定 120 版 profile，不能当作当前 Auto 指纹。只验证客户端出站，不提供 VMess/VLESS 入站。
- `tools/vmess_interop.py` 最终退出 0：**520 项共同严格用例**（Rust→原生 Go 260，Go→Go 基线 260）及 **32 项 Rust 独立策略**通过；38 项观察单列，2 项多目标 NAT 策略差异。覆盖五种 security×padding 开关×TCP/TLS、大于 64 KiB 的早到数据、server-first、半关闭、HTTP CL/chunked/trailers、UDP 域名/8192B/并发目标、文本身份和错误 UUID。独立策略覆盖同关联双目标无串包、逐报恢复、旧 alterId/未知字段隔离。
- VMess AEAD 空包：Rust 送至 Go 后端目标恰好一次；固定 Go 出站的 ChunkWriter.Write(empty) 不发数据，因此 Go 自身上行空包和两端空回复均不送达。工具分别严格检查 Rust 目标收包次数和两端后续非空包恢复，空回复作为观察。none/zero 空 UDP 与 EOF 不可区分，明确拒绝；不将其计为支持。
- `tools/reality_interop.py` 最终退出 0：**118 项共同严格用例**（Rust→原生 Go 59，Go→Go 59）通过。含普通 VLESS TCP/TLS、文本身份、Chrome120/Firefox120×无 flow/Vision、70 KiB 数据、server-first、半关闭、18B/8192B XUDP、同关联两目标、内层 TLS1.3/1.2 大流量，以及错误公钥/short ID/UUID/SNI/flow 无明文回退。4 项 XUDP 空包观察均未回显：固定 sing-vmess 0.2.5 mux 服务端丢弃零长度帧；Rust codec 对空帧与 EOF 的区别独立受测，不据此宣称 Go 空包互通。
- 本批定位并修复 VMess AsyncWrite 取消后按旧输入长度确认、早到数据交接未 flush，以及 Reality 写背压阻塞读方向、截断 EOF 重读变成正常结束等问题。回归覆盖部分写入、取消后短缓冲、新旧 UDP 帧顺序、双方向独立推进、严格 raw 交接及错误持久化。
- 固定 Go 首帧截尾根因：mihomo `ac017cdd` 的 tunnel 在无 sniff 时也 Peek(1)，默认 bufio 4096B；sing-vmess 0.2.5 TCP reader 外套 sing 0.5.7 ChunkReader。后者 `common/bufio/chunk.go` 的 ReadBuffer 大缓冲 fast path 在处理 cache 前直读下一帧，跳过首次 Read(p) 留下的尾部。独立 wire 解密与 Go→目标双侧捕获证明上传应用字节完整但首帧尾被跳过；仅重分首帧的诊断桥连续 9 次通过。Rust 将首个 TCP AEAD 明文帧限制为 4096B，后续仍 15000B，保持合法分片、完整字节和 nonce 顺序；UDP 不拆包，读端不降低长度接受范围。
- 既有真实 Go 回归：TCP 80、HTTP 30、SOCKS UDP 39、常规 TLS 25、SS 84 共同严格用例及 6 项 SS 独立策略全部通过；既有差异继续保留。Go build info 再次核对为 Go1.27.3、提交 `ac017cdd246ce8bd547653d927e7bf77d7ee73d5`、modified=false。
- 排查期间曾有单项 Go→Go Reality 8192B 超时，未找到可证明的设施缺陷；随后 12 轮独立服务的 48 次定向收发及最终完整矩阵通过，工具没有自动重试。Go-only VMess 首轮另有一次原生 TLS 早期 EOF，定向与后续完整基线通过。失败日志保留在忽略目录，不将这些观察解释为长期稳定性证明。
- rustls vendor 仍仅改六个声明文件，独立复核认证 HMAC→真实 Ed25519 CertificateVerify→Finished 链未发现提前成功路径。坏 HMAC/CV、普通 TLS 冒充 Reality、真实 Firefox P256、记录/raw 尾部均受测；坏 Finished 独立负例与完整 rustls 上游测试资产尚未补齐，不把未执行的上游测试算作通过。
- 尚未执行 musl/OpenWrt 交叉构建、设备 RSS/线程/吞吐与长稳验收。新增协议与 SOCKS5/SS 共享每关联四槽，另有逐层帧/TLS 缓冲，详见架构记录；旧 448 KiB 数据缓冲估算不代表新增协议总内存。
- 主机 sanitizer：nightly `1.101.0-nightly (c980177d8 2026-11-06)`，重建标准库，VMess/VLESS/Reality/transport 四包各以 AddressSanitizer、ThreadSanitizer 运行 **103 项测试**，两次命令均退出 0，无诊断报告。使用独立 target 目录及一致的 RUSTFLAGS/RUSTDOCFLAGS，没有跳过用例或增加豁免。首次 TSan 的 60 项运行测试已通过，但 rustdoc 未继承 flag 导致 ABI 检查失败；补齐 rustdoc 相同 flag 后完整重跑四包通过。该范围不等于全 workspace、第三方 C/汇编全量插桩或设备验收。

Sanitizer 复现（先安装 nightly/rust-src；按顺序执行，避免多个 Cargo 争用）：

```bash
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=target/protocol-asan \
  RUSTFLAGS='-Zsanitizer=address' RUSTDOCFLAGS='-Zsanitizer=address' \
  cargo +nightly test -Zbuild-std --target aarch64-apple-darwin \
  -p mihomo-vmess -p mihomo-vless -p mihomo-reality -p mihomo-transport
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=target/protocol-tsan \
  RUSTFLAGS='-Zsanitizer=thread' RUSTDOCFLAGS='-Zsanitizer=thread' \
  cargo +nightly test -Zbuild-std --target aarch64-apple-darwin \
  -p mihomo-vmess -p mihomo-vless -p mihomo-reality -p mihomo-transport
```

## VMess/VLESS WebSocket 阶段验证（2026-11-08）

- `./build.sh check` 全部通过：**724 项 Rust workspace 测试**，含 transport 68（WS 18 组、HTTP/1 ALPN 1 组及既有测试）、core 95。主机 Release 通过。`python3 -W error -m unittest discover -s tools -p 'test_*.py'` 的 **24 项设施测试**通过，没有 ResourceWarning。
- 开放 VMess 与无 flow VLESS 的 `network: ws`，支持 WS/WSS 上的 TCP、VMess UDP 与 VLESS XUDP。支持 Host/custom headers、servername 优先级、标准 header/query early-data、自定义 header/path early-data、首写仅部分放入 HTTP 头。WSS 只声明 HTTP/1.1；普通 TLS 的无 ALPN profile 不改变；不复刻 Go 在未指定 Host 的明文 VLESS WS 上随机 Host/UA 的伪装。原始 path 限可见 ASCII（非 ASCII 应预先 percent-encode），片段/控制字符和不支持的 URL 形式继续拒绝。Reality+WS、Vision+WS、V2Ray HTTP Upgrade、压缩扩展、H2/gRPC 仍隔离。
- WS 请求/响应各 8 KiB、64 字段；发送 frame 固定 16 KiB 数据，接收流式处理任意合法长度且不据声明预分配。巨帧测试仅发声明 1 GiB 帧的前 512B，即可读出内容；不把此边界测试当作已传输完整 1 GiB 或吞吐测试。测试另覆盖 coalesced banner、每个 header/payload 截点取消、partial writes、fragment/UTF-8、masked Pong、Close、双方向 waker、底层 shutdown Pending 后 Ping/尾回复及 sticky 写错误。
- `tools/ws_interop.py` 完整验收退出 0：**248 项共同严格用例**（Rust 124、Go 基线 124），其中 172 项连接原生 Go WS/WSS 后端，76 项经额外的本地升级检查/改写夹具；**8 项 Rust 独立策略**验证 bad Accept 不发送普通协议数据及真正 owner 退出后的回收。标准 `Sec-WebSocket-Protocol`/`?ed=N` 是 Go 原生早到数据；自定义 header/path early-data 由标明的本地 gate 转换，不能称为原生 Go 入站支持。
- 共同用例覆盖 VMess/VLESS×WS/WSS 的 early data、域名、70001B、server-first、半关闭后尾回复、HTTP CL/chunked/trailers、UDP 8192B 与双目标，另查 Host/SNI 分离、query 保留、仅 1B early prefix、分片/Ping/Pong、403/404 无回退。16 项观察分列正常 FIN 和 owner SIGTERM：正常 FIN 后 2 秒内不释放 pending handshake 是合法半关闭保留；真正 owner 退出后释放。保留原 half-close 断言，没有以 WS Close 代替 FIN 换取通过。
- 早期完整回归出现 UDP 初包偶发未达，不能只按 2 秒 timeout 归因。限定 200 次因果诊断中两次失败恰好对应全部两次 Go-facing TCP 源端口撞历史 DIRECT UDP 源端口；同一包不重发并等至 10 秒仍不达。强制 P/Q 对照保持已有 Go UDP P 活跃：新 TCP bind P 时 origin 0，bind 非冲突 Q 时约 3.2ms 成功。源码 `component/loopback/detector.go` 的 port-only map 与两协议源元数据路径吻合。早期未记录端口历史的其他失败仍作为未逐例确认记录保留。
- 验收现在准确标为“原生 Go 后端互通（本地透明 TCP 中继隔离源端口）”：三协议工具连接原生 Go 时，由有界透明夹具持有同号 UDP4/UDP6 reservation，防止该同机假阳性。TLS/Reality/WS 与应用字节均不改写，Go 检测保留，二进制 pin 不改；这不是直接 loopback 或 OpenWrt 验收。分配 mixed listener 端口时增加 UDP 占用检查，并用确定性夹具复现修复前 TCP 空闲/UDP 冲突的设施错误。
- 最初“UDP 回复来源不匹配”与上述 Go 误检分开处理：保留原记录，不声称已逐例归因。确定性端口复用夹具证明旧客户端会因旧关联延迟包而拒绝已排队的当前合法回复；新增 BND 来源过滤、原 deadline、16 包预算和预算耗尽不能假装沉默等测试。合法来源/载荷/超时断言没有放宽。
- AddressSanitizer、ThreadSanitizer 各 **217 项**通过：core/transport/VMess/VLESS/Reality 五包，nightly 与重建 std、RUSTFLAGS/RUSTDOCFLAGS 一致，未增加豁免；运行方式与上阶段相同，增加 `-p mihomo-core`。不等于第三方 C/汇编全量插桩或设备验证。
- 相同 stable/Release 参数下，主机二进制由 6548128B 增至 6615920B，增加 67792B（约 1.04%）；该结果不代表 musl 二进制体积或设备 RSS。原有根信任、并发额度、UDP 四槽、源授权、nonce/replay 和取消所有权边界保留。控制 API、H2/gRPC、musl/OpenWrt 及长稳仍未验收。
- 端口隔离与分配检查接入后，八个完整端到端脚本顺序运行均退出 0：WS 248、VMess 520、VLESS/Reality 118、TCP 80、HTTP 30、SOCKS UDP 39、常规 TLS 25、SS 84，共 **1144 项共同严格用例**；另有 **46 项 Rust 独立策略**（WS 8、VMess 32、SS 6）。共同数含 Go→Go 基线及明确标注的本地夹具，不全部等于 Rust→Go；既有策略差异仍按观察保留，没有增加请求重试或放宽超时。


## 普通 PKI TLS＋VLESS Vision 阶段验证（2026-11-08）

- 开放普通 `tls: true`、`flow: xtls-rprx-vision` 的 VLESS TCP 与显式开启的 XUDP；外层强制 TLS 1.3，支持 `servername`、默认根校验和显式 `skip-cert-verify`。无 flow 的普通 TLS 仍支持 TLS 1.2/1.3；Vision+WS、普通浏览器指纹和显式 ALPN 继续隔离。
- 新建 `mihomo-tls` 共享按记录读取的 TLS/raw 引擎，供普通 Vision 与 Reality 使用；transport 不依赖 Reality。Reality 包装仍在完整 rustls 握手后检查认证 HMAC 和 TLS13，认证代码与六文件 vendor 补丁未改变。提取时修复共享底层唤醒、shutdown Pending 后重复 flush 和首次写错误未持久保存的问题；记录/输出预算及连接 owner 取消边界保留。
- `./build.sh check` 全量通过：**743 项 Rust workspace 测试**，其中共享 TLS 13、transport 70、core 99、Reality 11。批量覆盖 PKI、TLS12/13 策略、分片/部分写入、半关闭、取消后 raw 交接、双向唤醒，以及普通/raw 写入各错误入口。独立 Finished 负例使用测试内存中的临时握手 secret，保留合法证书、CertificateVerify 与记录 AEAD tag，只改 Finished verify_data 后拒绝；未修改对照通过。此前记录的坏 Finished 独立负例缺口已闭合，未声称执行完整 rustls 上游测试。
- `tools/vision_interop.py` 完整验收退出 0：**56 项共同严格用例**（两候选各 28 项：各 27 项使用原生 Go 后端，另各 1 项使用本地 TLS12 捕获端）及 **1 项 Rust 独立策略**通过；Go-only 另行 28 项通过。固定 Go 原生 VLESS/Vision 后端、透明源端口隔离夹具、临时证书及本地目标；未使用真实节点。覆盖 70001B/域名/server-first/半关闭、HTTP CL/chunked/trailers、XUDP 8192B/双目标、正确根、坏名称/根/身份无直连回退、显式 skip。
- 内层 TLS 1.3 的 70001B 传输通过独立 wire audit 匹配完整内层密文记录：两候选均确认上行 4 条、下行 6 条原始记录出现在外层 TCP，证实两个方向实际 raw handoff。内层 TLS 1.2 同样完成功能传输，raw 匹配均为 0，保留外层封装；不按“业务传输成功”推断切换已发生。
- 两项外层 TLS12 观察单列：Go 先协商 TLS12 再拒绝 Vision，Rust 在协商阶段拒绝；两者都未发送 VLESS 应用字节且未直连目标。Rust 额外验证不在 TLS13 完成前发送身份数据。SNI 从最多 8KiB 的未消费原始 ClientHello 独立校验，不能因握手回调未执行而误判缺失。Go Vision 用户接受无 flow 请求、无 flow 用户拒绝 Vision 请求，按实际单向契约验收。
- 信任注入边界明确区分：Rust 子进程使用临时 `SSL_CERT_FILE`；Go 使用其 `tls.custom-certifactes` 配置（上游拼写），因为 macOS Go 不读取该环境变量。证明各自验证连接，不据此声称平台信任来源完全相同。
- AddressSanitizer、ThreadSanitizer 各 **236 项**通过并退出 0，无诊断报告；六包为 mihomo-tls/core/transport/vmess/vless/reality。沿用上文 nightly、重建 std、匹配 RUSTFLAGS/RUSTDOCFLAGS 的方法，不新增豁免；并非全 workspace 或第三方 C/汇编全量插桩。
- 主机 Release 通过，文件由 6615920B 增至 **6632240B**，增加 **16320B（约 0.247%）**。未执行 musl/OpenWrt 交叉构建、设备 RSS/吞吐与长稳验收；H2/gRPC、控制面与完整迁移继续推进。
- 既有回归逐个顺序运行：Reality 118、WS 248、常规 TLS 25、TCP 80、HTTP 30、UDP 39、SS 84 均退出 0。VMess 首轮为 519 项严格通过、1 项失败、31 项独立策略通过：`tls/aes-128-gcm/padding-false/rust-outbound-to-go-inbound/udp-valid-after-empty` 在原 2 秒期限内未收到回复；该关联失败后的空包送达策略未被计为通过。失败日志保留在 `target/vision-final-vmess.log`。
- 针对该组合进行了限定 100 个独立关联的诊断，保持长活 Go/Rust 前后端及原截止时间，无请求重发；100 项均确认空包/有效包各送达目标一次，回复最长 6.588ms，双向 TLS 记录完整且 Go-facing TCP 同号 UDP reservation 存在。未发现 TLS/loopback 错误，但诊断增加了透明 UDP tap、未重建完整组合历史，**原失败根因仍未确定**，不能归因于旧端口碰撞或据此宣称长期稳定。
- 随后仅复跑失败的完整 VMess 目标，退出 0：520 项共同严格用例及 32 项独立策略通过。与其余七个已通过的目标及新 Vision 合计，成功验收集合为 **1200 项共同严格用例、47 项 Rust 独立策略**；该数字不包含首次失败或 100 项诊断，不抹除首次失败。共同数包括 Go→Go 基线及各工具明确标注的本地夹具。设施标准库测试 24 项通过；既有 HTTP/UDP 策略差异继续分列，无断言、截止时间或生产代码为重跑而调整。


## 本地 GEOIP 与 OpenWrt 构建阶段验证（2026-11-08）

- 本批来自 miwifi 订阅审计的实际 P0 缺口，gRPC 继续后排。新增 `GEOIP,label,target[,no-resolve]`，TCP/UDP 按原规则顺序匹配并保留第一次目标 DNS 结果；`LAN` 不需要数据库，覆盖 Go 的 private/unspecified/loopback/multicast/link-local 集合，`PRIVATE` 仍是普通数据库标签。地址未知是 miss，记录解码失败是 error，后者不会落到后续 DIRECT。纯路由查询 `RuntimeSnapshot::resolve_route` 改为 `io::Result<Option<&str>>`，调用者须处理资源/查询失败。
- `mihomo-geodata` 使用 maxminddb 0.29.0，禁用默认特性、mmap 和 unsafe UTF-8。支持 GeoIP2 的 `country.iso_code`（无 registered_country 回退）、sing 字符串、Meta 字符串/多标签；Meta/sing 保留存储大小写，规则标签转小写。每快照拥有一份只读数据库，无网络下载或额外任务。默认从运行目录按 Go 的词典序选择大小写不敏感的 Country.mmdb/geoip.db/geoip.metadb；正常启动在监听前加载，`-t` 仍只编译配置。`geodata-mode: true`/GeoIP.dat 明确拒绝。
- 原始文件上限 64MiB，按有限增量读取，不按文件声明大小预分配；Meta 至多 256 个借用标签。初始化校验 metadata/layout，未扫描所有记录。查询树最多 32/128 位、IPv4 起点定位最多 96 步；坏条目在实际查询时固定报错。上述界限不是整连接/整个进程 RSS 实测。
- 选型复核发现原版元数据 String 重复指针可复制放大，IgnoredAny 跳过共享 DAG 可产生指数级工作，单靠文件大小和递归深度不能限制。隔离 vendor 补丁**仅修改 decoder.rs**，每个元数据/记录/path 解码器独立限制 65536 次访问/跳过/指针操作和累计 1MiB 字符串/bytes 处理；在 owned visitor 分配前计费，指针恢复不退还预算。上游来源/校验和、逐文件哈希及完整差异保留在 vendor 目录。安全规模负例覆盖两个入口、复制与 DAG、精确预算边界和 20000 次独立查询；没有运行 OOM 规模输入，也没有声称执行完整上游测试资产。
- 最终 `./build.sh check` 全部通过：**782 项 Rust workspace 测试**，其中 geodata 18、rules 41、core 106。新增 core/app/process 用例覆盖 lazy DNS/no-resolve、结果 pin、IPv4/IPv6/Meta 第二标签、初始化及查询错误、数据库目录与别名、库加载后删除文件、先于监听失败、纯 `-t` 和日志过滤。主机 Release 通过；24 项既有 Python 设施测试及 8 项 cross 命令桩测试通过。
- 最终 `tools/geoip_interop.py` 退出 0：**122 项共同严格通过**（Go 基线 61、Rust 61）。三种独立生成的合成 MMDB 获 Go reader 实际接受，含 IP/多标签/unknown/PRIVATE/LAN、无库 LAN、顺序与 no-resolve。所有真实 socket 均为 loopback SOCKS marker 端点，目标地址只作协议 metadata；没有连接文档地址或真实代理节点。错误记录与 registered_country 等更细边界由 Rust 定向测试覆盖，不将未执行的 Go 差分算作通过。
- `./build.sh cross` 已从占位接为已安装工具链入口，默认 aarch64-unknown-linux-musl；复用本机现有 OpenWrt 25.12.5 musl sysroot 与主机可执行 LLVM/lld 包装器，Rust std target 已安装。标准 LINKER/CC/AR 可覆盖，参数、缺工具/目标、主机编译器误用及 Cargo 失败退出码均受命令桩验证。没有下载 SDK、切换服务或安装系统软件；详见 `tools/openwrt-build.md`。
- 最终主机 Release **6748752B**，较 ab54ebf 的 6632240B 增加 **116512B（约 1.76%）**；aarch64 musl Release **6681296B**，ELF64/LSB/AArch64，静态链接，无 INTERP 或 NEEDED。格式验证不能代替设备功能和 ABI 验收。
- 最终二进制在 miwifi 私有临时目录运行：仅合成认证、Meta 数据库和临时 loopback uhttpd 目标；`-t`、HTTP forward、SOCKS5、CONNECT 各完整传输 70001B、HTTP 407 认证拒绝、SIGTERM 退出通过。代理进程一次采样 **VmRSS 4340KiB、4 threads、11 fds**；该样本含小型合成数据库，不能外推真实 13MiB 库、并发上限或负载峰值。测试实例/源站已退出，临时目录与代理进程路径已核对清理；现用 Nikki 配置及实例没有替换。
- 设备本批未验收 TPROXY/TUN、UDP、TLS 信任、真实数据库、IPv6 实际流量、吞吐或长稳；DNS/Fake-IP、控制面、MRS/provider 与其余迁移工作继续保持未完成。
- 最终 AddressSanitizer、ThreadSanitizer 各 **246 项**通过、命令退出 0，无诊断报告；范围为 geodata/rules/core/app 四包（含 app 进程测试），沿用 nightly、重建 std、相同 RUSTFLAGS/RUSTDOCFLAGS，不增加豁免。并非全 workspace 或第三方 C/汇编全量插桩。
- 最终十个互通脚本顺序执行均退出 0：GEOIP 122、TCP 80、HTTP 30、UDP 39、SS 84、常规 TLS 25、Reality 118、普通 Vision 56、WS 248、VMess 520，共 **1322 项共同严格用例、47 项 Rust 独立策略**。本轮没有失败、请求重试或截止时间调整；历史已记录的 VMess 偶发失败仍保留，不据本轮通过解释或关闭其根因。共同数包括 Go→Go 基线与明确标注的本地夹具，既有策略差异仍单列。

## DNS/Fake-IP 验证阶段（2026-11-08）

- 此批继续处理 miwifi 已下载配置中的 P0 DNS 缺口，未改订阅、未连接真实代理节点。`mihomo-dns` 已接普通 UDP/TCP DNS 监听、Hickory 全消息编解码、normal/fake-ip、hosts 优先及 main/proxy-server/direct 显式上游角色；literal IPv4/IPv6 UDP/TCP 端点、TC→TCP 回退和取消/关闭由 transport 承接。独立 DIRECT 角色不被前置 IP 规则的主角色结果覆盖。
- 普通缓存固定为 0，不能把 Fake-IP 映射当作普通 DNS 缓存。Go 默认缓存/stale、随机应答/地址选择、IPv4 优先策略及有界配额差异需由工具单列观察，不能计为严格相同。每角色最多 8 个端点和 16 个 owned client jobs，跨角色最多 16 个网络尝试；完整消息≤65535B、记录≤1024、异常响应≤16次，查询总截止 5 秒。DNS 服务最多 32 个请求/16 个 TCP 客户端，任务记录也有硬上限，TCP 每帧读取 15 秒。
- IPv4 Fake-IP 默认掩码 `198.18.0.1/16`、从 `.4` 顺序分配，保留前四及最后地址，池容量 `min(1000,可用地址)`、域名≤253B。正反查刷新同一 LRU、TTL 不使映射过期；DNS 服务和 TCP/UDP 规则/出站共享一个 `Arc` 池。恢复域名后再匹配和发送，IPv4-mapped 及 SOCKS ATYP_DOMAIN 中含尾点的数字 IP 同样识别；整个配置 CIDR 中无映射均拒绝，包括 gateway/broadcast，属于比 Go 更严格的地址保留策略。
- filter 支持 exact、整标签 `*`、前导 `.`/`+.` 及 blacklist/whitelist。合成范围内 AAAA/HTTPS/SVCB 空应答，A 返回合成地址，其余类型和被排除域名走真实上游；已分配地址的 PTR 仍走上游。仅 IPv4 Fake-IP；`dns.ipv6` 控制真实地址解析及普通 AAAA，不代表 IPv6 合成或 TUN/劫持。非 IN 类、签名及非 QUERY opcode 不进入合成路径。
- UDP 回复先校验成功发送过的真实完整来源，再恢复 Fake-IP header。别名纳入四槽缓存 namespace；Fake-IP DIRECT 按真实目标/别名使用独立 connected socket，代理通道亦按别名隔离。同真实 IP/端口的两个域名不会直接覆盖对方回复别名；四槽/64 授权来源/60 秒上限属于本项目资源策略，不等于 Go 的全局 NAT 生命周期。
- `profile.store-fake-ip` 是有界 Rust 版本化快照：1000 条池容量不因开启保存而放宽，文件≤512KiB，校验版本/CIDR/cursor/保留地址/重复/长度并保存 LRU 次序。监听前加载并原子保存以验证权限；单writer每5秒合并，Unix0600临时文件、sync、同目录rename，generation 防止写盘时的新变化被清除。正常停机排空 listener/周期 writer 后最终保存。坏缓存/IO错误向启动或服务调用方传播；不读取 Go bbolt 缓存，不保证进程强杀后最后5秒变化仍在。
- 配置编译与 `-t` 不读写 hosts/缓存，不绑定端口；正常启动失败回收已绑定监听。可识别的自身上游回环拒绝，真实 resolver 过滤合成范围，避免递归回 Fake-IP。DoH/DoT/DoQ、域名 bootstrap、redir-host、nameserver-policy、fallback、respect-rules、IPv6 Fake-IP、rule/geosite/provider 过滤、自定义顶层 hosts 与 profile 选择持久化均未开放。
- 修后最终 `./build.sh check` 完整退出 0，fmt、clippy `-D warnings` 和 **850 项 Rust workspace 测试**通过：app 80 + main 1 + process 6，config 36、core 111、DNS 24、transport 94；其余为 auth 21、common 11、geodata 18、inbound 77、outbound 60、protocol 139、Reality 11、routing 23、rules 41、SS 9、sniff 32、TLS 13、VLESS 30、VMess 13。中间 849 项通过后新增完整 wire 消费回归一项；Python 设施以 `-W error` 执行 **34 项**全部通过。
- 用例覆盖 pool/格式/并发/资源、角色解析、完整 DNS wire、core 恢复和 app 生命周期。实际 UDP 回归让两个 Fake-IP 指向同一真实端点，并延迟首个回复；第二个请求使用带尾点数字 ATYP_DOMAIN，验证 socket/回复别名隔离，mapped/未知/保留地址亦有 core 回归。设备 UDP DNS 与代理 UDP、透明接管/IPv6、真实配置、负载长稳和本批 sanitizer 仍待验收，不沿用上一批协议或设备数字证明新增功能。
- 保留本批最初失败及设施修正：配置负例发现 serde_yaml 将 bool/数值自动转为 String，DNS 四类字符串列表已改严格反序列化并加入矩阵；原记录 `target/dns-check.log`。raw resolver 夹具误用 `.invalid` 被 Hickory 特殊用途规则拦截，产生一项失败、另一项等待超过 60 秒后停止，改用 `.test` 并加测试整体 15 秒期限，记录在 `target/dns-focused.log`。DNS server 夹具 UDP 端口 0 偶然碰到已占用 TCP 端口；仅在启动 serve 前对 AddrInUse 做最多 32 次端口分配重试，摘要为 `target/dns-fixture-allocation-failure.md`，原始 full log 已被后续 check 复用，不能把摘要称为原日志。没有添加业务请求重试，也未延长生产 DNS 的 5 秒截止。
- `tools/dns_interop.py` 初轮 **188/190**，两项失败均为 Rust 无 EDNS、512B 大应答出现 `trailing DNS wire data`，记录保留在 `target/dns-interop.log`。定位为 Hickory BinEncoder rollback 只恢复 offset、未裁去 Vec 尾部；先补跨 TXT 长度和 EDNS/512/1232/4096/65535 的完整 wire 消费回归复现失败，再在输出前调用公开 `trim()` 后通过，无自定义 codec/vendor。修后 Go DNS **190/190**，日志另存 `target/dns-stage-dns-interop.log`，不抹去初轮失败。普通缓存观察仍为重复查询时 **Go 上游1次、Rust2次**，该差异单列，未通过打开缓存换取相同。
- 修后主机 Release **7,166,416B**、aarch64 musl Release **7,101,440B**；cross 构建通过，产物为静态 AArch64 ELF，无 INTERP/NEEDED。两种产物均在编码修复后重建，格式/体积不是设备运行或 RSS 上限的证明。
- 新二进制在 miwifi 隔离实例完成 **6 项验收**：真实 TCP DNS 报文；Fake-IP `.4/.5` 分配；Fake-IP→域名规则匹配并经合成 TCP 上游访问设备 uhttpd、传输70001B；退出重启保留 `.4/.5`、cursor继续 `.6` 并再次传输 payload；最终关闭；按实例身份核对后清理。单次采样 **VmRSS 4364KiB、4 threads、13 fds**，仅小型合成配置样本，非并发/长稳峰值。未替换现用 Nikki 服务或连接真实代理节点。
- 设备初两轮在夹具停止环节失败：BusyBox sleep 不支持 `0.05`，verbose 诊断确认后改整秒等待，业务断言未改变。失败、诊断与最终结果均保留于 `target/dns-device*`。设备无 socat，且没有可用的显式端口 nslookup 路径，**设备 UDP DNS 未验**；不能把主机 UDP DNS/UDP alias 测试写成设备通过。
- 本批 AddressSanitizer、ThreadSanitizer 各 **352 项全部通过**、命令退出0，无新增豁免。范围为config、dns、transport、core、mihomo五包（含app/main/process）；使用nightly重建std，RUSTFLAGS/RUSTDOCFLAGS一致，复用独立 `target/protocol-asan` / `target/protocol-tsan`。日志为 `target/dns-asan-final.log` / `target/dns-tsan-final.log`；不等于全workspace或第三方C/汇编全量插桩，也不替代设备并发/长稳。
- 普通工具回归已通过TCP80、HTTP30、UDP39、常规TLS25、SS84+6项Rust策略、Reality118、WS248+8项策略、Vision56+1项策略、GeoIP122，加上DNS190，合计 **10个工具992项共同严格用例、15项Rust独立策略**（`target/dns-stage-...`日志）。不包含下列VMess诊断条件结果。
- 本轮VMess普通初轮有 **3项严格用例和1项策略失败**，完整初轮日志保留；诊断包含Go→Go失败及持续大量背景UDP干扰，尚不能据此认定所有失败根因。16组Go-only TLS/chacha单次诊断 **208项通过**，不能关闭原失败。随后对原 `run_suite` 完整矩阵作一次诊断包装，**520项严格用例、32项策略全部通过**，54个candidate均正常退出；256个UDP包的有界source/length/hash采样覆盖首尾，未观察到自echo或跨case增长。证据为 `target/vmess-dns-full-diagnostic-1794079856489623000/evidence.jsonl` 与 `target/vmess-dns-full-diagnose.log`。
- VMess诊断包装把Go/Rust `log-level` 从silent改为debug，增加日志线程/采样，**改变调度，不能视为普通工具同等时序条件**。本批DNS代码没有为该诊断继续修改；诊断通过不解释或覆盖初轮3项严格/1项策略失败，原失败根因仍未解。普通992/15与诊断520/32分开报告，**不能无条件宣称1512/47普通整轮全部通过**，也不据此宣称长期稳定。


## Linux TPROXY TCP/UDP 接线与隔离内核验收阶段（2026-11-08）

- 顶层 `tproxy-port` 同时接 TCP/UDP，0 关闭；正常启动先完成所有必需成对绑定，UDP失败释放同族TCP，后续失败回收先前监听。`allow-lan: false` 绑定127.0.0.1；允许LAN且wildcard时显式IPv4/IPv6-v6only，仅EAFNOSUPPORT/EPROTONOSUPPORT允许略过一族。权限、选项与地址冲突失败不降级；非Linux真实bind固定Unsupported，纯`-t`不做权限探测。
- TCP原始目标取accepted local_addr/getsockname；UDP取Linux original-destination cmsg，缺失、重复、错family、TRUNC/CTRUNC、不可表示scope/flowinfo和mappedv6拒绝，不以listener地址补全。safe socket2 0.6.5/nix 0.30.1封装和Tokio UdpSocket::from_std＋async_io(READABLE, recvmsg闭包)承接平台边界，本批未添加项目内unsafe实现。接口地址有界枚举供自身监听回环拒绝；同端口远端地址不一概封锁。
- 原始source IP/port经with_source_addr进入FlowMetadata。透明TCP在协议探测/认证前分流，不读取或重写HTTP/SOCKS前缀，不发送代理成功应答；authentication用于显式代理入口。core继续先还原Fake-IP、拒绝未知地址，再按原规则选择出站，不因新增入口降级直连。
- 共享udp_channel.rs仅提取既有DIRECT/SOCKS5/经典SS/VMess/XUDP的open/send/recv/decode。透明每流一个串行任务、容量1队列，source＋originaldest完整地址为key；普通/透明TCP共256额度，SOCKS UDP/透明UDP共32额度。满额/满队列立即丢弃，成功上行和已授权成功下行续60秒；关闭/取消释放任务、socket、队列和额度。每报重评路由，目标或leaf改变先销毁旧通道。
- UDP真实完整来源先经过协议认证/目标匹配，再以原始目标IP/port绑定reply socket并发给原始source，Fake-IP保持原始回复身份；未知fake/REJECT不创建reply socket，权限或绑定失败不改源回退。回复socket未connect、仅send_to；Go使用connected socket并读取其后续客户包，两者不同。未connect的选择现已通过设备loopback-uid/NAT的连续包、双客户端/延迟回复及IPv4/IPv6矩阵验证；不从单拓扑外推LAN/veth或Nikki接管。
- 缓冲按需分配并循环使用：每listener至多64个65536B载荷Vec，获取/入队均try、无等待回收；双family各保留64个，再加共享最多32flow读缓冲和2listener读缓冲，透明数据预算 **162×65536B=10.125MiB**。此数不含协议/TLS内部缓冲、内核或其他服务，不等于RSS或全进程上限。无逐包任务、逐包大缓冲分配或额外每连接OS线程。
- 本批 `./build.sh check` 在Mac完整通过fmt、clippy `-D warnings`及 **875项Rust workspace测试**：新增UDP12、TCP5、runtime2、common1、config1、非Linux平台1与后加设施example3。app99+main1+process6、common12、config37、transport库95＋example3，其余保持上批数量。用例覆盖重复/空包、source+dest隔离、假地址拒绝、原reply目标、满槽/额度/32flow回收、取消/idle、SOCKS/SS认证及无回退、self-loop、TCP原字节/半关闭和启动失败回滚；测试内注入普通loopback binder，不冒充Linux真实TPROXY。
- 主机Release **7,199,840B**、aarch64 musl Release **7,206,880B**；较DNS上一批分别增加33,424B和105,440B。Linux `--workspace --all-targets` clippy `-D warnings`通过。初次cross在AsyncFd::new出现Tokio弃用警告，已改用UdpSocket::from_std＋async_io标准safe包装后重建通过，无新增unsafe；初始记录`target/tproxy-cross-initial.log`，修后`target/tproxy-cross-final.log`和`target/tproxy-linux-clippy.log`保留。文件体积不等于设备RSS。
- 交叉构建的Linux平台测试exe在miwifi一个私有network namespace中真实运行 **11/11通过**，涵盖cmsg格式/边界、真实recvmsg、空包/容量、后续接收、取消和本地地址有界枚举。初轮runner因设备缺stat退出127，改用readlink核对namespace身份后通过，未更改测试断言；`target/tproxy-linux-platform-missing-stat.log`及`target/tproxy-linux-platform-run-final.log`分别保留失败/最终结果。它们是Linux平台单测，不能当作完整应用被TPROXY策略路由接管。
- 加入最后3项设施example之前，本批六包ASan、TSan各 **385项通过**，六包为common/config/dns/transport/core/mihomo（含app/main/process）；nightly重建std，RUSTFLAGS/RUSTDOCFLAGS一致，沿用独立target、无新增豁免，记录`target/tproxy-asan-final.log`、`target/tproxy-tsan-final.log`。主机SAN不覆盖Linux条件代码的目标平台插桩，也不替代真实内核接管或设备负载。
- 同一主机Release的11个普通Go脚本本批均退出0：DNS190、TCP80、HTTP30、UDP39、TLS25、SS84、Reality118、WS248、Vision56、GeoIP122、VMess520，合计 **1512项共同严格用例、47项Rust独立策略**。记录`target/tproxy-stage-interop-matrix.json`及`target/tproxy-stage-*-interop.log`。此轮VMess以普通工具条件通过520/32；历史DNS批的初轮失败/诊断条件限制仍保留，未据本轮通过解释根因。共同数含Go→Go基线和标明的本地夹具，不全等于新增透明入口对照。
- 设备80项TPROXY矩阵首preflight缺nohup，改POSIX HUP supervisor后上传成功；随后veth创建不支持且未找到对应内核模块文件，setup失败，拥有的进程/namespace/临时文件已清理。`target/tproxy-device-preflight-missing-nohup.log`与`target/tproxy-device-interop.log`保留失败。最终夹具明确采用私有namespace **loopback-uid** 拓扑：固定61111/61112 UID优选源FIB、OUTPUT mark/PREROUTING TPROXY、真实UDP上游端口DNAT，并捕获counter，客户端wire源端口/目标保持。9项FIB（含root专表和backend返向源）已验证；这不是LAN/veth验收。修后最终`target/tproxy-kernel-device-pair-verified.log`退出0，**80项功能检查通过**：76共同严格、2Rust alias策略、2Go基线观察。Go/Rust×DIRECT/SOCKS共4lane，各验证10个nftcounter增量；每candidate验证9个FIB，各lane IPv4/IPv6 origin精确请求次数和真实来源同时证明实际DIRECT/SOCKS路径。Rust真实回复源分别为`.4/.5`，Go两payload都返回首alias`.4`，该差异单列且不复刻。
- 夹具保留两次IPv6源地址检查失败：kernel local metric0路由优先导致非预期source，增加root UID专表后修正。GoProxyFakeTCP初失败由后端缺normal DNS造成，补上合成DNS配置。RustProxy空包失败另外完成nft精确因果对照：Go SOCKS返向prefsrc错误时wrong-source counter+1/correct0、客户端5000ms失败；仅改两条reverse route后correct+1/wrong0且客户端通过。未改Rust来源过滤、实现或任何功能断言，证据`target/tproxy-socks-return-diagnostic-1794083574954769000`。这些是夹具修正，不记为产品修复；修后整轮通过见上述独立最终记录。
- 中间`target/tproxy-kernel-device-final.log`又有一次夹具失败：origin错误假定不同flow的HELD先于RELEASE，`1794083794627851000`证据仅有20B RELEASE先到。修正为固定两槽任意顺序收齐后，以HELD/RELEASE各自原peer回复；无sleep、额外request/ACK/retry，功能断言及原5秒窗口不变。新增3个Rust example测试覆盖两种顺序、重复/未知payload拒绝、原窗口；example test=true进入workspace。修后Mac875及Linux全targets严格clippy通过（`target/tproxy-check-final-pair.log`、`target/tproxy-linux-clippy-final-pair.log`），未改产品源码。
- 最终设备启动资源单样本Rust DIRECT **4020KiB**、SOCKS lane **4028KiB**，各4threads；不是负载峰值或多协议资源预算。矩阵拥有的进程/文件/私有namespace全清理，`ip netns list`为空；清理后可用内存94216KiB只是一次观察。整个80项没有修改生产配置/防火墙或Nikki实例。
- 设备另行 **6项专项通过**：IPv4 TCP、IPv4 UDP、IPv6 UDP占用均使启动失败且无mixed/paired listener残留；TCP自身守卫ActiveOpens仅+1，UDP自身入/出计数仅+1且无反射；两条半关闭DROP连接收到TERM后 **2.483秒退出0**，两probe均退出0且无数据，满足<5秒回收。初轮DROP fixture误等待ESTABLISHED，半关闭实际为CLOSE_WAIT(08)；修正观察状态，诊断probe窗口5→10秒，产品deadline/业务断言未调整。原失败和修后证据分别在`target/tproxy-startup-device-1794082293354764000`与`target/tproxy-startup-device-1794082476772872000`。
- 后续Mac一次完整check中，`required_tls_trust_failure_propagates_before_listening_or_logging`及`geoip_database_paths_follow_run_directory_and_bad_metadata_is_rejected`两个process用例超过原3秒，测试夹具结束子进程后失败，记录`target/tproxy-check-complete.log`。未改断言、超时或产品实现，定向process6项重跑通过，随后完整872项及Linux all-targets严格clippy再次通过（`target/tproxy-check-verified.log`、`target/tproxy-linux-clippy-verified.log`）；**根因未定位，保留为观察，不能称已修复**。
- 加入3项设施example后的中间ASan曾在同两个process原3秒断言再次失败，记录`target/tproxy-asan-pair-final.log`。受控诊断两批各6子进程、三种输出策略均以预期exit1在约4–113ms结束，TLS stderr143B、MMDB127B；原ASan Rust process harness另一次6/6在0.30秒通过。未捕到hung stack，不能据此认定pipe、线程或其他原因，仍不称已修复。
- 测试仅给两个失败分支增强诊断：保留原3秒predicate/assertion，超时kill+wait后记录状态与stderr前4096B（escape_debug）。没有产品源码变化、断言放宽、额外豁免或环境调整。随后相同命令最终完整门禁 **875项**、六包ASan和TSan各 **388项全部通过**，包含3项新设施；日志`target/tproxy-check-diagnostics-final.log`、`target/tproxy-asan-diagnostics-final.log`、`target/tproxy-tsan-diagnostics-final.log`。helper后Linux all-targets严格clippy再验通过（`target/tproxy-linux-clippy-diagnostics-final.log`，此前pair通过记录保留）。这些完整通过不能抹去或解释此前失败，385项是早一轮当时结果，388项是本次独立最终重跑结果。
- 最后Release/cross再次退出0，缓存产物字节/hash与先前已验相同：native **7,199,840B**、SHA-256 `e88bfdc59223045f8974d9be70faf61f029e7847c6319593001409359700f3a1`；aarch64 musl **7,206,880B**、SHA-256 `1e1fede6ba7b6fcc7320ba20f8ce59afa77d954a7be48c5b78c3164ddd403925`，后者与设备80项已验artifact相同，静态ELF无INTERP/NEEDED。测试诊断变化未改变发布产物，体积/hash不替代功能或RSS验收。
- Python设施以-Werror最终 **57项通过**，记录`target/tproxy-python-verified.log`。**仍待验**：LAN/veth、Nikki/设备加密透明协议、完整IPv6/DNS劫持及设备负载/长稳；两项process偶发超时根因仍未明。已完成的loopback-uid/NAT 80项只证明该明确拓扑的内核入口和DIRECT/SOCKS路径。
- 应用及本批验证不修改Nikki生产配置/防火墙、服务或真实代理节点。redir、UDP TUN、完整DNS策略、IPv6劫持、控制API/自动组/provider/热更新等仍有缺口，5份已下载配置不能原样替换。


## 基础 Controller、手动选择持久化与主动 HEAD 阶段验证（2026-11-08）

- 最终 `./build.sh check` **940项全部通过**，包括API32、core134、routing25、config42、app controller集成3；Python `-W error` 设施 **68项**通过。最终日志为 `target/controller-check-http-final.log`、`target/controller-python-http-final.log` 与工具修后设施记录。未跳过用例、缩小成员比较或增加sanitizer豁免。
- 新建 `mihomo-api` 复用axum/tower-http/tower和既有Hyper1/Tokio；只启用必要HTTP/1特性，不引入新运行时、reqwest、WS或H2。实际REST支持根/version、公共节点/组/规则/config/provider查询、手动选择、三mode与真实指定路径的HTTP/HTTPS HEAD；`-v`输出真实Rust版本。secret/CORS、未知/隔离节点失败关闭、mode原子更新和Fake-IP保护均接入运行时；不返回伪造延迟。
- 测试覆盖认证/token优先级、CORS真预检/普通OPTIONS、集合尾slash、错误JSON、严格body与PATCH不部分生效、8探针和2组请求预算、节点/组共享配额、等待纳入同一绝对截止、取消关闭实际socket/回收配额、半关闭基础设施、HTTP HEAD分片/1xx/无重定向、合成证书verified HTTPS和ALPN。8KiB/64headers、64KiBbody、超大成员边与18129条完整规则、1/4/8MiB输出预算及最后Bytes owner释放均有用例。
- 选择持久化默认true，但当前仅controller开启时初始化；独立 `selected-cache` ≤512KiB/257项/每名512B，5秒单writer与正常停机最终保存。写失败保live/dirty，暂时移除组/成员的旧选择保留，满额优先活动组并有界淘汰缺席记录。包含坏缓存/文件错误、并发generation不误清新选择、PUT当前默认覆盖stale、同端口重启恢复与忙controller不改旧缓存的测试；不与Go bbolt互读。
- 同批修复 `mode: Rule` 大小写与无fallback时的惰性fallback-filter校验过严；坏类型仍拒绝，非空fallback、DoH/策略等依然不支持。非空proxy/rule-provider与外部UI/TLS/Unix/pipe controller有效配置明确拒绝，空provider查询不掩盖未实现功能。
- 最终主机Release **8,322,160B**，SHA256 `f29f0c5880776cdec930acc085b44fd2227296039d12975f63789d90fa2f7940`；aarch64 musl **8,300,168B**，SHA256 `05b08c041260db6bdee49dc4304a71c1cc4d4815c5e5e5d7a13b90674eafe491`，ELF64 little-endian/AArch64、无INTERP/NEEDED。主机/musl Release与Linux all-target严格clippy均通过，记录 `target/controller-final-builds.json`、`target/controller-final-artifacts.json`；新依赖增大体积，未以主机字节数代替RSS或设备负载。
- 最终固定native产物旧11工具 **1512共同严格/47Rust策略**通过；扩充controller **176共同严格/12Rust策略/4Go策略观察**通过，共 **1688共同严格、59Rust策略、4Go观察**。协议工具旧差异继续分列，历史VMess失败根因不因本轮通过而关闭。原首轮、HTTP补充前产物的1626/63记录保留，不能归到最终hash。
- 最终12工具首轮有 **Go自身/group尾slash比较失败**：175/176控制严格通过，Rust相应88/88通过。固定Go从map枚举组列表无排序，工具误把两次列表排列作为契约。保存该失败与完整合成响应；设施先补确定性反序及all/now/history/extra/字段变化负例，只归一 `/group` 顶层列表name顺序，其余字段与组内顺序仍严格比较。一次修后controller176/16全过、产物前后hash相同；不重试功能请求。证据为 `target/controller-stage-http-final-interop-matrix.json`（保留原失败）、`target/controller-interop-http-final-controller-ordered.log`（修后）及 `target/controller-acceptance-final.json`（分列汇总）。
- ASan、TSan各 **476项全过**，覆盖common/config/dns/routing/transport/core/api/mihomo八包，nightly重建std、同RUSTFLAGS/RUSTDOCFLAGS、统一Cargo调度、无新增豁免。命令沿用前节sanitizer方式并增加routing/API等包，日志 `target/controller-asan-http-final.log` / `target/controller-tsan-http-final.log`。这不是第三方C/汇编全量插桩或设备sanitizer证据；历史process原3秒偶发失败仍未归因，本批未调整阈值。
- miwifi最终私有实例 **8/8功能组**通过：401/授权真实版本、库存/空provider、手选与三mode、指定HTTP节点和组HEAD绕过MATCH REJECT、501、TERM后同controller/mixed端口重启恢复选择、store-selected=false不创建缓存、CLI版本。origin ledger严格 **3次且全部HEAD**，功能请求零重试，Rust正常退出，核exe/完整cmdline/starttime/owner与cwd后清理。单样本API实例 **6336KiB/5threads/12fds**，无controller backend **4900KiB/4threads/11fds**，不是峰值或吞吐。该设备验证只有合成HTTP代理路径，根信任初始化成功不表示设备HTTPS握手/加密透明路径已验。
- 设备初轮在readiness失败，0组功能执行，身份清理成功。独立uhttpd最小对照证明：index0600时403，只改0644后200；CGI0700时403且无ledger，只改0755后204且1次HEAD。仅修公开合成web文件权限，私有父目录仍0700、配置/ledger0600；产品与最终musl hash均未改变。失败、原因与最终8组分别记录 `target/controller-device-http-final.log`、`target/controller-device-diagnostic-uhttpd.log`、`target/controller-device-final-v2.log`；未变更Nikki、生产配置/服务、防火墙、路由或真实节点。
- 初始编译的缺导入/axum feature/借用closure Send错误，以及Debug标签触发旧脱敏断言均经修后门禁验证，不隐藏初轮日志。超限头测试收到431后伴随TCP reset，设施改为仍必须收到431、允许其后reset；不接受空断连，不改8KiB/64字段限制。产品未为通过而放开字段或降低边界。
- **保留的策略与缺口**：selector/patch严格拒绝未知/重复/trailing JSON；URL≤2048B、无userinfo/fragment、预期状态严格u16、30秒/并发/历史配额为Rust有界策略。Go未知GET未认证为404文本，Rust为401；已认证fallback错误及普通OPTIONS保留固定JSON，而Go有空/文本body。UI、WS遥测/连接/日志、配置重载/SIGHUP、自动组/provider、UDP TUN与完整DNS/IPv6/LAN/Nikki接管、设备加密代理流量和负载长稳仍未完成，不能把本批短测称为生产可替换。


## Linux TUN 开发批次（2026-11-08，历史验收过程）

本批接入有界 Rust 用户态 TCP/UDP TUN、DNS 劫持和本地 ICMP echo，复用 smoltcp/etherparse/tun-rs；配置、共享限额、设备独占及生态选型见 ARCHITECTURE.md。以下保留各历史阶段的证据和失败；最终 `dd7f932` 产物的私有内核矩阵结果见后文 Reality 合并阶段，不能将旧设备平台单测当作新产物或生产 Nikki 接管验收。

- 最终主机 `./build.sh check` **1031 项全部通过**，包含 TUN 38 项、双栈 TCP 身份及 UDP 突发回归、真实包层 DNS TCP FIN 回归和辅助工具参数测试；日志 `target/tun-check-udp-tuple-final.log`。Python `-W error` 设施 **165 项通过**，日志 `target/tun-python-lane-origins-final.log`。Linux workspace/all-targets 严格 clippy、主机/musl Release 与例程构建通过，见 `target/tun-stages-udp-tuple.json`。
- 最终九包 ASan、TSan 各 **567 项全部通过**，范围为 common/config/dns/routing/transport/core/api/tun/mihomo，仍用 nightly 重建 std、相同 RUSTFLAGS/RUSTDOCFLAGS，无新增豁免。日志 `target/tun-asan-udp-tuple.log`、`target/tun-tsan-udp-tuple.log`；不覆盖 Linux 条件代码的目标平台插桩或第三方 C/汇编全量插桩，也不关闭历史 process 原 3 秒偶发失败根因。
- 主机 Release **8,691,344B**、SHA256 `28d6e30c68932c9a423c3b0134ea0703e680cfb14407e1b5122fee878e4f81a5`；aarch64 musl **8,690,752B**、SHA256 `9d1fcf2de162e8d854c4d7d973305d309bf7501462f937e6ec6df35c87d50132`。本次在 UDP 队列和 TCP 身份修复后重建，两份产物的大小和 SHA 已复核，见 `target/tun-artifacts-udp-tuple-final.json`。先前程序及两个数据探测工具的 ELF64/AArch64、无 INTERP/NEEDED 检查保留于 `target/tun-elf-check.json`，不将旧产物的检查冒充当前完整设备验收。
- 同一主机 Release 的 12 工具普通 Go 互通回归 **1688 项共同严格、59 项 Rust 策略、4 项 Go 策略观察通过**，各工具退出 0，记录中的 Rust SHA 与上述主机产物一致，见 `target/tun-udp-tuple-native-interop-matrix.json` 及各工具日志。controller 的 policy 汇总包括 4 项 Go 宽松 JSON/WS 行为，不能将工具总计 63 项全部称为 Rust 策略。既有 VMess 历史失败原因仍未关闭。
- 修复了 IPv6 UDP 零校验和误接受、重组器新终片截短历史范围造成越界、重复片后驱动未在原绝对 30 秒期限唤醒，以及 DNS 正常 TCP EOF 未 shutdown 写侧导致真实 TunStream 发 RST。DNS 和定时器唤醒用例先保留失败日志再修复；重组越界成组补双栈冲突/容量/合法复用测试后实现。原失败分别保留于 `target/tun-library-batch-types-fixed.log`、`target/tun-unit-repaired.log`、`target/tun-dns-fin-red.log`、`target/tun-fragment-expiry-red.log`，修后证据不删除旧失败。
- Linux 首轮 all-targets 揭示 raw 例程误用 nix recvfrom 的 flags 参数；改用安全 recvmsg + IoSliceMut，保留 MSG_TRUNC 与真实全长检查。musl 不支持 vendor manifest 的 cdylib 输出，打包类型收窄到 Rust lib，原始 Cargo.toml.orig 保留；未放宽严格 clippy。修后 Linux 全目标检查与构建通过。
- miwifi 私有 namespace 中 **54 项平台单测通过**：TUN 38、raw probe 7、私有计时器 9，例程截断检查实际验证 31B 数据报仅有 7B 缓冲时仍报告完整长度，计时器包含正常退出、TERM、2 秒强杀与回收。例程与测试二进制 SHA 上传核验，最终 namespace/进程/临时目录清理及宿主网络指纹不变通过，见 `target/tun-platform-binary-identity-final.log`。这些库测试使用模拟包设备，不是 Linux TUN 接管流量矩阵。
- 设备首次预检因没有 timeout 命令及 BusyBox applet 失败，未创建 namespace。新增仅验收用的受限 Rust 计时器，工具不依赖系统 timeout。随后两次平台设施失败源于共享 spawn_script 对包含多行 -c 参数的命令 rsplit，错误地把 umask/HUP 设置插入脚本参数；真实 argv 诊断定位后，独立组装 guard 与完整命令。保留完整 argv 比较，并新增真实子进程多行参数回归。失败两次的 33 项库测试已运行通过，但未记为整体设施成功；均已清理且宿主网络指纹不变。日志 `target/tun-platform-device-first.log`、`target/tun-platform-device-private-timer.log`、`target/tun-platform-device-identity-diagnostic.log` 与修后日志分开保留。
- 首次 MTU9000 完整矩阵在 Go 第一个 IPv4 TCP 连接失败，未放宽共同语义。独立 A/B 在同一私有 namespace、同二进制/config 中确认：all/default/TUN 的 accept_local 原为 0，peer 回程 FIB 正常，但 origin-local 源地址入站 FIB 返回 Invalid argument；仅将该私有 TUN accept_local 设 1 后，FIB 正常且严格 70001B、来源、完整 payload/count 通过。原因是 loopback UID 拓扑将合成 origin 也赋给 lo，回包需允许本地源经 TUN 入站；这不是产品或宿主 sysctl 修改。原失败 `target/tun-device-full-first.log`、对照 `target/tun-accept-local-diagnostic.log` 及其三份 FIB/sysctl 快照均保留，清理/宿主网络指纹检查通过。
- 修正拓扑后，第二轮在 Go IPv6 raw UDP 分片来源检查失败：helper 完整 8192B 回显通过，但 origin 收到原始 TUN client `fdfe:dcba:9876::1` 而非 DIRECT 出站源。固定 sing-tun 0.4.22 的 IPv6 TransportProtocol 只读基础 NextHeader；44 无 TCP/UDP/ICMPv6 分支而默认 writeBack，原片直接交内核重组并 local-deliver，未进入 mihomo 规则/出站。首次失败 `target/tun-device-full-local-source.log` 与 origin ledger 保留。工具新增严格负向 Go 观测，必须同时有成功回显、精确原始源、单条完整 8192B/hash/有效端口且无错误；其他来源/坏包仍拒绝，Rust 和普通 UDP 来源检查不变，Go bypass 也不计入用户态分片回包覆盖。
- 独立启动专项的 3 个功能用例已通过：mixed TCP、DNS UDP、controller TCP 忙端口均返回对应 AddrInUse 上下文；内核 netlink 逐项捕获同 ifindex 的新 TUN DOWN→Deleted、从未 UP，原占用进程/socket inode/tuple 不变，后两项先绑定的 mixed 端口亦已释放。整轮随后因两份 released-mixed 证据 basename 重复而在独占保存时失败，尚不计为整个专项验收通过。失败目录在确认 namespace 全空、自有执行程序全退出、4 个上传 SHA/inode2757/owner及宿主指纹后，补存两组原日志并安全清理；恢复记录在 target/tun-startup-recovery-*。仅修设施的唯一命名和原始异常保留，需完整复验清理。
- 修后启动专项完整复验的 **3 项功能及清理通过**，原占用 tuple 不变、新 TUN 从未 UP、先前临时 mixed 端口释放，见 `target/tun-startup-device-gzip-fixed.log`。该轮使用上述 musl 产物，上传 SHA 已核验，namespace 清理及宿主网络不变通过；activate ioctl 自身失败的回滚仍未验证。
- 第三轮尚未创建 namespace 或执行功能请求，45,678,752B Go artifact 原始上传在固定 60 秒期限超时；该轮已核身份清理且宿主指纹不变。SSH 压缩协商为 none；独立只读 gzip stdin 对照证实设备解码有效，level1 同一 Go artifact 可缩为 18,489,690B。设施改用有界本地临时 spool/流式 gzip 传输，保留原 60 秒与最终解压后 SHA 校验；不靠重试功能请求或延长期限掩盖失败。
- 新增多行 argv 回归在集中 Python130 项中曾出现原 3 秒 communicate 超时；受控诊断显示 shell guard 的外部 readlink mock 尚未进入、child 尚未启动，不能将其归因 JSON 交接或声称历史平台阻塞已定位。测试改为同一 shell 内严格 builtin mock、原子 argv JSON 发布，并添加所属 processgroup/子进程 TERM/KILL/wait 回收；3 秒与完整 argv 断言均未放宽。定向25项与最终142项全过；失败日志 target/tun-python-go-observation-startup-final.log 保留。
- 压缩传输实际成功后，Rust 首个 DIRECT/peer lane 的 IPv4 TCP70001B/server-first/半关闭、UDP空包/8192B/连续包/双目标通过；双客户端突发缺失一份上行，origin ledger 仅收到第二份10B请求，非回包校验误差。独立审查确认入口队列容量1与已有2个载荷配额不一致，消费者未调度时第二条被try_send(Full)丢弃。另发现smoltcp半连接有效RST退回Listen及MSS0拒绝路径可留下旧socket，随后B被旧A Entry发布，错用来源规则身份。其后新增 1 项双栈 UDP 突发和 4 项双栈 TCP 身份回归，先确认 5 项失败，再将入口队列与现有2个载荷配额对齐，并在 TCP ingress 后清理残留 Listen/端点不符状态、发布前复核固定 FlowKey；修后 TUN 38 项通过，红/绿日志 `target/tun-udp-tuple-red.log`、`target/tun-udp-tuple-green.log`。此前设备失败 `target/tun-device-full-gzip-final.log` 和 `target/tun-device-1794096690848788000` 保留，整轮清理/宿主指纹不变通过。
- 最新 MTU9000 完整矩阵运行 **763.6 秒后失败**：修后 Rust 双客户端用例已通过，随后在 Rust proxy/peer lane 的 IPv6 `udp-large` 失败；该轮尚未完成完整矩阵，不能以此前已过部分或普通 Go 回归代替。日志 `target/tun-device-full-udp-tuple.log` 保留，身份核验后的清理及宿主网络指纹不变通过。失败根因仍在诊断，尚未证明属于夹具。
- 后续全新私有实例的单次 Rust proxy/peer IPv6 SOCKS UDP8192 诊断通过：origin 前后身份均有效、约 26–30 秒存活，严格来源、8192B/hash/单请求及 TUN counter 通过，最终清理与宿主指纹不变。该结果见 `target/tun-focused-ipv6-socks-udp-guard-fixed.log`，只证明新实例中的单项路径，不解释此前完整矩阵失败。诊断首轮在功能请求前因目录名不符合既有 UID 白名单拒绝；仅修命名，原拒绝及完整清理保留于 `target/tun-focused-ipv6-socks-udp-final.log`。
- 单 SSH 身份收集合并后，下一完整矩阵通过 Rust 第四 lane 的 IPv6 大 UDP 及全部普通 TCP/UDP/DNS 项，随后 raw 分片批次失败；失败时两个 origin 分别已运行 609.551/609.112 秒，身份存活检查均为 false，而夹具固定寿命为 600 秒。该项缺少存活端点，不能据此判产品通过或断言此前失败都由到期造成。原始失败与身份记录保留于 `target/tun-device-full-binary-identity.log`；需把 origin 生命周期对齐四个独立 lane，保留每个 origin 的原 600 秒、业务时限、严格 ledger 和零功能重试，再完整验证。
- **当时待完成**：MTU9000 完整 Go/Rust 内核流量矩阵需在修正后的私有拓扑和明确的 Go 负向观测下完成，MTU1280 边界矩阵尚未通过。设备独占冲突、TCP/UDP 双栈真实收发、DNS 劫持和分片回包须分别按真实结果记录。当时尚不能称本批 TUN 已完成设备验收；LAN/veth、Nikki 生命周期/服务切换、完整 IPv6/DNS 接管、加密透明协议及负载长稳仍未覆盖。

- origin 已改为每 lane 独立创建/停止，保持同地址端口、原 600 秒寿命、原功能时限与单个跨 lane Go backend；每 lane 使用唯一 ledger。新增 7 项设施覆盖模拟总时长超过 600 秒、Go/Rust 四 lane、同端口/固定 UDP peer 重绑、失败零重试及两层清理原异常保留；最终 Python165 项通过。真实 Go SOCKS association 与同 namespace 重绑仍须由后续完整设备矩阵证明。第三方 tun-rs 的原始 CRLF 与上游空白原样保留；项目代码及归档比对的两个补丁文件新增行检查通过，发布归档差异仍恰为两文件。

## Reality 惰性兼容选项阶段（2026-11-08，合并 TUN 开发批次）

本阶段只调整 Reality 选项的静态接纳边界，继续使用固定 Chrome120/Firefox120 profile；不将配置可编译、合成 Go 互通或旧设备证据等同于实际节点及完整 Nikki 替换验收。

- Reality 的顶层 `alpn` 接受字符串列表并保持 profile 原有 `h2`/`http/1.1`，不把用户列表写入 ClientHello；`reality-opts.support-x25519mlkem768` 接受布尔 false/true，但固定 profile 仍使用原有经典密钥组，不添加 ML-KEM。错误字段类型、未知选项及不支持的指纹仍隔离；普通 TLS 的 ALPN 接纳边界未放开。chrome/chrome120、firefox/firefox120 仍是固定120版，不代表 Auto、Chrome133 或 PQ 能力。
- 成组测试覆盖合法/畸形元数据、无 resolver/TLS 提前初始化、错误节点在 DNS 前隔离、实际 ClientHello ALPN与经典 shares。新增双浏览器坏 Finished 负例使用正常 Reality HMAC、真实 Ed25519 CertificateVerify及有效重封 AEAD 标签，仅翻转 Finished verify_data；正常对照要求解密/重封后的整份 flight 与原始字节相等，客户端必须拒绝坏 Finished。历史阶段“未补坏 Finished”的记录保留，现阶段补齐该独立负例，不据此声称完整 rustls 上游测试资产已执行。
- 合并后 `./build.sh check` **1036 项全部通过**，见 `target/reality-tun-recheck-check.log`；比1035项初轮增加1项 DNS 端口冲突设施负例。Python `-W error` **172 项通过**，见 `target/reality-tun-python-diagnostics-final.log`；failure-only诊断补强前的169项结果保留于 `target/reality-tun-python-final.log`。主机/musl Release与Linux严格clippy通过，见 `target/reality-tun-stages.json`；该文件保留初轮TSan失败，集中复验成功另见 `target/reality-tun-recheck-stages.json`。
- ASan、TSan集中复验各 **583 项通过**，日志 `target/reality-tun-recheck-asan.log`、`target/reality-tun-recheck-tsan.log`，范围为 common/config/dns/routing/transport/core/api/tun/reality/mihomo十包，沿用 nightly 重建std、相同 RUSTFLAGS/RUSTDOCFLAGS，无新增豁免；不是设备sanitizer或第三方C/汇编全量插桩证据。
- 初轮TSan在 DNS `tcp_bind_failure_rolls_back_udp` 的UDP重绑断言出现 AddrInUse，见 `target/reality-tun-tsan.log`，没有TSan数据竞争报告。旧测试只占TCP，不能区分原UDP已被占用与TCP失败后的回滚；原端口占用者未确证。原断言定向通过日志 `target/reality-tun-tsan-dns-targeted.log` 保留，不将重跑通过当作根因证明。测试设施随后在正式验证前同时持有TCP/UDP guard，仅在最多32次端口分配中跳过冲突；产品调用及回滚断言各单次，保留失败地址和初始错误，并新增“UDP先占、TCP同端口不构成TCP回滚证据”的负例。没有修改产品绑定或回滚逻辑、扩大时限或放宽断言。
- 新主机 Release **8,691,344B**、SHA256 `ef3cbcc188e87effc9dd2f0c6fcab351ff6b21c4c88969bd4f7e0a04046d911c`；aarch64 musl **8,691,256B**、SHA256 `2af694f4ad5e7f2cc39654d9b0714d636384d78eea8bc9961c460a97d88c09e5`，见 `target/reality-tun-artifacts.json`。上节54项平台单测与3项启动回滚/清理证据属于旧 `9d1fcf…` 阶段，不能挂到新 `2af694…` 产物。
- 全新静态订阅审计 `target/subscription-audit-reality-tun/details.json` 中 **15 个 Reality 节点隔离编译可接受**，其中1个来自重复 YAML 键原文的规范化观察视图；该视图不改变原文严格拒绝。**5份订阅原文仍全部编译失败**，仍有DNS/provider/完整配置等缺口。审计只读取静态材料，不连接真实代理节点，不能据此称订阅原样可替换。
- 独立 debug 产物的合成 Go Reality 专项 **182项共同严格、4项观察通过**。新 Release 普通12工具回归在 Reality 停止：**181项共同严格通过、1项失败**，Go一项UDP在原2秒时限内超时、Rust对应项通过；前6工具退出0，记录 `target/reality-tun-native-interop-matrix.json`。原失败保留，尚未确定根因。工具随后只在失败时采集现有origin计数/来源、association端点和经过时间，原样重抛原异常；不加请求、重收或时限，也不把元数据当作内容/echo/Go guard证据。补充独立Reality完整182严格/4观察通过，随后Vision/WS/GeoIP/DNS/controller退出0。与首轮前6工具的同SHA结果合并，最终12工具分项汇总为1752共同严格、59 Rust策略、4 Go控制面观察，见 `target/reality-tun-native-interop-final-matrix.json`；初轮矩阵仍独立保留，不把这次补充通过称为已解释或修复原Go超时，也不称单次整轮12工具无失败。
- 已验提交 `dd7f932` 的新 `2af694…` musl产物使用每lane独立origin，**MTU9000完整矩阵及MTU1280边界均退出0**，分别运行1533.42秒、533.3秒，见 `target/reality-tun-device-stages.json`。完整日志 `target/reality-tun-device-full.log` 记录224次功能尝试、168项共同严格、28项Rust策略、32项Go基线观察；边界日志 `target/reality-tun-device-mtu1280.log` 记录48次尝试、16项共同严格、16项Rust策略、20项Go基线观察。各功能请求无重试，两轮身份核验后的清理通过，宿主网络指纹均保持 `6454ef8fa0496ccbff355527908c71eec0cd7532c53925d10ff2257327407a65`。
- 完整矩阵的8192B回包小于MTU9000，不能单凭该轮证明过MTU回包。MTU1280边界中Rust `over_mtu_replies_verified=true`，Go为false：固定Go的IPv6 raw fragment沿已记录的内核bypass路径交付，不计为Go用户态重组/分片回包覆盖。分片重叠、IPv6扩展头的设备路径仍未验证；已有单元测试证据与设备证据分开，不把它们合称设备全分片支持。
- 本次只证明私有namespace、loopback UID拓扑下，DIRECT/SOCKS出站与 `stack: mixed` 用户态基本TUN的双栈TCP/UDP、DNS劫持、基本分片回包、本地echo及设备生命周期路径。上节各次失败和未明原因继续保留，后续成功不关闭旧失败根因。固定指纹范围以外的Auto/133/PQ、实际节点互通、LAN/veth、Nikki服务切换、生产加密透明路径、负载长稳及自动路由仍未验收或未支持。
- 已验工件封存清单为 `target/accepted-dd7f932/artifacts.json`，包含上述native `ef3cbcc…`、musl `2af694…` 及探测/计时工具的大小、完整SHA与不可变副本路径。当前主工作区的REDIR开发改动不在该验收提交或工件范围内，不能依据此节称REDIR已支持；旧54项平台与3项启动专项仍归其原阶段。


## REDIR 初轮开发验证（2026-11-08，历史验收过程）

本批在主目录实现 Linux `redir-port` TCP 原始目标恢复与同端口透明 UDP；配置、必需监听回滚和预算见 ARCHITECTURE.md。以下仅记录初轮冻结源码的证据，不能替代最终源码和产物验收。固定 Go 仍为 `ac017cdd246ce8bd547653d927e7bf77d7ee73d5`。初轮输入及产物已另存 `target/redir-initial-checkpoint/`，后续不得将新二进制归到这些旧结果。

- `./build.sh check` **1049项通过**，含fmt与严格clippy；Linux workspace/all-targets严格clippy通过。Release、aarch64 musl及十包ASan/TSan各**596项**通过，见 `target/redir-core-check.log`、`target/redir-core-linux-clippy.log`、`target/redir-stages-initial.json`。Python设施完整**198项通过**，见 `target/redir-python-complete-initial.log`。
- miwifi私有实例Linux平台库测试 app132/config61/transport114合计**307项通过**，probe另**10项通过**，两者均完成身份清理与宿主网络不变检查；这是平台单测，不是实际REDIRECT内核矩阵。记录 `target/redir-linux-units-initial.log` 与 `target/redir-probe-linux-tests.log`。
- 同一初轮主机Release的12个本地Go工具整轮均退出0，共**1752共同严格、59Rust策略、4Go控制面观察**，见 `target/redir-native-matrix.json`。controller的16项策略含12Rust/4Go，不能全部计入Rust；这些普通协议回归不能代替新入口的设备流量验证，也不解释旧Go Reality UDP超时或VMess历史失败。
- 初轮主机Release **8,691,520B**、SHA256 `3002df7ff14faf9cc2dce7b35970151a7f2b58f04ffc88b37b954b8250cce181`；aarch64 musl **8,701,904B**、SHA256 `1a1600d0199948b35250ae3794f331df7b035fd8934d4d2059466de8400a5430`。musl程序及probe已核ELF64/AArch64、无INTERP/NEEDED，见 `target/redir-elf-check-initial.json`。这些是初轮工件，后续地址族修复需另记新hash与验证。
- Linux红测确实捕获UDP自目标集合误纳入TCP-only listener：快照期望3个UDP endpoint而实际有7个TCP endpoint；修正后原断言及完整307项通过，原红/绿材料保留在 `target/redir-snapshot-{red,green}-*`。一次性驱动随后在结果后处理误读panic输出和filtered数量，原始退出码与stdout/stderr已单独核实并补sidecar，不掩盖原失败。
- 设施曾存在后台子进程启动后父shell提前退出而遗留子进程的问题：测试先红后修 `tools/test_tproxy_client.py` 自有进程组清理及有界转义诊断，原3秒/1秒期限与退出状态保留，定向12项及完整198项通过。该独立缺陷不解释原138项组合中的偶发rc1；该次及历史进程超时原因仍未确定。
- TERM验收必须核同一进程身份并实际成功发TERM，记录 `signal_sent=true`，在原5秒内消失且probe无应用字节；不能把通用stop对已退出进程的早退计成TERM成功。protocol-prefix probe用两条真实连接核81B原样回显及TAIL，tcp-wait-close原窗口仍5000ms。主机自建probe夹具曾继承nonblocking模式，修正夹具socket模式后的10项通过，与产品及probe时限无关。
- 初轮审查另发现wildcard自目标判断未区分地址族，会让IPv4-only listener误拦合法同端口IPv6服务；此问题尚待成组回归与修复。实际双栈socket的V6ONLY语义必须按socket确认，不能靠改变监听模式或宽松自环策略绕过。现有runtime失败分支测试不能证明成功原目标转发；实际正向路径须依据设备server-first/protocol-prefix/来源及origin ledger。共享配额底层测试和接线审查通过，初轮runtime测试没有跨所有入口耗尽256/32的覆盖。

初轮固定产物的私有内核矩阵已退出0：**88次功能尝试、76共同严格、13Rust策略、6Go观察**（Rust策略含5项启动回滚、2项TERM及6项独立UDP行为），847.87秒。TCP经双栈NAT REDIRECT、UDP经同端口TPROXY，结合counter与完整origin ledger验证DIRECT/SOCKS实际路径；两条TERM均确认已发信号且无应用字节，身份释放0.849/0.643秒。`target/redir-device-all-initial.log`及`target/redir-device-stages-initial.json`保留完整过程，最终清理通过，宿主网络SHA256 `6454ef8fa0496ccbff355527908c71eec0cd7532c53925d10ff2257327407a65`不变。

独立UDP NAT-only诊断143.14秒、4项观察，Go/Rust两族均为`reply-missing`、origin0报文、redirect counter各+1，**supported=false**；没有转用TPROXY获得该诊断结果。`target/redir-device-udp-nat-initial.log`记录独立观察及完整清理，宿主网络不变。不能将诊断脚本退出0解释成UDP NAT转发支持。

初轮仍有上述跨地址族误拦截，不能以原矩阵覆盖未测边界或新产物。随后以封存旧产物对TCP/UDP各做一次独立同端口IPv6回归，两项均复现：client REDIRECT/TPROXY counter增加、outbound地址DNAT为0、origin只有ready记录，候选/源端身份仍有效，完整清理通过，见`target/redir-family-device-{tcp,udp}-red.log`。新源码修复及其最终平台/内核验收须另记。LAN/veth、生产Nikki接管、实际加密节点、完整订阅、负载长稳和自动路由不在本轮已验范围内。

### REDIR 地址族修复与后续验证（历史过程，最终结果见下节）

- 两项主机红测先复现 IPv4 wildcard 对本地 IPv6 同端口误拦截；修复后按 canonical 地址族匹配，并只为实际 dual-stack IPv6 wildcard 添加 IPv4 alias。DNS TCP/UDP 独立读取实际socket；仅透明入口启用时收集覆盖，不改变普通监听策略。记录`target/redir-family-guards-red.log`。
- 修复后的主机门禁**1055项通过**，Linux严格clippy、Release/musl通过；完整Python设施**207项通过**，见`target/redir-family-final-{check,linux-clippy,python}.log`。当前主机产物SHA256 `5745833cb81db6b5f17181d126649d482119f550dcb1b999612c2de8ecbe32fc`、8,691,520B；musl产物SHA256 `bfa2052618c0a5617958036e9028c8dad94e7b458ae5af51b5302486f5dd85ba`、**8,701,592B**，ELF64/AArch64无INTERP/NEEDED，见`target/redir-family-artifacts.json`。同一新主机产物12个普通Go工具整轮退出0，**1752共同严格/59Rust策略/4Go控制面观察**，记录`target/redir-family-native-matrix.json`。
- Linux平台首次五包运行 app136/API37/config61/DNS40通过，transport117/119；失败来自新增测试把绑定前requested V6ONLY当成绑定后实际值。修正为查询helper调用前后实际flag一致，并保留native wildcard requested值、全部7种实际socket场景及收发/原3秒断言。修后完整五包 **493项通过**（136+37+61+40+119），无ignored/filtered，库存匹配、完整清理与宿主网络不变通过，见`target/redir-family-final-linux-units.log`；原失败在`target/redir-family-linux-units-1794107745334458000/`保留，没有更改产品socket策略。
- 新musl产物的两项实际内核回归通过：IPv4-only mixed/DNS wildcard与同端口IPv6目标共存，TCP经REDIRECT、UDP经TPROXY；IPv6 origin绑定另一个地址但端口不变，root仅地址DNAT，严格原目标/来源、1B TCP server-first或8192B UDP、单次请求/hash、owned监听与各路径counter均验。两项是独立Rust回归，不计Go共同严格。使用已封存的probe `a4b15c…`，见`target/redir-family-device-green.log`，整轮退出0、完整清理且宿主网络指纹不变；与旧产物两次红测构成实际设备回归对照。
- family设施审查发现合法的specific UDP回复socket会被后置检查误当IPv6 DNS监听：先加正常/异常身份与状态测试，再仅在后置检查允许一条精确、candidate-owned、未连接的原目标回复socket，前置仍严格；保留foreign/connected/wildcard/重复拒绝与稳定监听快照。红/绿设施记录`target/redir-family-specific-reply-{red,green}.log`，不改功能来源、ledger、计数或5秒期限。
- 一轮十包ASan/TSan各**602项通过**，见`target/redir-family-{asan,tsan}.log`。随后因Linux测试设施修正而集中复验时，ASan在关闭probe的reset分支失败，不能称最后一次SAN整轮通过。原失败`target/redir-family-final-asan.log`保留；独立800样本诊断捕获macOS reset后SO_RCVTIMEO返回EINVAL、随后read可返回ConnectionReset，记录`target/redir-close-reset-diagnostic.{rs,log}`。关闭probe仍需在原截止与零应用字节契约下修复、复验并重建，最终完整REDIR矩阵尚待新probe执行。

- 关闭probe随后新增两组测试先复现已成熟reset后的配置错误、WouldBlock后过早失败（12项中10通过/2失败），见`target/redir-close-probe-red.log`；改为一次非阻塞设置、按原绝对deadline读EOF/reset，pending时最多短睡1ms，不重发请求、任何应用字节仍拒绝，原50ms与5秒不变。最终固定输入473项的集中门禁**1057项**、十包ASan/TSan各**604项**通过，Linux严格clippy与Release/cross通过；新probe的ELF64/AArch64静态产物537,800B、SHA256 `a6b153a842ac2bd7abf9abe43616a24639688bd911f06ff7773ed7fcff7fecd7`，Linux设备probe **12项**通过并完整清理，见`target/redir-probe-fixed-{stages.json,linux-probe-tests.log,artifacts.json}`。两个主程序hash和大小保持上段一致，普通Go12工具结果仍对应同一主程序。原ASan失败和诊断继续保留；使用最终新probe的完整all/UDP NAT/family设备验证正在串行执行，尚不能归为最终整批设备通过。


## REDIR 最终冻结产物验收（2026-11-08）

本节对应473项冻结输入、主程序`bfa205…`与最终probe`a6b153…`，没有用旧probe的成功替代最后一轮。13个集中阶段全部退出0；完整报告`target/redir-final-acceptance.json`，逐阶段记录`target/redir-probe-fixed-stages.json`，源码/产物清单及完整拷贝在`target/redir-probe-fixed-{inputs.json,artifacts.json,checkpoint/}`。

- 主机fmt/严格clippy与Rust测试**1057项**、Python设施**207项**、十包ASan/TSan各**604项**通过；Linux全workspace/all-targets严格clippy、主机/musl Release、probe与harness构建通过。Linux库**493项**与probe **12项**为独立平台测试，均库存匹配、零ignored/filtered并清理，不能与功能矩阵混为唯一设备用例数。
- 最终设备`all` **678.77秒退出0**：Go/Rust×DIRECT/SOCKS×双栈，共**88次功能尝试、76共同严格、13Rust策略、6Go观察**。13项Rust策略含矩阵6项、启动回滚5项、TERM2项；88不包含这7项生命周期。原始目标、严格来源、完整payload/hash/count、原始HTTP/SOCKS前缀直通与各路径counter通过。两条TERM均实际发信号、无应用字节、原5秒内身份释放（0.591/0.661秒）；最终私有namespace/进程/文件清理通过。
- 最终`udp-nat` **115.44秒退出0**，4项Go/Rust双栈诊断仍为reply-missing、origin0报文、redirect counter各+1，**supported=false**。这是有界观察与清理成功，不是UDP NAT REDIRECT转发支持；该诊断未改用TPROXY。
- 最终新probe的`family` **78.28秒退出0**：2项独立Rust内核回归，IPv4-only mixed/DNS与同端口IPv6目标共存，保留TCP REDIRECT/UDP TPROXY、root仅地址DNAT、准确来源及完整ledger；不计Go共同严格。三轮最终清理均通过，宿主网络SHA256均为`6454ef8fa0496ccbff355527908c71eec0cd7532c53925d10ff2257327407a65`。记录`target/redir-probe-fixed-device-{all,udp-nat,family}.log`。
- 固定新主机主程序的12个普通Go工具整轮1752共同严格/59Rust策略/4Go控制面观察通过；末次probe修复未改变主程序hash，记录`target/redir-family-native-matrix.json`。controller的16项策略仍分为12Rust/4Go；历史Go Reality UDP、VMess及进程偶发失败不因本轮绿色而归因或关闭。
- 主机主程序 **8,691,520B**、SHA256 `5745833cb81db6b5f17181d126649d482119f550dcb1b999612c2de8ecbe32fc`；aarch64 musl主程序 **8,701,592B**、SHA256 `bfa2052618c0a5617958036e9028c8dad94e7b458ae5af51b5302486f5dd85ba`；probe **537,800B**、SHA256 `a6b153a842ac2bd7abf9abe43616a24639688bd911f06ff7773ed7fcff7fecd7`。musl两者ELF64/AArch64无INTERP/NEEDED。probe设备12项使用的是独立test harness `d37009a2…`，不将CLI probe的hash附到harness结果。
- Rust启动样本DIRECT **4672KiB/4threads**、SOCKS **4652KiB/4threads**，不是峰值或负载指标。双入口双栈透明UDP载荷预算18.25MiB按需分配，不是RSS或全进程上限。范围仅私有loopback UID拓扑下合成DIRECT/SOCKS；未切换生产Nikki/服务/防火墙/路由、未刷新订阅或连接真实节点，LAN/veth、生产IPv6/DNS接管、实际加密透明协议、自动路由与负载长稳仍未验收或未支持。

上述初轮错误、真实旧产物红测、测试设施修正及800样本probe诊断继续保留。共享配额的底层测试与接线审查通过，但本批没有跨所有入口耗尽256/32的设备负载测试。5份订阅仍有现有高级DNS、自动组、RULE-SET/MRS、进程规则及UI/重载/Nikki生命周期等缺口，不能据本节称完整配置或生产替换已完成。


## 已安装 external UI 阶段验证（2026-11-08，私有设备已验）

本批实现控制面提供本地已安装UI文件，固定Go仍为`ac017cdd246ce8bd547653d927e7bf77d7ee73d5`。miwifi只读谓词检查确认现用UI目录可读、非空且有index，serving/updater root相同，Go不会进入自动下载分支；证据`target/external-ui-runtime-predicate.json`对真实路径与URL仅保留布尔状态。下述验收全部使用合成目录、临时文件及loopback端点，没有用真实订阅或现用UI做替换验收。

- 三个顶层UI字符串已接配置与启动资源边界。HTTP root仅取`external-ui`，updater root另附`external-ui-name`；name-only检查默认`run-dir/ui/name`，但不注册UI路由。仅URL配置保持惰性。只有updater目录可读且至少有一个目录项时才跳过下载判定，任意未使用URL不解析、不请求；缺失/空目录等会触发的自动下载语义由Rust以固定Unsupported启动失败传播，包括禁用controller的配置。`-t`仍不检查UI目录、不下载或绑定端口。**自动下载、解包替换仍未支持，认证后的`POST /upgrade/ui`保持501**。
- UI是公开GET分支，API secret继续保护REST；HEAD/POST拒绝、CORS/preflight、`/ui`307、文件与目录相对301及查询保留、精确bytes/MIME charset/Content-Length、空文件Range和非法percent400均有对照。文件跟随symlink并提供dotfile，采用Go的可信安装根语义，不声称symlink jail或TOCTOU隔离。目录无index返回404、multipart range返回416、带If-Range统一完整200是明确HTTP子集；Go目录listing/multipart及有效If-Range206单列，不计共同严格。ETag与backslash也保留Go观察，不扩称完整HTTP语义相同。
- 复用现有32连接与原30秒普通连接期限；UI至多8个有界流式响应、16KiB帧，不经REST整包收集。主机验收实际保持同一128MiB稀疏文件的8个响应，第9个Rust503而REST仍200；16MiB+37B文件完整传输并核hash。TERM后读取真实EOF/reset，限制实际drain而非按128MiB声明分配；客户端主动partial关闭不冒充EOF或完整传输。pending文件工作、最后帧所有权、取消及并发shutdown由确定性单元测试覆盖；这些边界不是进程RSS或负载峰值实测。
- `target/external-ui-final-build-stages.json`的**11阶段全部退出0**：fmt/严格clippy与Rust workspace **1113项**、Python设施 **246项**、Release/cross、Linux全workspace/all-targets严格clippy、native/musl probe及Linux库/probe harness构建、十包ASan/TSan各**660项**。SAN沿用nightly重建std、相同RUSTFLAGS/RUSTDOCFLAGS，无新增豁免；不是全workspace/第三方C汇编或设备sanitizer覆盖。`target/external-ui-final-build-driver.log`末行确认门禁结束时**481项冻结输入**一致。Linux两项harness阶段仅`--no-run`构建，不算设备单元测试通过。
- 同一final native主程序的UI完整对照`target/external-ui-native-final.json`退出0，**Go/Rust各67条结果：51组共同严格、13项Rust策略、16项Go观察**。16包含13项Rust策略的Go参考值及3项独立观察，不能相加成单候选用例数。最终同配置Go手动更新反事实只访问本地403 sentinel一次，排除其惰性分支0请求来自REJECT阻断；各功能请求不重发。独立普通回归controller **176 strict/16原始policy（12 Rust、4 Go）**、TCP **80 strict/1 observation**、HTTP **30 strict/3 observations**均退出0，共286 strict；与UI结果分列，见`target/external-ui-final-existing-interop-stages.json`及对应日志。

冻结工件见`target/external-ui-final-artifacts/manifest.json`。主机主程序**9,058,768B**、SHA256 `d758881d086c1a85dcb2be965e182a61ca9489447b18021403d20da2ed032861`；aarch64 musl主程序**9,058,064B**、SHA256 `52120a68664c02de4a3e2c8d9d253f42837864b0a35b8c245b7f8c565d323b5c`；musl UI probe **1,143,264B**、SHA256 `86b4b15905b8966275f18504fb84ff5fe32e0af5075919e09e19e5675706e558`。musl两者为ELF64/LSB/AArch64、无INTERP/NEEDED，见`target/external-ui-final-elf.log`；格式与大小不替代设备运行验收。

本批真实失败链继续保留，后续绿色不覆盖原记录：

- `target/external-ui-lifecycle-red.log`先复现已reap的owner panic被遗忘、取消shutdown丢失pending工作、并发shutdown提前返回三项错误；修复保留owner及共享完成状态。实际wire又发现文件末尾slash Rust200/Go301、空文件Range Rust206/Go200，见`target/external-ui-http-adapters-wire-red.log`及unit red；完整native首轮末尾严格比较还发现非法percent Go400/Rust404，见`target/external-ui-native-adapters-full.log`与`target/external-ui-percent-unit-red.log`。均补回归后修产品，没有降共同断言。
- probe的hold曾错误报告`partial=true`，实际红测`target/external-ui-probe-hold-flag-red.log`后按原合同修复；hold只表示真实关闭，永不表示完整验证。设施红`target/external-ui-fixture-bounds-red.log`覆盖绝对期限、cleanup期限恢复、活体TERM、sentinel活动流释放、child实际输出上限及回收；最终保持原5/30秒、无自关假EOF、无功能请求重发。首轮Go manual500但sentinel0的失败`target/external-ui-go-native-first.log`未抹去，修正仅精确loopback DIRECT且保留末尾REJECT后另存Go基线，随后final反事实确证1 accept/1 request。晚期比较失败现在输出脱敏差异并保存`comparison_complete=false`、无成功counts的报告，写报告失败也不遮盖原比较错误。
- 初轮ASan在SS UDP relay测试出现AddrInUse，`target/external-ui-adapters-asan.log`保留127通过/1失败；8项定向通过记录`target/external-ui-asan-ss-pair.log`，随后最终十包ASan/TSan各660通过。原失败不是sanitizer诊断，定向及最终成功不单独证明旧端口占用者或竞争根因已确定。
- root一次性Linux设备runner先因计时器工件名allowlist拒绝而退出125；改用既有允许名后，runtime筛选得到0 tests又被严格拒绝，没有把进程退出0当测试通过。两轮保留`target/external-ui-linux-device{,-fixednames}-driver.log`及对应results，均完成清理且宿主网络不变；其中旧api62/config70的部分结果不冒充最后冻结harness全量通过。

最终设备整轮`target/external-ui-device-final.json`及日志退出0：**Go/Rust各68条结果，53组共同严格、12项Rust策略、15项Go观察**；15包含12个策略参考值与3项独立观察。完整16MiB+37B真实wire校验、公开UI/受保护REST、CORS、启动谓词及同端口重启通过；TERM阶段每端保持**1条**流，证据区分实际发TERM、身份退出观测与真实EOF/reset，`exit_status_verified=false`，不宣称设备候选正常exit0。主机8条背压和容量证据不冒充设备8条wire验收。两候选namespace及外层私有目录均清理完成，宿主网络比较不变；该作业handle59008已终态0，不再重启。

最后冻结Linux harness另轮执行`target/external-ui-linux-device-tests-final/results.json`退出0：**API64、config70、runtime UI7、probe15，共156项**。包含通过具体asset dev/inode识别FD、断开及停机后实际关闭的Linux测试；对应产物由上传SHA校验，日志`target/external-ui-linux-device-final-driver.log`及该目录保留。私有namespace/进程/目录身份清理和宿主网络不变检查均通过，handle77927已终态0。旧125与0-filter失败、旧62/70部分结果继续保留，未替换或合并成新harness结果。

本批仅验已安装本地UI分支，未替换生产Nikki、访问真实UI/完整配置/节点、启用下载或自动更新，也不覆盖LAN访问、重载、遥测/WebSocket与长稳。主机、设备和历史阶段的范围分列；现有订阅其余缺口继续保留。

## 普通DNS fallback阶段验证（2026-11-08）

基于UI提交`9964808`，固定Go参考仍为`ac017cdd246ce8bd547653d927e7bf77d7ee73d5`。本批仅普通literal-IP UDP/TCP上游；GeoIP/CIDR/domain、lazy-query、整包选择、显式角色隔离和监听前资源准备均已接线。每组8端点、活动filter合计1024条，端点与filter解码后字符串合计4MiB；别名展开在复制前计费，未知filter值不保留任意Value树。域名键从Hickory已解析labels生成Go十进制转义，匹配遵循固定Go DomainSet的空段、宽模式及简单Unicode小写语义；没有第二DNS codec或新增外部crate。

- `target/dns-fallback-check-third.log`：fmt、严格clippy、Rust workspace **1189项**通过；`target/dns-fallback-python-final.log`：现有与DNS设施 **300项**通过（并行开发的部署脚本测试为独立批次）。Release/musl、Linux workspace/all-targets严格clippy及Linux harness构建通过，见`target/dns-fallback-final-build-stages.json`。十二包ASan/TSan各**795项**通过，nightly重建std、RUSTFLAGS/RUSTDOCFLAGS一致、无新增豁免；不是第三方C/汇编、全workspace或设备SAN覆盖。构建流水线结束确认457项冻结输入一致，后续只增强Python查询类型证据与文档，Rust源/二进制未变。
- 最终`target/dns-fallback-native-typed-final.json`为**64组Go/Rust共同严格对照**。main/fallback的完整question/answer/authority/additional、TTL/rcode、请求transport计数及真实QTYPE/QCLASS均核验，成功记录保留不含ID的typed_requests。覆盖主优先/强制域名/空IP/拒绝/失败、lazy与并发、TC转TCP、内部DIRECT/代理端点角色和七类合成GeoIP路径。DNS服务明确开启两项IPv6；内部角色关闭两项IPv6，范围只计IPv4，不声称默认双栈解析等价。原有DNS **190**、GeoIP **122**、TCP **80**严格回归通过，另TCP一项hosts观察相同，分项日志`target/dns-fallback-regression-*.log`。
- miwifi实际CLI验收`target/dns-fallback-device-first.json`终态0：Go后端先验UDP/TCP与实际HEAD405共3条基线；Rust主备反事实、强制域名、显式DIRECT、必需GeoIP共**五条路径，各一次UDP、TCP、group HTTP请求**，不重发功能请求；另`-t`缺库纯校验退出0、正常启动缺库先于占用监听错误退出1。七个长寿命实例均核身份/实际发TERM/观测退出；未取得supervised wait状态，`exit_code=null`，不冒称正常exit0。最终私有namespace/目录清理和父网络不变检查通过，handle86628已终态0。
- 冻结Linux库在设备执行`target/dns-fallback-linux-device-tests-final/results.json`：**common12/config91/DNS64/rules41/core143/app146，共497项**通过，上传SHA核验、进程/namespace/目录清理及父网络不变均通过，handle80862终态0。先前一次性runner误用60秒而工具最大30秒，测试尚未启动就拒绝，旧results为0项且passed=false；修正为既有30秒及允许的artifact名后重跑，旧失败不抹去。

主机主程序**9,092,656B**、SHA256 `2c7306d901ffa65a087f2122894f4f3baeb1ecc59a4628c6ff46057b24e088fc`；aarch64 musl主程序**9,097,088B**、SHA256 `980959559d6a303e13618743a372921da1638be68247feafb568b961b9f810c9`，较UI版本增加39,024B。musl ELF为AArch64/static/stripped、无INTERP/NEEDED，见`target/dns-fallback-elf.log`；体积不是RSS或负载峰值。

失败与局限继续保留：成组config/engine/core/runtime/DNS red日志在`target/dns-fallback-*red*.log`；首次全量门禁两处测试误搜通用private字段造成假阳性，改为完整合成secret，未改日志redaction；第二轮仅fmt失败，第三轮1189通过。Go初轮内部DIRECT数量2对1经真实QTYPE诊断证实是A+AAAA；两项IPv6按服务/内部作用域明确设置后通过，没有放宽计数或半关闭断言。后续审查又发现只计次数可漏过错误AAAA的工具缺口，六组反例先红，新增真实QTYPE/QCLASS断言后35项native设施及64对照重跑通过，原29项不变。旧失败及反事实日志均保留。

设备legacy DNS探针只校验单IN A/受控198.18范围，不输出精确`.4`；DIRECT group结果不暴露远端HEAD状态，另用Go直连HEAD405和精确loopback listener作基线。设备GeoIP只验证资源初始化，非国家匹配。core/app的disabled-inert、服务IN-only、坏MMDB记录传播错误是显式Rust策略；公共低层DnsRuntime构造器直接接收disabled配置仍有既有资源行为，不能外推惰性承诺。原真实订阅没有重读、刷新或启动，不连接真实节点；GeoSite、加密DNS、bootstrap、policy、respect-rules、普通cache、provider和生产Nikki/LAN接管仍未完成。

## 大小滚动文件日志验证（2026-11-08）

基于主干 `e82461b`，在独立分支 `codex/bounded-file-logging` 开发。保留 tracing 的格式、过滤和异步队列，直接使用 `file-rotate =0.8.0` 管理字节切分和数字备份；本批增加的三个配置项见 README。没有新增自定义轮转器、格式器或健康状态机。

- 新增 **17 项**测试：config 6、日志库接线 7、真实进程 4。覆盖路径/default/null、配置类型与资源边界、错误脱敏、大小切分、备份顺序/零备份、已有文件计数、备份目录冲突、真实格式化字段及正常退出排空；真实进程验证默认/相对/绝对路径、纯 `-t`、启动错误及 SIGTERM 后的停机记录。
- `target/logging-check.log`：`./build.sh check` 的 fmt、workspace/all-targets 严格 Clippy 与 workspace **1206 项测试**全部通过。随后仅增强进程测试失败时的诊断保留，最终进程 **11 项**与严格 Clippy 复验通过，分别见 `target/logging-process-final.log`、`target/logging-clippy-final.log`；生产源码未改变。
- `target/logging-release.log`、`target/logging-cross.log`：workspace Release 和 aarch64 musl Release 构建通过。主机程序 9,109,984 B，SHA256 `6ffc990e7cc35d9b65558a4ed7a438a889cf7e84d111a72b3625a68d18a29a7c`；musl 程序 9,093,088 B，SHA256 `3f2761533f544ce120e77a8f4518e64f822a3dbe8066f8b8253e0645164d9abc`，`file` 确认为 ARM64 ELF、static、stripped。体积不是运行时内存测量。
- `target/logging-asan.log`、`target/logging-tsan.log`：nightly 重建标准库，RUSTFLAGS/RUSTDOCFLAGS 使用一致的 address/thread sanitizer，各执行 `mihomo --bin mihomo --test process` **19 项**并通过，无跳过或新增豁免。不是全 workspace、第三方 C/汇编全量插桩或设备 sanitizer 覆盖。

正常 I/O 按字节切分，记录及 UTF-8 字符可能跨文件。启动预检覆盖普通文件系统错误和已有数字备份非文件冲突，不防本地并发改路径。运行期存储错误仍可能丢日志，部分写入后不保证容量计数准确；没有健康故障自动停机/恢复承诺。队列上限是条数而非内存字节数。日志文件策略属于本项目资源选择，本批未执行新的 Go 差分、连接真实代理节点或 OpenWrt 设备验收。

合并验证：与包含自动代理组及进程规则的主干 `726e7e9` 合并后，在独立 worktree 执行 `./build.sh check`，fmt、严格 Clippy 及 workspace **1224 项测试**全部通过，记录为 `target/logging-merge-check.log`。这次验证不包含主目录尚未提交的 DNS 测试改动。

### DNS respect-rules（2026-11-08）

- `dns.respect-rules: true` 已接入完整 DNS 服务及内部地址解析的 UDP/TCP 出站；目标按 DNS 服务器 IP/端口进入当前 Rule/Direct/Global 模式，不以问题域名或客户端进程/来源作为选路身份。要求显式 `proxy-server-nameserver`；其连接独立直连，显式 `direct-nameserver` 同样直连，即使与 main 地址相同也不复用 routed client。未配置 direct 角色时仍继承 main。UDP TC 回退重新按 TCP 选路；拒绝、失败或不具备 UDP 能力的已匹配目标不降级直连。
- 复用既有 Hickory wire 校验、Tokio 绝对五秒截止及共享预算；新增可注入拨号接口，不引入新依赖。共享网络上限仍为16，规则拨号最多占用8项，给节点域名引导查询留出容量；UDP协议通道移到core供入站及DNS共用，不复制SOCKS/SS/VMess/VLESS编解码。回调仅弱引用快照；裸DNS runtime未提供拨号接口时明确拒绝启用此选项。
- 主机严格 Clippy 通过；工作区回归 **1239项通过、4项失败**，失败全部为此前工作区未完成的 redir-host 契约测试。新增配置4项、transport3项及core5项全部通过；记录 `target/respect-rules-clippy.log`、`target/respect-rules-workspace-tests.log`。不声称当前工作区全量门禁通过。
- ARM64 musl主程序及core测试程序构建通过，传输后SHA256校验通过；miwifi私有目录内core五项本地DNS/SOCKS测试全部通过（`target/respect-rules-device-tests.log`）。将设备运行配置复制到私有目录并只把respect-rules改为true后，新二进制 `-t` 返回configuration OK；未启动该真实配置或连接其代理节点。私有产物及配置副本已清理，生产配置/服务/软链接未变更。
- 仍只支持原有IP字面量普通UDP/TCP DNS端点；加密DNS、域名bootstrap端点、`#proxy`与nameserver-policy没有随本批开放。设备测试只证明本地合成端点路径，不代表真实加密节点、LAN生产DNS接管、Go互通或负载长稳验收；既有Rust UDP能力不足时失败关闭的策略与Go可继续后续规则的行为存在差异。


### DNS redir-host 与全量门禁恢复（2026-11-08）

- 补齐 `EnhancedMode::RedirHost` 及运行时真实地址映射，原四项配置契约测试全部通过。复用既有 `lru` crate，最多4096项、域名253B，按地址记录TTL过期且至少保留一秒；外部DNS应答写入，内部resolver查询不写入。客户端同时保留恢复域名与真实IP供规则匹配，DIRECT/UDP使用原IP，TCP代理使用域名；内部DNS拨号与显式IP测速不读取客户端映射。未命中保留原IP，不创建Fake-IP或持久化文件。
- `target/redir-host-check-final.log`：最终 `./build.sh check` 的fmt、workspace/all-targets严格Clippy及 **1253项Rust测试全部通过**。新增DNS映射五组及core五组覆盖TTL/LRU/CNAME/A/AAAA、普通/Fake-IP隔离、原IP规则、真实本地SOCKS域名握手、内部DNS和显式IP测速边界。旧的core无效配置用例改用真正无效的DNS模式并校验具体错误路径；没有跳过用例、放宽断言或延长截止时间。
- 首轮保留在 `target/redir-host-check.log`：core原有用例仍把redir-host作为非法模式，另有新夹具将非FQDN问题与DNS wire绝对名称比较导致三个超时；已修正用例输入。`target/redir-host-dns-focused.log` 为修正本地上游记录owner后DNS包65项通过的定向记录；最终完整门禁如上，不将测试夹具问题称为生产缺陷。
- `target/redir-host-cross-final.log`、`target/redir-host-linux-build-final.log`：ARM64 musl主程序及core/DNS测试程序构建通过。主程序9,652,416B，SHA256 `4c77c108afe7799673627e8af21326acdd63f76c3e58ec1ef7ac2ffbac6cf8c8`。传输后校验SHA256，miwifi私有目录内core/DNS各五项、共 **10项定向测试通过**（`target/redir-host-device-tests.log`）。设备运行配置的私有副本同时设redir-host和respect-rules:true后，新二进制 `-t` 返回configuration OK。未启动真实配置或连接实际代理节点，私有文件已清理，生产配置/服务/软链接均未修改。
- 缓存TTL新鲜度与固定Go参考mapping缓存实际保留到LRU逐出的行为不同，详见ARCHITECTURE；未扩展Fake-IP模式下过滤域名的真实应答映射。本批未做新的Go互通、sanitizer、生产透明接管或负载长稳验收。

### 可选 TLS 指纹降级（2026-11-08）

- 普通 VLESS TLS/WSS 对类型正确的 `client-fingerprint` 关闭未实现的浏览器伪装并使用原生 TLS，不再因此隔离节点；证书链/SNI验证、握手前身份保护和WS限制不变。Reality配置入口对缺省、空值及未实现的Safari/iOS等指纹回退既有Chrome120，保留支持的Chrome/Firefox；没有新增Safari/iOS/Auto/PQ profile。严格底层构造入口保持拒绝不支持指纹，SNI、公钥、short-id和错误字段类型继续严格校验，配置错误通过固定类型和字段名诊断，不输出原值。
- `target/fingerprint-fallback-check.log`：完整 `./build.sh check` 的fmt、严格Clippy及 **1258项Rust测试全部通过**。本地TLS用例验证正常收发、未受信证书及错误SNI仍失败；Reality降级用例检查真实ClientHello，并验证有效认证、错误HMAC/CertificateVerify仍严格拒绝。ARM64 musl构建及两个测试程序构建通过；miwifi私有目录中core三项、Reality十四项共 **17项通过**，记录 `target/fingerprint-fallback-device-tests.log`，测试程序已清理，没有手工测试真实代理节点。
- 发布产物SHA256为 `56212f67b7edead8ed71469078f98a3e85edd392464e9575a3df57b5b05da47f`。初次部署在安装前因overlay预留空间不足退出；一个未使用旧Rust版本经本机备份及SHA校验后移出设备。后续曾出现健康检查回退失败，记录 `target/fingerprint-fallback-first-worker.log`；再次执行的旧版部署脚本返回success/done（`target/fingerprint-fallback-deploy-retry.log`），但随后观察到设备链接改为 `mihomo-rust`、运行中原哈希文件被删除，故不据此认定最终安装状态稳定或真实节点可达。设备最新旧版本告警与源代码验证结果分开记录。
- 同批暂存的部署脚本改动新增ARM64 ELF校验、准备阶段诊断、临时回滚副本和损坏链接备份恢复。提交前通过bash/sh语法检查；这些新脚本未重新执行设备部署验收，不将上述旧脚本运行结果作为新脚本通过的证据。

## 2026-11-11：长时间运行恢复与路由器预算

针对“离家后回来变慢、重启恢复”的恢复能力缺口：现场所选 URLTest/Fallback 原周期为 86400/7200 秒，数据面失败没有请求复测，测量没有时间戳；TUN 入站无保活，已消失客户端的旧连接可能持续占用额度。现场只采集到重启后的资源状态，不能认定已经复现或唯一定位此前慢速的根因。

本批增加单调时间戳/过期排序、故障请求复测、子组恢复传播、冷却期 pending 保留、旧在途探测后追加新测量；显式测速及内部 DNS 不回灌失败，策略拒绝不触发复测。后台/控制面共享测速预算，重复请求跨组合并，缓存不得替代同组下一轮或恢复后的新测量。TCP 内核保活和 TUN 原生保活回收消失的对端；UDP 60 秒无授权回复后重建通道，保留一向流量语义、不重放旧包。原协议帧/认证和 DNS 选路语义未调整。

- 最终 `./build.sh check`：fmt、clippy `-D warnings`、workspace **1292 项通过**。主机全量 Release、ARM64 musl Release 均成功。
- ARM64 静态 ELF 无 INTERP/NEEDED，**9,716,200 B**，SHA256 `8d6cb156f31205e7f6ee60894fcaa6d91fa5ee5c8757c4afc27ce685951a700a`。
- miwifi 本地合成回归 **86 项通过**：TUN lifecycle 18、core health feedback 4、Linux socket liveness 1、自动组 scheduler 11、透明 UDP flow 16、SOCKS UDP relay 36。包含健康空闲 ACK、IPv4/IPv6 失联及未读数据回收、半关闭、共享额度等待、旧在途结果不能吞重检、64 流固定包预算、黑洞通道重建和来源验证。测试仅使用合成配置/本地端点，没有手工探测真实代理节点；私有设备测试目录和进程已清理。
- 部署脚本返回 `success/done`，另独立核对 canonical link、`/proc/PID/exe` 和完整 SHA 一致；实际运行 `/usr/libexec/mihomo-rust-8d6cb156f312`，旧 `/usr/libexec/mihomo-rust` 保留。Nikki running、代理端口、TUN 均确认；API 证实 TCP 256、UDP 流/关联 64、全局测速并发 8、自动组覆盖周期 300 秒生效。两个 39 成员自动组首轮完成、均有可用选择且 health-stale=false。随后复核仍为同一 PID、同一 executable/完整 SHA，日志只有一次启动记录、没有 ERROR 记录。
- Nikki 仅更新持久 mixin 的原生 `runtime` 段和 `log.log-level: info`，剔除这两处后的数据摘要一致；日志仍为 `/var/log/nikki/core.log`、1 MiB/两个备份，`clear_at_stop=0`。配置及 UCI 的设备侧私有备份保留，未提交真实配置/凭据。
- 部署后单次观察：RSS 21,984 KiB、5 线程、MemAvailable 74,280 KiB。这不是负载峰值或与旧版的性能基准；本批未重跑 sanitizer/Go 互通，长时间实际回家场景的恢复效果仍需后续观察。

证据位于 `target/runtime-recovery-{check-final,release-final,cross-final,deploy}.log`、`target/runtime-recovery-artifact.json` 和 `target/runtime-recovery-device/`。中间验证曾因新测试使用尚未支持的 DST-PORT 规则失败，已改用现有 DOMAIN 规则；另一夹具将虚拟时钟与真实 loopback IO 混用，修为完成模拟等待后恢复时钟，原网络超时和断言保持不变。设备 app harness 首次构建因本机磁盘不足失败，清理可重建的增量缓存后重建通过；设备缺少 timeout 命令的预检失败未计作测试通过，后续使用宿主期限和进程身份校验清理完成上述 86 项。

## 2026-11-13：部署时网络切换与 SSH 恢复

本批仅调整部署脚本、build帮助和使用说明，未改Rust运行时。原本地部署仅查询20轮、每轮间隔2秒；远端虽已脱离SSH，但Nikki restart没有期限，连接暂断或启动回包丢失后可能无法继续确认。

- 部署现在默认等待约600秒，SSH暂断后重连，仅对确认仍为同一preparing/upload任务安全补发启动；不因连接不可见重复上传或切换。`deploy --wait [host]`只恢复等待、不要求本地产物；`MIHOMO_DEPLOY_WAIT_SECONDS`可设置1..3600秒，等待结束仍区分“未确认”和明确失败。
- 新状态记录部署锁inode，完整SHA和任务身份共同约束等待/启动；兼容读取旧三字段状态。同SHA的其他任务不能冒充本次结果。worker领取运行标记后再次验证锁及初始状态，竞争失败者不清理其他事务，日志追加而非重放启动时截断。
- 激活/回滚的Nikki restart使用独立session监督（约120轮），不依赖设备没有的timeout命令。超时先TERM/KILL并确认该init脚本组停止后再回滚；procd管理的核心不按名称被误杀。健康检查最多60轮、连续三轮通过；检查范围仍为本地服务生命周期，不据此宣称WAN或真实节点连通。
- 回滚未确认恢复时保留rollback.bin和诊断，后续部署拒绝覆盖恢复现场；领取运行资格后的PID写入错误纳入清理。

验证：bash/sh语法及diff检查通过；临时SSH替身验证连续断线后重新确认成功、同SHA但不同任务身份返回未确认。OpenWrt私有临时假服务验证restart正常退出、exit7和缩短监督窗口后的挂起回收，生产核心PID不变；未添加常驻部署测试设施。最后对现用相同SHA执行真实deploy，返回success/done、四字段任务9878，核对核心PID/完整SHA不变，部署锁与运行标记释放；新`--status`/`--wait`均成功。未为验证故意切断实际网络或重启生产Nikki，不将此宣称为实网掉线切换验收。证据在`target/deploy-reconnect-{local-smoke,remote-smoke,same-artifact,after}.log`。这类shell变更未触发Rust全量构建/测试。

后续补齐切换前的断线恢复：准备请求在锁内原子记录请求标识、旧SHA和inode，丢失回包后仅同请求可恢复；准备尚未发布身份时限时等待，不接管其他任务。失败SSH尝试的部分或完整输出被丢弃，避免污染重试回包。备份下载、核心和worker上传均在核对SHA、inode及preparing/upload状态后重试；准备/传输共用一个默认600秒窗口，切换后沿用独立600秒窗口。远端校验失败立即退出，SCP失败可在窗口内重传，worker及未启动任务的清理同时释放请求记录。

补充验证：bash/sh语法、diff检查及**14项临时烟测通过**，包含提取实际PREPARE脚本并关闭回包管道、同请求恢复、不同请求/产物/运行状态拒绝、未完成身份发布等待、旧核心变化拒绝、完整本地编排多阶段断线及带回包的SSH失败、身份改变停止上传、校验失败不重试和重连期限终止。证据`target/deploy-interruption-smoke.log`。仅使用临时合成文件与SSH/SCP替身，未新增常驻测试文件，未连接或重启生产路由器；未重跑Rust全量门禁，也不代表实网切换已验收。

再次补齐损坏链接恢复路径：原先裸SCP/SSH改为有界重试，私有目录及独立上传文件避免覆盖迟到apply正在读取的数据；安装发布与PREPARE共用锁，完整SHA校验及原子链接更新保证丢回包后幂等确认。已存在且内容不符的目标保留并拒绝修复，不再挪走。修复回包前释放锁，处理闭合SSH管道触发SIGPIPE而不执行EXIT trap的边界。部署打印原请求恢复命令，`MIHOMO_DEPLOY_REQUEST_TOKEN`可恢复超时后遗留的未启动准备任务，仍严格验证token、SHA和inode；`--wait`保持只读并提示未启动状态。

本次验证：**20项编排/准备烟测及13项链接恢复烟测通过**，覆盖原请求重入、无token拒绝、非法token在SSH前拒绝、部分上传、修复回包丢失、发布互斥、其他健康核心不覆盖、目标内容冲突、私有路径校验和验证错误不重试。证据`target/deploy-recovery-current-smoke.log`、`target/deploy-repair-smoke.log`；bash/sh语法及diff检查通过。仅临时合成文件与传输替身，未新增常驻测试、未重启生产Nikki，也未重跑Rust全量门禁。

普通核心和worker上传进一步改为每次独立暂存、完整SHA校验后原子发布。旧客户端返回传输失败不保证远端SCP已退出；原固定路径重传可被迟到写入破坏，现已通过保留旧文件描述符的合成复现确认，并验证新发布文件不受影响。重试循环在父shell保留前次attempt身份，迟到begin只回收更早目录，不会删除新上传；同token恢复按新上传前的只读ID快照清理旧partial，避免上次退出清理因持续断网未送达而占满空间。新部署锁内清理遗留后再检查空间，未启动任务取消也回收暂存。仅SCP失败1映射为可重试，SSH发布校验失败仍立即停止。

本次**29项暂存/迟到写入及33项完整编排烟测通过**，涵盖核心与worker双SHA、部分上传拒绝、迟到begin不误删、准备/发布/快照回包丢失、身份变化阻止上传、同请求恢复回收旧partial、非法快照拒绝与发布校验失败不重试；证据`target/deploy-upload-isolation-smoke.log`、`target/deploy-staged-orchestration-smoke.log`。同组场景在dash执行远端逻辑也通过；bash/sh语法及diff检查通过。使用临时文件与SSH/SCP替身，未新增常驻脚本测试，未连接或重启生产Nikki；不代表真实网络切换验收，未触发Rust全量验证。

补齐停核心后的离线重启：设备Nikki的远程优先订阅会在restart停止核心后在线下载，下载可能依赖已停止的代理。worker现于切换前生成私有UCI视图，仅临时将所选订阅prefer改为local，激活和回滚复用已有缓存，其他配置包保持可读，持久UCI不变。缓存缺失/为空/不可读或默认delta会覆盖本地选择、重复应用列表时，切换前拒绝；切换和启动前复核缓存SHA。正常结束清理私有视图，回滚失败保留恢复现场。LAUNCH入口也立即忽略HUP，缩小启动前的SSH挂断窗口。

验证：本地33项断连编排烟测、miwifi私有目录11项真实UCI/初始化库烟测、5项完整worker事务场景通过；后者覆盖成功、候选启动失败后恢复旧链接和服务、缓存缺失不切换、回滚失败保留现场及相同健康SHA不重启。使用合成配置、临时假服务和本地文件，没有新增常驻部署测试，没有重启或切换生产Nikki。bash/sh/dash语法及diff检查通过，独立审查未发现阻塞；未重跑Rust全量门禁，也不代表真实WAN、LAN转发或无损切换已验收。证据为`target/deploy-offline-{orchestration-smoke,restart-device-smoke,transaction-device-smoke}.log`。

## 2026-11-13：NETWORK 与端口规则完整入口接线

实现 `NETWORK`、`SRC-PORT`、`DST-PORT`、`IN-PORT`，支持纯匹配、TCP/UDP数据面、显式HTTP/SOCKS、透明入口、TUN和`GET /rules`展示。端口表达式编译为最多28个闭区间，支持`/`联合及倒序；热路径不分配、不解析、不触发DNS。修复SOCKS UDP仅带source IP而丢失实际发送方端口的问题，来源验证与端口锁定保持不变。Fake-IP/redir-host恢复保留三个端口身份，HTTP复用请求/CONNECT/101保留接受连接的身份。没有新增依赖或任务/队列，原有预算和半关闭生命周期保持。

- 先成组补齐解析、匹配、core/API及入口测试，再集中实现验证。最终`./build.sh check`的fmt、严格Clippy和workspace **1313项**通过；Python设施 **300项** `-Werror`通过。首轮仅新增HTTP持久请求夹具遗漏`Proxy-Connection: keep-alive`导致失败，按既有Go协议合同补头并新增保活确认断言，未改生产保活语义、时限或后续数据断言；定向后完整门禁通过。
- workspace Release、ARM64 musl Release与device测试harness均构建成功。主程序为静态ARM64 ELF、无INTERP/NEEDED，**9,721,560 B**，SHA256 `2cfaa5bb85b6d64ac50e9360d53b81674617521e3aba4bd744d63b58f2738bc2`。
- 新扩展TCP互通保留原80项，增加四规则的96项（两端×SOCKS4/5/HTTP CONNECT；预绑定并持有source socket，相同YAML包含各lane真实端口，正反匹配、早到payload和半关闭原断言均保留）。首次 **173过/3失败**，失败均为Go SOCKS4客户端握手成功后得到空流，含原基线一项、新规则两项。20个新建Go候选的额外EOF/发送诊断均成功，未定位首轮根因。停止插桩后用原样完整命令复验，最终 **176项全部通过**；原三失败继续列为未归因，不被后续通过关闭，也不据此称Go缓冲或夹具缺陷已修复。
- UDP对照 **61项共同严格通过**，含新增22项四规则与实际UDP sender正反匹配；负例同时验证无回复及origin计数不增。7项策略观察、6项差异分列；关联预算边界由旧夹具32更新为已部署默认64，验证第65个准入，未弱化上界断言。另用两端真实CLI `-t`确认溢出端口和多余modifier的Rust严格拒绝/Go接受差异，两项不计共同严格通过。
- nightly重建标准库、RUSTFLAGS/RUSTDOCFLAGS一致，common/rules/core/API/app五包lib的ASan、TSan各 **451项全部通过**，没有新增跳过或豁免。范围不包含第三方C/汇编全插桩、全workspace或设备sanitizer。
- miwifi私有目录传输后校验完整SHA，rules全包51、core端口4及Fake-IP/redir-host保留2、app端口相关19，共 **76项通过**；app含真实mixed/专用SOCKS4/5/HTTP矩阵、持久HTTP、UDP实际source/逻辑listener、透明listener与target分离及TUN默认0。测试仅合成配置、本地端点；私有文件/进程清理完成，生产PID不变，未切换现用核心、未读真实订阅/节点凭据。这不替代新产物的LAN/透明内核完整矩阵或长期负载验收。

明确的Go差异：Go端口u64→u16溢出截断，Rust拒绝超过65535；非IP规则额外modifier/`no-resolve`仍严格拒绝，Go可能忽略。Go SOCKS UDP共享配置端口，Rust每关联临时socket，但IN-PORT保持逻辑SOCKS/mixed监听端口。Rust TUN TCP/UDP均使用IN-PORT=0；Go mixed/system TCP为内部动态forwarder端口、gvisor TCP为原目标、TUN UDP为0，不宣称这些TUN TCP身份完全一致。内部DNS/显式测速不继承客户端身份，显式测速仍绕过普通规则。

证据：`target/port-network-{check-final,python,release,cross,asan,tsan}.log`、`target/port-network-{tcp-go,tcp-go-final,udp-go}.jsonl`、`target/port-network-go-{socks4-diagnostic,input-policy}.json`及`target/port-network-device/`。原始TCP首次失败、HTTP夹具首次失败和单独诊断记录均保留。

## 2026-11-13：rule-provider 有界内容引擎，尚未启用配置

新增独立 `mihomo-rule-provider` crate，编译 domain/ipcidr/classical YAML/text/inline 与 domain/ipcidr MRS。覆盖整个资源的坏条目拒绝、脱敏错误、YAML alias 预算、classical 顺序/修饰符、IP 合并/双栈/映射地址、Unicode/通配符/后缀 apex、LOUDS 结构与 padding、所有截断、负数/巨长声明、Zstd 窗口/输出/尾部/checksum/串接帧及各项预算。复用固定 `zstd 0.13.3` 与现有 serde/ipnet/rules，选型和存储边界见 ARCHITECTURE.md。

- fmt、严格 clippy、workspace **1344项**通过，新增内容层 **31项**；内容库 Release 与 ARM64 musl Release 测试程序构建通过。首次门禁只遇到新代码 `chunks_exact` 的 Clippy 建议，改为 Rust 1.88 已稳定的 `as_chunks` 后通过，未加 lint 豁免。
- 合成 Go `ac017cd` converter 生成的 domain/IP MRS 夹具作为固定输入，原始字节数与 SHA 记录在 crate fixtures；无真实订阅/凭据。独立 Go 查询 oracle **21条观察**包含 Unicode、空 label、组合通配符，与 Rust 用例对照；不是 TCP/UDP provider 运行时互通。
- 明确差异：`[*.test, a.foo.test]` 查询 `foo.test` 时，Go DomainTrie 为 true、压缩 DomainSet 为 false；Rust 为 true，保留完整 wildcard 回溯，文本及 MRS 往返用例均固定该行为。Go 压缩集合对 `a.*.test` 的 `a..test` 为 true，Rust 同样接受，不能用 Go Trie 对非法空 label 的 false 冒充压缩集合行为。
- ARM64 内容测试程序 **1214576 B**，SHA256 `9267862d1d4c941904df13f3131d5630bddeb46143966ff21004a1ceece6d090`。上传后核对 SHA，在路由器私有目录/网络 namespace、目标端 30 秒监督器下 **31项通过**；生产 PID/executable 与宿主网络 namespace 未变，私有文件和 namespace 清理完成。前两次设备辅助命令使用了设备没有的 stat/unshare，未运行测试，现场均已清理；改用现有 ls/ip netns 后通过，失败日志保留。

证据：`target/rule-provider-content-{first,check,release,device,device-first,device-second}.log`、`target/rule-provider-content-musl-{build.log,artifacts.jsonl}`、`target/rule-provider-go-domain-oracle.jsonl`。本批尚未做 provider 运行时初载/更新、API、DNS 路由、TCP/UDP 端到端或 sanitizer 验收；`rule-providers`/`RULE-SET` 的配置拒绝保持，不能将此内容层记录标记为 provider 已支持。

## 2026-11-13：rule-provider 配置与版本发布基础，入口继续关闭

在内容引擎上补齐独立 `RuleProviderConfig` 和单Writer版本注册表，尚未将其接入顶层Config/数据面。schema保留Go的type/behavior/format、interval默认0、inline忽略合法format、外部fallback payload、URL userinfo/Authorization、header列表与proxy；HTTP size-limit为0时使用4MiB默认或接受更小值。Rust明确限制相对路径无parent、64对/16KiB headers、payload 262144条/4MiB/单条4096B，拒绝框架拥有的HTTP头、未知选项、重复字段与非HTTP外部字段，path-in-bundle非空拒绝。Visitor/Seed在alias每次展开后、复制前检查预算，替代先构建完整Value树再检查的初稿；初稿未入已验提交。

注册表以一次Arc替换发布ready、版本、时间戳和PROCESS/GEOIP需求；旧pin稳定，事务取消归还候选额度，容量耗尽保留旧代。每次更新预占整个候选版本及catalog，commit不再分配或失败；基础存储默认当前16MiB/保留32MiB，包含旧pin和catalog，源内容/解压/构建临时内存仍须由后续单一loader另行限额。修补classical Vec spare capacity记账，不假定reserve_exact必然无多余容量。尚未接入cache，因此没有声称“cache改名→发布”的原子性/停机行为已验。

- 集中 `./build.sh check`：fmt、严格clippy、workspace **1365项通过**。config共121项，其中新模型12项；provider内容/注册表共40项，其中注册表9项，含真实并发pin与保留额度回收。初轮clippy因新Atomic fetch_update在当前工具链deprecated失败，改为MSRV可用的compare_exchange_weak后通过，无豁免。
- workspace Release及两包ARM64 musl Release测试程序构建通过。config/provider两包nightly重建标准库、Rust/Rustdoc flags一致的ASan与TSan各 **161项通过**；Zstd C也分别以 `-fsanitize=address/thread` 插桩，并以C解压对象的sanitizer符号确认。首轮Apple Clang特有ASan ABI与Rust运行库不匹配导致链接失败，改用已有Homebrew LLVM23后通过；失败日志保留，没有降低覆盖或禁用sanitizer。
- miwifi私有目录/网络namespace、逐次SHA核对与目标端30秒监督：provider **40项**、新config **12项**，共 **52项通过**；生产PID13785/可执行文件及宿主namespace保持不变，私有文件/namespace清理完成。provider测试程序1291728B，SHA `288db648c4a3787a6ccc16ac062ed5c35b91977c5dfd5fb51fd30e5ebd15f584`；config测试程序1898352B，SHA `5d2514c754d11dab58438cdb28bff7f324f4b0b6352cd4abe0da00ec8055233f`。这是模块验收，不是新主程序的provider端到端或实际路由切换验收。

证据：`target/rule-provider-foundation-{check,check-second,asan,asan-second,tsan,release,device}.log`、`target/rule-provider-foundation-{sanitizer-evidence,device-summary}.json`及`target/rule-provider-foundation-musl-{artifacts.jsonl,build.log}`。下一批仍需完成RULE-SET解析/按流版本固定/懒DNS、file/http/inline初载与refresh、失败保留cache/data/time、动态资源预检、控制API及关闭排空，之后再做Go/OpenWrt端到端；本批不开放配置门禁。

## 2026-11-13：RULE-SET 与规则资源运行时

本批开放 `rule-providers` 与 `RULE-SET,name,target[,src][,no-resolve]`，接通配置、core、app资源所有者及controller。来源为inline/file/http，behavior为domain/ipcidr/classical，文件/HTTP支持YAML/text及domain/ipcidr MRS；proxy-provider、GeoSite、嵌套RULE-SET与SUB-RULE仍未实现。

- 外层规则保持顺序、provider名与目标，classical内部按顺序执行、仅到达IP条目才解析。普通TCP/UDP及纯查询先pin同一catalog，跨DNS await不混代，direct/global也不能绕过not-ready；`src`交换IP/端口、保留域名且不新增DNS，缺失source不变成0.0.0.0。PROCESS/GEOIP需求与内容同代，候选资源预检失败不发布或毒化后续重试。
- `-t`只编译inline/fallback，不读缓存/文件/MMDB/选择存储，不下载、不绑端口。启动先seed所有可用file/cache，再串行处理HTTP；仅显式有效fallback可接替失败来源。私有冷下载入口允许缺失集合暂不命中，使用proxy bootstrap DNS；普通路径不继承此例外。下载前只读恢复selector，选择缓存写权限仍待必需监听准备成功后提交；有效外部内容替换的旧GEOIP fallback不提前触发多余MMDB加载，既有静态GEOIP启动错误合同保持。
- Hyper HTTP/1、Tokio/rustls承接请求、TLS和连接driver，单次总期限20秒、redirect最多10次，body最多4MiB（可调低），响应头/累计trailers16KiB/64字段。URL凭据及显式Authorization按既定优先级，跨origin剥离凭据；304须实际发送匹配ETag，当前cache经BLAKE3确认仍对应已发布body。HTTP默认缓存名为raw URL的MD5；MD5仅用于Go兼容文件名。
- safe nix目录fd接口拒绝逃逸、子目录/leaf软链接与FIFO，HTTP缓存不可覆盖配置/其他持久资源/日志/冲突写路径；file始终只读。同一blocking job持有writer做预检、版本容量预占、0600临时文件write/sync和同目录rename，随后无失败commit；fetch/解析/预检/写入失败保留旧catalog/cache/updatedAt。正常停机取消网络并等待已开始的提交，不能以abort拆开改名/发布。初始化成功缓存可在后续监听失败前已落盘；不承诺断电后的目录项持久性。
- provider最多64份，全局inline/fallback最多4MiB/262144条，headers合计1MiB；内容、解压、编译及保留版本另有限额。一个owner串行执行下载与解析，manual通道与待答者各32项；file约每秒检查元数据，慢HTTP/磁盘操作会延后轮询和停机，不是1秒发布/3秒停机硬SLA。坏file仅stamp变化或PUT时重试；外部MMDB补齐后需PUT/touch。元数据完全碰撞的同inode/同长度覆写可能检测不到，推荐原子替换或PUT强制重读。
- `GET /providers/rules`返回真实库存及时间，`/rules`只展示外层身份；`PUT /providers/rules/:name`成功204、未知404、不可用或更新错误503，认证/CORS/body及输出预算保持。core等待30秒，API更新独立期限31秒；认证的provider更新连接沿用health的35秒绝对上限，普通连接仍为30秒。**等待超时/连接取消不撤销已入队或已开始的提交**，即使调用方收到503/408或断开，资源仍可能随后成功更新；应查询库存时间与路由结果确认。此情形不同于更新本身失败时保留旧状态的合同。

本批验收：

- 最终 `./build.sh check`：fmt、严格clippy、workspace **1435项Rust通过**，无失败/忽略；Python标准库设施 **312项通过**。workspace Release、ARM64 musl主程序与相关库测试程序构建通过。六包nightly重建标准库的ASan/TSan各 **669项通过**，Zstd C对象也分别显式插桩并检查符号；修正设备时钟夹具及API连接期限后，最终冻结源码再次集中完成这六包验证。
- 固定Go `ac017cd`与Rust主机规则集TCP：**34组共同严格、68项通过**，另4项策略检查；覆盖真实HTTP CONNECT/SOCKS、file/http/inline、YAML/text/MRS、缓存优先、manual PUT、失败保留、lazy/no-resolve/src及源文件只读。UDP新增 **12组共同严格、24项通过**，另2项Rust逐包更新断言；负向包观察窗口1秒，同时校验origin收包计数及独立正向控制，不外推任意网络延迟。基础TCP首轮 **176项通过**；最终固定产物重跑为 **175通过/1项Go失败**，失败为SOCKS4 idle REJECT-DROP提前结束，Rust用例全部通过。UDP最终 **61项严格通过**；不是所有加密协议工具的重跑。
- miwifi私有namespace中按SHA核对、目标端30秒监督：app HTTP/store/runtime/scheduler **38项**、core provider/bootstrap/Linux进程 **13项**、config **17项**、rules **5项**、API **6项**，共 **79项库测试通过**。独立私有CLI另 **11项功能检查通过**：纯校验、HTTP冷下载/缓存、初始与更新后DIRECT/REJECT、PUT、真实库存/时间、精确源站ledger、TERM正常退出0。源站仅收到2次GET规则与2次GET允许请求；功能请求不重试，readiness可轮询。生产PID/执行链接/配置及宿主namespace不变；库测试还核对完整宿主link/rule/route状态，临时文件和namespace均已清理。
- host Release **10,195,216B**，SHA256 `1c406117da07c8cbc97ef9abc341aad1a0ef4b601992f30e05c73e5d1e8eedf7`；ARM64 musl静态ELF **10,215,904B（约9.74MiB）**，SHA256 `7adfa38b813412b3d9430fba9df850024622d38b3d3cde53a04fd24b3c3951eb`，无INTERP/NEEDED。私有HTTP资源CLI单样本 **7520KiB RSS/5threads**，不是峰值、吞吐、压力或长稳数据。

保留的差异和初轮失败：

- Rust库存不返回Go的inline payload；坏资源整份拒绝并保留旧cache，固定Go可跳过坏条目、返回204并替换cache。Rust完整wildcard回溯可命中固定Go压缩DomainSet漏掉的组合；这些差异未合并成共同严格通过。
- HTTP资源更新后，Go既有UDP流仍可沿缓存的DIRECT发送；Rust下一包即重评新规则，恢复后同association可继续。fresh association双方均按已发布内容执行；共有观测两项，其中一项相同、一项不同。
- TCP初轮fixture错误只允许RFC3339 `Z`时间，Go合法`+08:00`被误判未ready；改为验证时区感知RFC3339。第二轮Go为33/34、Rust34/34，唯一严格失败经精确DNS ledger证实为省略顶层`ipv6`导致Go默认发A+AAAA各1次；显式设置顶层false后仅A1次，原严格单查询断言未放宽。初次musl库构建发现Linux-only进程用例缺少新增布尔实参，修正接线后通过。早期GEOIP资源/已保存selector红测及修后结果继续保留。
- 最终连接期审查发现provider handler虽允许31秒，底层连接仍被普通30秒期限提前取消。新增真实socket分组红测覆盖canonical/trailing两路径，在接收请求体前等待3秒、owner等待27.5秒，证实连接年龄30.5秒时提前取消；认证后设置现有长连接标记，使provider更新使用35秒上限。原断言/时间窗口保留，最终主机与设备均通过。
- 最终基础TCP的Go SOCKS4 idle-drop失败继续保留，不被先前176项通过覆盖；一次Go-only精确wire/时间/debug日志诊断未复现（9B空payload请求、8B成功回复，302ms接收超时，TERM后约14ms正常退出）。仅证明诊断中匹配REJECT-DROP且未半关闭，原失败根因仍未定位。
- 设备首轮store测试中2毫秒等待不足以推进该文件系统ctime；夹具现先以同目录探针确认时钟已推进，再只覆写一次，保留mtime、len/dev/inode和ctime变化的原严格断言。产品仍采用元数据轮询，上述时间戳碰撞边界明确保留。私有CLI首轮因BusyBox不支持小数sleep退出，改用整数readiness等待后通过，两轮均清理；未更改产品超时或功能断言。最终门禁前的格式检查差异修正后通过，无豁免。

证据：`target/rule-provider-runtime-check-{last,verified,verified-final,final,complete}.log`、`target/rule-provider-runtime-python-{final,verified}.log`、`target/rule-provider-runtime-{release-verified,release-complete,cross-final,cross-complete,musl-final-build,musl-app-verified-build,musl-complete-build}.log`及musl artifacts JSONL；`target/rule-provider-runtime-{asan,tsan}-{final,app-verified,complete}.log`；`target/rule-provider-runtime-go-{first,second,final,complete}.{json,jsonl}`、`target/rule-provider-runtime-go-dns-{diagnostic,fixed-diagnostic}.log`、`target/rule-provider-runtime-udp-go-{first,final,complete}.{json,jsonl}`、`target/rule-provider-runtime-{tcp,udp}-regression{,-complete}.jsonl`及`target/rule-provider-runtime-go-drop-diagnostic.jsonl`；`target/rule-provider-runtime-device{,-verified,-complete,-cli-first,-cli-second,-cli-complete}.log`、`target/rule-provider-runtime-device{-summary,-cli-summary,-first-inputs}.json`和`target/rule-provider-runtime-frozen-{verified,complete}-inputs.json`、`target/rule-provider-runtime-complete-evidence.json`及`target/rule-provider-runtime-api-{connection-red,format-first}.log`。仅合成配置/临时端点，不读取或连接真实订阅节点，未切换生产Nikki核心、重启服务或修改其配置/防火墙；设备UDP RULE-SET外部客户端、LAN/veth、真实HTTP代理节点/TLS信任库、全协议组合及负载长稳未在本批验收。

下一功能批次优先完成DoH、独立default-nameserver bootstrap与nameserver-policy闭环；复用Hyper/rustls/Hickory wire并显式拥有连接driver及资源预算，gRPC继续后排。既有脱敏审计中的前三份配置旧阻塞已被本批及前批功能覆盖，但未重新读取原文，不据此宣称整份配置已重验通过；重复YAML键、缺失代理节点属于数据错误，不放宽验证掩盖。

## 2026-11-13：DNS HTTPS、独立引导与上游策略

开放 `https://` DoH（验证证书的 HTTP/1 与 HTTP/2）、显式 `default-nameserver` 独立字面根、有序 `nameserver-policy`、`proxy-server-nameserver-policy` 及 `direct-nameserver-follow-policy`。复用 Hyper HTTP/1、固定 `h2 0.4.16` 低层 codec、Tokio、rustls 和 Hickory wire；不采用会隐式派生 driver 的高层 DoH/H2 client。连接与正文均由查询 future 直接轮询，总期限、取消或停机释放连接，没有连接池、无界队列或额外运行时。

- DoH GET、空 body、未填充 base64url、上游 ID=0，响应核对完整问题后恢复调用者 ID；状态必须200，Content-Type与Go一致不额外限制。HTTPS默认443、空路径 `/`，保留 authority/TLS 身份；IP上游验证IP SAN且不发送IP SNI。URL上限4096B、主机253B，拒绝原query、userinfo、非空fragment、HTTP/3/DoT/DoQ和未列参数，不静默去掉会影响认证或DNS语义的字段。没有隐式协议降级或DIRECT回退；用户显式配置的普通fallback仍按原合同执行。
- 域名HTTPS在所有活动角色/策略中均要求非空显式default-nameserver，独立根仅literal-IP UDP/TCP，不继承policy、respect-rules、hosts或Fake-IP，也不提供系统/公共根。服务与内部AddressResolver共用同一policy选择边界。main的非空策略组替代main/fallback；显式proxy只用自身策略，显式direct仅follow=true时跟随主策略，省略角色仍继承main。端点相同不会抹掉策略/路由差异；活动proxy policy不能缺少显式proxy上游。
- 普通域名连续条目形成block，按Go DomainTrie的literal、单标签wildcard、递归suffix分支选择，支持 `.`、`+.`、逗号别名及回溯；rule-set独立分块。空匹配组继续，整份YAML输入顺序保留；策略错误不回到main。仅domain/classical资源可选，host-only TCP/零端口匹配不引入客户端来源或二次DNS，每次查询固定一代；普通资源ready门禁及私有冷引导例外保持。每map最多256项、键1024B、组8端点、源1MiB、编译保留4MiB，包含HTTPS对象/字符串和Arc共享分配，不重复收费。
- HTTPS先按原hostname惰性选路，早到DOMAIN/命名REJECT及失效Weak快照可在零bootstrap/TCP包时失败；实际拨号只使用独立根解析的literal IP，TLS/HTTP保留原身份。原实现IP规则消耗引导错误后、最终拨号又查询一次；成组红测明确复现2包和错误接受其他hostname，现以绑定hostname的query-local Tokio OnceCell缓存成功/错误种类，并发只初始化一次。新endpoint/query仍可重试，未引入全局负缓存。原主机实际诊断Rust2/Go1，最终Rust1/Go1；两个新增用例及既有预算/失败不降级共4项筛选绿测通过。
- 每client最多16个owned jobs，全角色16个实际网络attempt、规则驱动8个、待引导HTTPS域名4个，给独立根保留容量；hostname slot在成功或失败后释放，实际网络permit仍由尝试持有。GET URI上限128KiB、DNS正文65535B、响应头/trailers累计8KiB/32字段；H2禁push，table4KiB、frame16KiB、接收窗口65535B、发送缓冲16KiB，及时归还DATA容量。五秒原始总期限覆盖引导、规则、TCP、TLS、HTTP及解码。正常停机先排空各角色，最后关闭独立根。

集中验证与产物：

- 最终 `./build.sh check` 的fmt、严格Clippy及workspace **1482项Rust通过**，0失败/忽略。 Python设施最终 **338项通过**；oracle修正前331项、修正后新增7项边界，均使用 `-Werror`。workspace Release、ARM64 musl主程序及六包Linux库harness构建通过。config/transport/DNS/core/API/app/provider七包、nightly重建标准库的ASan/TSan各 **848项通过**，Zstd C继续显式插桩；不外推全workspace或设备sanitizer。
- DNS policy最终 **16组共同严格、32项通过**，另 **6项独立策略断言**、3项差异观察。共同失败合同为单次客户端查询得到SERVFAIL/空答案且零main/fallback；Go后台上游重试精确2次、Rust精确1次分开验收，2秒有界ledger观察及50毫秒稳定窗口不重发功能请求，不采用 `>=1` 宽松断言。较早16组的通过及最终首轮Go-only计数失败仍保留，最终校正工具后通过不是声称Go后台重试已被产品修改。
- 固定Go `ac017cd`与最终Rust：DoH **10组共同严格、20项通过**，覆盖H1/H2、UDP/TCP服务、TXT、真实HTTP/SOCKS内部解析、literal-IP零引导、策略HTTP500无明文main回退、错误CA/hostname只握手零GET。普通DNS **190项**、fallback **64项**、RULE-SET TCP **34组/68项**和UDP **12组/24项**严格回归通过，旧provider策略/差异仍分列。未重跑全部加密协议或把旧普通TCP Go SOCKS4 idle-drop提前关闭的失败清零。
- miwifi私有root目录、netns与目标端30秒监督下，config **15项**、transport **56项**、DNS policy/runtime **46项**、core **16项**，共 **133项通过**。包含真实H1/H2 codec、取消后无游离driver、bootstrap memo、角色停机和资源策略更新。每包上传核完整SHA；运行后生产PID13785、执行链接/可执行文件、配置SHA及完整宿主link/rule/route状态保持，私有文件/namespace清理完成。
- 独立私有Rust CLI **11项功能检查通过**：三lane纯 `-t` 在不存在CA路径时不读CA/不创建持久文件；H1与H2各一次HTTP及SOCKS5h真实域名解析；错误CA必须502且源站零请求；三lane TERM正常退出0。DoH精确ledger为正例各2次GET、ID0、IN A、literal authority、空SNI及对应HTTP版本，反例只有TLS hello、零GET；源站正例各2次、反例0次。文件/进程/netns清理完成，生产指纹不变。这是设备内部解析/DoH CLI，hostname-bootstrap和客户端DNS服务wire的端到端对照仍属于主机证据。
- host Release **11,229,248B**，SHA256 `acffd7638d0d0173cc7037c49aa6e8815366dac0e91cbac38308a126f50ea312`；ARM64 musl静态ELF **11,205,496B（约10.69MiB）**，SHA256 `5656b9248fe05f98fa0f1d52792e66273b03d96d5e4a151e797c8c36bae8ad2e`，无INTERP/NEEDED。设备H1/H2两次内部解析后的单样本分别 **8896/9008KiB RSS、4threads**；错误CA lane 8752KiB/4threads，不是峰值、吞吐或长稳数据。

保留的差异、失败和边界：

- Rust要求显式独立根；固定Go可补公共默认根并支持更多bootstrap协议。Go会丢弃HTTPS原URL query，Rust拒绝；DoT/DoQ、GeoSite、完整URL选项、普通DNS缓存/stale、连接池及IPv6 Fake-IP未实现。一次引导取第一个有效地址，不宣称完整多地址重试。没有把认证/路由语义不支持的字段静默忽略。
- `rule-set:left,right:suffix` 保留完整第二provider名；固定Go旧逗号解析会截断第二个冒号，合成观察结果不同，独立策略断言固定该差异，不计为共同严格通过。早先共享角色shutdown夹具误期待同resolver发送3包，已改成三个独立上游且逐个严格验证1包；另一个测试用了相对Hickory Name导致合法响应不匹配，改为绝对FQDN。原超时、取消、角色隔离断言均保留。
- 初轮门禁的新增Clippy建议、测试fixture引用/关闭问题及资源计费遗漏均在最终冻结验证前修正，没有lint豁免或跳过。首次主机16组policy均通过，最终首轮出现Go-only `policy-failure-txt` 上游计数失败；源码与独立8轮A/TXT诊断证实Go在第一次SERVFAIL后后台再查同组一次，原“收到回复立即count=1”仅在后台第二包尚未到达时偶然通过。这不是Rust产品回归，原失败与诊断保留，不能以重跑覆盖。 因此在代码构建/sanitizer终态后仅修正两份Python oracle文件，补齐7项自测并重跑全量Python及policy互通；与构建冻结输入逐文件比对确认Rust、Cargo和Go fixture源码未变，未为工具调整重复Rust全量构建。

证据：`target/dns-advanced-gate-{third,final}.log`、`target/dns-bootstrap-memo-{red,green}.log`、`target/dns-bootstrap-failure-diagnostic.jsonl`与`target/dns-advanced-host-bootstrap-diagnostic-final.log`；`target/dns-advanced-{release,cross,musl-build,asan,tsan}-final.log`、`target/dns-advanced-musl-final-artifacts.jsonl`、`target/dns-advanced-frozen-{final,accepted}-inputs.json`及`target/dns-advanced-build-artifacts-final.json`；`target/doh-{first,final}.json`、`target/dns-policy-{first,final,verified-final}.json`、`target/dns-policy-failure-counter-diagnostic.jsonl`及`target/dns-advanced-host-*-final.log`；`target/dns-advanced-device-{lib,cli}-final.log`及对应summary JSON、`target/dns-advanced-python-verified-final.log`及`target/dns-advanced-acceptance-final.json`。所有功能请求使用合成配置、临时CA与loopback端点，不读取或连接真实订阅节点，未切换或重启生产Nikki，不替代LAN/Nikki/DNS/IPv6接管、完整目标机Go差分及负载长稳验收。

## 2026-11-13：普通DNS有界缓存、stale与代际合并

默认开启每角色LRU全消息缓存，复用已锁定 `lru 0.18.2`；Hickory地址层仍关闭其内部应答缓存，完整服务/内部地址查询共用transport缓存，保留Hickory的CNAME及地址过滤。配置 `cache-max-size` 省略/0为4096、上限65536，负数/浮点/错误形状拒绝；`cache-algorithm`原生字符串至多64B、null使用默认。精确arc当前回退同一LRU，不宣称ARC淘汰已实现；其他字符串与Go一样走LRU，未知DNS字段仍不自动视为安全可忽略。

- 跨角色共用8MiB保留存储预算，条目数据/原key/Arc与节点开销、固定状态和保守索引高水位先收费；不为配置count预分配整张表。每role按count与bytes淘汰，索引未释放前不退还配额；索引扩容预算不足时先淘汰旧项并重算，不能永久拒绝所有新key。刷新guard强持已收费Stored与原key，容量淘汰、替换或clear后仍跟最后强引用计费；缓存不持Catalog pin。8MiB不包含在途query、共享结果、解码、TLS和调用方持有的返回值，不是进程内存硬上限。
- 仅成功/存在性负答可留存；去掉OPT，普通RR头TTL最小值确定有效期，任一TTL0或无普通RR不插入，不使用SOA.MINIMUM。fresh命中按各section最小TTL对齐entry剩余秒数、保留section内差值，下限1；stale所有普通RR TTL1，正常刷新替换新值，失败旧值保留到淘汰，没有另设stale年龄上限。普通SERVFAIL/REFUSED不缓存，保留Rust不额外重试的合同；精确小写 `_acme-challenge.` TXT及带签名/额外普通记录的query绕过缓存。hosts/Fake-IP/IPv6抑制仍在缓存前处理，redir-host从缓存答复也可学习映射，内部lookup不写映射。
- main、显式proxy、显式direct、default分别拥有缓存；只有既有缺省继承与私有冷引导规则适用时复用主角色，不能仅凭相同端点合并显式角色。key为原query wire仅清零ID，加实际同一次资源pin的publication generation；RD/CD、DO、EDNS选项/UDP大小、qclass/type/case均隔离，hit/合并答复恢复各调用者ID和问题。policy选择先于cache，resource更新对新查询立即生效。raw AddressResolver按reader代号轮换cache0的Hickory池，旧instance只随已有最多16个owned地址任务保留；native系统解析不变。
- miss/refresh沿用每client16个owned工作与raw地址16个工作额度、5秒总期限和全局16实际网络attempt。最多32个不同key的pending map，watch只分享有界wire/错误种类，leader仍在原owned任务或raw当前任务内，无游离driver。调用者取消不提前归还仍运行的job；raw leader取消RAII移除对应pending并关闭sender唤醒followers；每follower保留自身期限/stop，关闭后不新建entry/刷新。缓存热答不占owned-work slot，刷新额度满只跳过本次刷新，仍可返回fresh/stale。排队miss在leader已结束时再次检查fresh cache，防止竞态重复发送。

验收：

- `./build.sh check` 最终fmt、严格Clippy、workspace **1508项Rust通过**，0失败/忽略；标准库Python `-Werror` 最终 **351项通过**。workspace Release、ARM64 musl主程序与七包lib harness构建通过；config/transport/DNS/core/API/app/provider七包nightly重建标准库，ASan/TSan各 **874项通过**，Zstd C继续显式插桩。未豁免lint或跳过失败测试，不外推全workspace/设备sanitizer。
- 固定Go `ac017cd`与Rust缓存 **16组共同严格/32项通过**：fresh重复ID、NXDOMAIN/SOA header TTL、MINIMUM与header区别、TTL0/空包/ACME bypass、门控正答及负答stale刷新、失败保留stale、size2 LRU、size0默认、direct/proxy显式与继承、H2 DoH fresh重复。另 **10项独立策略**锁定ARC降级、CD/DO/EDNS大小键及provider代际行为；6项差异分列，不混作共同通过。功能请求每次只发送一次，只有readiness与有限ledger观察可轮询。
- 最终相关回归：策略 **16组/32项严格+6独立策略**、DoH **10组/20项严格**、普通DNS **190项**、fallback **64项**、规则资源TCP **34组/68项**、UDP **12组/24项**、普通TCP **176项严格**均通过。较早176首轮/175过且1项Go SOCKS4 idle-drop提前关闭的历史仍保留，未以本轮通过解释或抹去未定位根因；未重跑全部加密协议工具。
- miwifi私有root目录/netns、逐包SHA与目标端30秒监督下 **168项库测试通过**：config20、transport75、DNS47、core16、registry10。实际覆盖stale刷新/取消/冷miss合并、索引与guard预算、raw换代不加入旧future、规则资源发布和显式角色缓存；所有组非零。生产PID13785、执行链接/executable、配置SHA及完整宿主link/rule/route保持，所有私有文件/namespace清理完成。
- 独立私有CLI **11项检查通过**：三lane纯 `-t` 接受cache配置且配置SHA/目录条目不变；H1/H2各一次HTTP填充与一次SOCKS5h同名命中，均源站2 GET/DoH恰1 GET（ID0、IN A、literal authority、空SNI、对应HTTP版本）；错误CA必须502且DoH GET/源站均0；三lane TERM正常退出0。确切证据为**两个内部地址解析入口共用缓存**；未向DNS service listener发包，不冒充service/address共享的设备CLI覆盖，该项由目标机库及主机E2E分别证明。清理与生产指纹检查通过。
- host Release **11,330,336B**，SHA `9a000ef4d057da4b324c9ed8b7de65c091ed61a3f6dbb65c3b0c5115b8310517`；ARM64 musl静态ELF **11,311,416B（约10.79MiB）**，SHA `b4a94674c3cb53692ae4007d774097bf60d6646d3a2190e0dbbe022288a2760c`，较前批增加105,920B，后者不含INTERP/NEEDED。设备单样本H1/H2为 **9180/9308KiB RSS、4threads**，错误CA9116KiB/4threads，不是负载峰值或长稳。

差异与保留失败：

- Go cache key只含Question，不隔离RD/CD/DO/EDNS，且在policy前命中、provider发布不清fresh旧答；Rust保留请求语义隔离和立即新代策略，Go/Rust独立观察分别验证。Go stale失败每轮有额外后台重试，Rust不加该重试；两端客户端均只发各场景原定请求。Go的ARC与Rust LRU回退只共享可缓存合同，不宣称淘汰算法一致；不启用Hickory/Moka近似容量缓存来绕过严格字节预算。
- 初稿固定“相同端点可共享显式role”的旧fixture与无缓存redir-host上游计数不再成立。现改为严格断言显式role/client/resolver不同，并增加隐式角色同名只发1包、缓存internal答经公开service才学习映射的检查；没有去掉原路由、来源和映射断言。第一编译只有测试误用不存在的add_name_server，改为authority section正确插入，未把其改成Answer绕过。
- 刷新预算红测证明evict/clear后guard仍存活但配额提前归还；改为强持原Stored/key，后续通过。cold miss红测明确3包/期望1，新增bounded singleflight后通过；二次cache检查曾把“无新refresh guard”误当fresh，完整门禁中两个真实stale刷新用例超时，改为显式stale标志，保留原超时和计数。索引压力红测明确无法扩容时拒绝新key，现按LRU回收并重算；所有红/绿日志保留，没有扩大预算或放宽断言换绿。
- 第一次主机工具错误使用DohCandidate构造参数，在已执行Go其他场景后抛TypeError；不是产品失败。仅/tmp先修正并运行完整16组；构建、sanitizer与回归终态后再发布两份Python constructor修正/真实签名自测，最后正式源码再次完整互通及全Python通过。与冻结清单逐文件比对，Rust/Cargo源码未变，仅这两份oracle文件改变，未为工具调用错误重复Rust全量构建。

证据：`target/dns-cache-{first-check,targeted-first,targeted-second,transport-final-targeted,transport-singleflight-green,final-targeted,gate-first,gate-second,gate-final}.log`；`target/dns-cache-{refresh-budget,singleflight,index-pressure}-red.log`；`target/dns-cache-{python-first,python-final,python-verified-final,release-final,cross-final,musl-build-final,asan-final,tsan-final}.log`、`target/dns-cache-musl-final-artifacts.jsonl`及`target/dns-cache-frozen-{final,accepted}-inputs.json`；`target/dns-cache-host-{first,constructor-fixed,final}.log`、`target/dns-cache-{constructor-fixed,final}.json`及`target/dns-cache-host-*-final.log`/各回归JSON；`target/dns-cache-device-{lib,cli}-final.log`及summary JSON、`target/dns-cache-candidate-artifacts.json`与`target/dns-cache-acceptance-final.json`。仅合成配置、临时CA和loopback端点；没有重新读取真实订阅、修改生产配置/信任库、重启Nikki或切换核心，不替代LAN/IPv6生产接管、完整设备Go差分和长期负载验收。

## 2026-11-13：TCP 验收候选的启动就绪屏障

固定 Go `ac017cd` 在 `executor.ApplyConfig` 中先开放监听，随后初载 provider/profile、执行 GC，最后才 `tunnel.OnRunning`；窗口内 SOCKS4 已发送成功应答，tunnel 仍会关闭该连接。用本地 HTTP provider 的响应 gate 固定这个窗口，实际观察到90应答后 EOF；同一实例释放 gate 并完成原生 `post-up` 后，原300ms idle DROP断言通过。这证明旧夹具仅凭TCP connect判断就绪存在缺口，尚不能把历史每一项失败归因于该窗口。

TCP工具现在对每个Go候选显式使用固定 `-post-up` 命令，在私有临时工作目录写入精确 `candidate.ready` 内容，并同时确认监听可连接。原15秒启动期限、协议/半关闭/早到数据断言、300ms DROP观察和5秒停机期限不变，功能请求不重试。7项成组测试先红（接口未实现导致6项失败），修后完整Python **358项通过**；真实Go gate检查验证provider初载被阻塞时夹具不返回，放行后仅发送一次功能请求并通过原DROP断言。首次机制复现的provider未明确DIRECT而没有到达本地gate，修正合成provider路由后复现成功，原失败日志保留。

现有主机Release SHA256 `9a000ef4d057da4b324c9ed8b7de65c091ed61a3f6dbb65c3b0c5115b8310517` 与固定Go SHA256 `a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e` 的完整TCP互通 **176项严格通过**，另1项hosts观察相同。Rust源码及产物未改，本批没有重复Rust构建、sanitizer或OpenWrt/生产服务切换；不据此关闭旧175通过/1项Go idle-drop失败及早期Go空流的逐例根因，也不扩大其他工具的就绪覆盖。

证据：`target/tcp-startup-window-{repro,repro-direct}.log`、`target/tcp-startup-window-evidence.json`、`target/tcp-ready-barrier-{repro.log,evidence.json}`、`target/tcp-candidate-ready-red.log`、`target/tcp-ready-python-check.log`、`target/tcp-ready-interop.{jsonl,stderr}`。只使用合成配置及本地端点。

## 2026-11-13：TCP连接REST、应用计数与实际关闭

`GET /connections`接入真实TCP记录，输出完整Go字段名、UUIDv4、RFC3339、字符串端口、实际leaf→inner→outer链及匹配规则；空列表为null。`DELETE /connections/{id}`及DELETE全部发送关闭信号，未知/非法/重复ID均204空body；仅canonical UUID能命中实际条目。guard最后一个租约释放才移除记录，DELETE全部不阻止后续新连接。规则和链在同一次选路中捕获，不为展示再次推进负载均衡或重新解析。

SOCKS4/5、普通HTTP逐请求、CONNECT/101及透明TCP/TUN共用路径均接入。成功出站后才登记，拨号失败无记录；虚拟DROP可被API取消。meter位于协议握手完成后的应用流，按实际成功读写计字节，覆盖预读、部分/vectored写入及半关闭尾回复。HTTP driver/body/升级计划共享租约，取消由连接owner的JoinSet监督，等待响应头或响应体背压时仍能实际释放双端。API主动关闭不报告节点I/O失败。

注册表最多8192条且保留预算8MiB；meter仍存活时继续收费，不能仅因条目删除提前归还配额。快照在同锁下按实际复制上界先检查512KiB，再有界序列化至最多1MiB；既有8MiB API共享预算中为每份GET预留2MiB覆盖复制和输出，超额503，不截断列表。新增直接依赖复用已锁定的uuid 1.29.1/std，熵沿用getrandom，JSON/time沿用serde及API已有time；不增加运行时或OS线程。

最后真实字段核对修复两处：IP规则经main解析到A、实际DIRECT独立解析到B时，metadata现在保留实际socket的B，规则身份仍为原IP规则；内置localhost由normal改为Go的hosts标记，不修改既有解析或选路。DIRECT测试同时覆盖内置与typedirect alias、本地双DNS各一次及真实payload；localhost用例明确先红normal/hosts，并有Go/Rust真实CLI字段诊断及最终严格对照。关闭ID变体不误关、providerChains与实际链等长空字符串、单次RR提交及retired meter预算均有回归。

最终验收：

- `./build.sh check`：fmt、clippy `-D warnings`、**1536项Rust**通过；完整Python设施**371项**通过。九包ASan与TSan各**1004项**通过，nightly重建std及匹配RUSTFLAGS/RUSTDOCFLAGS，不增加豁免。
- 主机Release **11,463,984B**，SHA256 `e4d7313c02e4a7a82e3e582f191914d0052357488a87aea0386d0cf5c391e6ed`；ARM64 musl **11,445,944B（约10.92MiB）**，SHA256 `fb4e8c3cbafcd00e2509183a2f5eebc3c46354177aa912136485fd1ebabeb6a3`，ELF64/AArch64、无INTERP/NEEDED。506项已记录工作区输入在最终验证期间未变。
- 固定Go `ac017cd`与最终Rust连接工具**10组共同严格、20项通过**，另2项Rust策略（WS明确501、DROP实际取消）。覆盖真实SOCKS4/5/CONNECT、精确早到与70001B计数、UUID/start稳定、nested链/规则、单条/全部关闭及新ID、半关闭尾计数、失败拨号与builtin hosts。普通TCP**176**、HTTP**30**、controller**176**严格回归通过；controller另16项策略仍分为12Rust/4Go，HTTP三项差异与hosts观察分别保留。
- miwifi私有namespace **90项库测试通过**：app tracked9、完整代理/控制器真实连接关闭1、core连接9、API7、traced routing2、outbound62。最终CLI配置检查与GET/DELETE/DELETE全部3项检查通过。SHA核验、私有文件/进程/namespace清理及宿主路由不变通过，生产核心PID与可执行文件身份前后相同。未切换或重启Nikki。

原始失败和范围继续保留：首轮门禁遇到当前Rust弃用fetch_update及多余trait导入，改为既有稳定原子CAS操作并删除本批无用导入，没有放宽clippy。新互通工具初稿仅等mixed端口、给拨号失败错误套用2秒主动关闭期限，出现API未监听和Go超时；现分别等待API纯TCP就绪、沿用原15秒总启动窗口及既有12秒拨号失败合同，功能请求不重试。设备驱动前两次分别被既有监督器拒绝env外层及未约定的unit文件路径，均在执行测试前结束并完成清理；按监督器约定直接执行私有unit产物后通过，未修改其门禁。此前1535项/371项与各1003项sanitizer、连接9组及设备89项对应修hosts前的不同产物，不能当作最终hash的验证；最终整批已重新验证。历史Go SOCKS4空流、idle-drop提前结束及其他旧失败仍不因本批绿色而逐例归因或清零。

功能边界：UDP与内部DNS/资源连接不追踪，累计量只含已追踪TCP；memory保持未采样0。WS连接事件、traffic/memory流、日志事件与重载未接线，相关请求仍501。GeoIP/ASN、进程路径等未采集字段为空，不把字段齐全当成值语义全部对齐；Go DROP删除与实际60秒read等待的行为差异按Rust独立策略记录。本批不代替全部加密协议、真实节点、设备Go差分、LAN/IPv6生产接管或负载长稳验收。

总验收记录：`target/connections-final-acceptance.json`。分项证据：`target/connections-final-{check,python,release,cross,asan,tsan}.log`、`target/connections-final-{interop,tcp-regression,http-regression,controller-regression}.{jsonl,stderr}`、`target/connections-final-{frozen-inputs,artifacts}.json`、`target/connections-final-musl-test-{artifacts.jsonl,build.log}`、`target/connections-device-final-{acceptance.log,summary.json}`及`target/connections-device-final-accepted/`。红测/早期材料为`target/connections-{check-first,clippy-second,targeted-first}.log`、`target/connections-interop-red.*`、`target/connections-hosts-{core-red,python-red,python-green}.log`、`target/connections-localhost-metadata-diagnostic.json`及`target/connections-device-{acceptance,acceptance-final}.log`。仅合成配置、临时目录和本地端点，未读取或修改真实订阅/生产配置。


## 2026-11-13：UDP来源连接REST、载荷计数与扇出取消

SOCKS、透明UDP（TPROXY及redir的UDP分支）与TUN接入现有`GET /connections`及DELETE单条/全部。来源键为canonical客户端IP/端口，IPv4-mapped地址先规范化；同来源跨目标与上游通道共享UUID，保留首包的恢复后目标、入站元数据、规则和同次leaf→inner→outer链，后续报文仍按既有UDP流程重新选路。TCP/UDP共用注册表和累计量，空列表仍为null；没有把内部DNS、资源下载或探测连接算入客户端流量。

- `UdpTrackingPlan`在DNS/进程await前捕获已有来源租约，channel成功建立后才消费计划登记。被取消的旧计划返回Interrupted，不复活旧包；DROP不登记常驻UDP条目。上传仅在成功发送后按原payload累计，下载在解码、来源验证并成功交回客户端后累计；协议/加密封装、坏包、拒绝包及失败收发不计数，有效空载荷可有零字节记录。
- DELETE扇出清理来源下的SOCKS双栈直连、四个代理slot及透明/TUN目标flow。SOCKS保留控制TCP、UDP端点、认证后的来源锁和原空闲deadline，下一有效报文建立新UUID；不关闭控制连接冒充删除UDP流。透明/TUN在dispatch处识别取消的旧代，容量允许时第一个新包即可重建，满额时仍等待原permit归还，原flow/packet预算不扩大。取消覆盖setup、send和ReplySink背压；首次登记后的send也检查关闭信号。
- UUID条目与来源Weak索引同锁，升级Arc在解锁后才释放；旧Lease Drop仅在索引UUID仍匹配时删除索引。取消观察者不保活Lease或owner，但其watch/计数存储沿用原注册表预算收费。没有上游channel的SOCKS临时借用guard在该轮处理后释放，不空持其他关联记录到idle期限。未新增无界队列、常驻watcher或每连接OS线程。
- SOCKS入站保留真实认证用户并使用Socks5/DEFAULT-SOCKS；透明UDP使用TProxy/DEFAULT-TPROXY和实际绑定地址，TUN使用Tun/DEFAULT-TUN。代理UDP的remoteDestination为实际leaf的配置server host，DIRECT为空，不为展示额外解析。固定Go的UDP静态listener不继承控制认证用户，Rust认证身份及控制owner关闭释放来源单列为独立策略。

验证设施新增`tools/udp_connection_interop.py`及合成自测，复用原TCP/API字段校验和原生Go post-up就绪屏障；旧TCP校验默认仍严格network=tcp，混合测试才显式接受TCP/UDP。旧UDP互通的Go候选也显式启用同一就绪方式。共同场景包括首包前无记录、有效空载荷、同源多目标和删除后同端点新ID、不同来源隔离、DELETE全部重建、坏包不登记/计数、认证代理嵌套链及TCP/UDP共用累计量；功能报文不重试。Rust控制认证身份和控制owner释放按独立策略记录，不能混作共同严格通过。

两项既有TCP路由/登记测试的首次超时已用原测试精确插桩复现：macOS读取系统DNS配置耗时约1.003秒，耗尽原1秒拨号期限，随后才进入socket尝试；不是UDP注册表或虚拟时钟的证据。生产在绑定监听前完成resolver初始化。现仅为这两个字面IP测试预置不会发包的合成resolver，保持DNS disabled、原1秒拨号/3秒总期限及全部断言；临时插桩和诊断example已移除。先前example在cold tracked前先调用系统配置读取而预热，不能用其成功否定冷启动原因。原失败、socket观察和插桩证据分别保留于`target/udp-connections-core-{tcp-diagnostic-first,socket-observation,tcp-instrumented-first}`相关材料，修正fixture的定向结果为`target/udp-connections-core-tcp-fixture-fixed.log`。

已确认本批`./build.sh check`的fmt、clippy `-D warnings`及workspace **1562项Rust通过**，完整Python设施**377项通过**；两个TCP fixture修正后的4项定向测试通过。证据为`target/udp-connections-check-final.log`、`target/udp-connections-python-batch.log`及上述定向日志。

最终验收：workspace Release与ARM64 musl构建通过。主机主程序 **11,530,688B**，SHA256 `b5bfb4340b0ad1b8f247a746c37ad5a6b0e46a941f0f2880cac618c5de4a3259`；ARM64静态主程序 **11,500,136B（约10.97MiB）**，SHA256 `7db19b7acd1335b6594ea5c528bfff4de6cc9adbef8bf2e668fb921c84342ac5`，无INTERP/NEEDED。两份产物与源码哈希独立保存在`target/accepted-udp-connections-7db19b7acd13/`。

- 固定原生Go先独立通过8组UDP连接基线；最终新UDP连接互通为8组两端共16项严格检查、2项Rust策略通过。原TCP连接20项严格/2项策略、普通TCP176、HTTP30、controller176项严格/16项策略与普通UDP61项严格回归全部通过；合计479项严格检查。HTTP的3项差异、普通UDP7项观察/6项差异和TCP1项相同观察继续单列，不混作严格对齐。
- 九包config/dns/rule-provider/transport/routing/outbound/core/api/app的ASan、TSan各 **1030项通过**；nightly重建std且RUSTFLAGS/RUSTDOCFLAGS一致，无新增跳过或豁免。不据此声称第三方C/汇编全插桩、全workspace或设备sanitizer已覆盖。
- miwifi私有namespace **101项库测试通过**：app UDP flow24、SOCKS UDP46、TCP/UDP真实API2、透明UDP4、core UDP tracking7/connection11及API7；实际CLI另有配置校验和查询/删除3项检查通过。上传校验完整SHA，临时文件、进程和namespace已清理，生产PID13785及原执行文件、宿主网络指纹保持不变。未重启或切换生产Nikki，没有读取真实订阅或连接真实节点；该设备范围不替代完整透明内核矩阵或现网接管。

原始红测继续保留：旧b335372 TCP Release对新UDP合同仅首包前无记录通过，其余7组和2项Rust策略失败；同次Go8组通过。新工具初稿null集合诊断已修为显式断言，不以工具崩溃作为产品红测。首轮门禁泛型ReplySink夹具编译失败已修；透明流回收测试原先漏计合法recycled缓存，现stop前严格检查available+recycled=原预算，stop后检查全额归还，没有扩大预算。SOCKS临时guard保活缺陷已补用例修复。历史TCP/VMess/Reality及其他未归因失败不因本批绿色而清零。

总记录：`target/udp-connections-final-acceptance.json`。分项证据：`target/udp-connections-{check-final,python-batch,release-final,cross-final,final-asan,final-tsan}.log`、`target/udp-connections-interop-final.{jsonl,stderr}`、`target/udp-connections-{tcp-connections,tcp,http,controller,udp}-regression.{jsonl,stderr}`、`target/udp-connections-final-{frozen-inputs,artifacts}.json`、`target/udp-connections-final-musl-test-{artifacts.jsonl,build.log}`和`target/udp-connections-device-final-{acceptance.log,summary.json}`。原始失败见`target/udp-connections-interop-red-complete.jsonl`、`target/udp-connections-targeted-second.log`及前述TCP诊断；所有验证只使用合成配置、临时端点。

范围仍限客户端TCP/UDP REST和计数，memory未采样且为0。内部DNS/资源连接展示、connections WebSocket、traffic/memory及日志事件流仍未接线；未采集的GeoIP/ASN/进程路径等字段为空。主机、Go互通、musl构建和私有OpenWrt验证必须分开记录，不以旧TCP批次产物或历史绿色代表当前批次，不替代真实节点、LAN/IPv6/Nikki生产接管或负载长稳验收。


## 2026-11-13：控制面周期流、共享流量窗口与真实RSS

本批接线覆盖connections WebSocket、traffic HTTP/WS与memory HTTP/WS，复用既有TCP/UDP连接注册表和应用字节累计。普通HTTP `/connections`仍为一次快照并忽略interval；WS升级后立即首发，默认每1000ms更新，interval单位毫秒。traffic和memory均在订阅一秒后首发、以后每秒输出，HTTP为逐行JSON，WS为text帧，编码器换行包含在预算内。

- traffic字段为`up/down/upTotal/downTotal`；唯一owned采样器每秒全局差分一次，订阅者读共享速率及实时累计，不消费临时计数、不各自差分，也不为统计复制连接列表。闲时速率归零，保留已完成连接累计，范围仍限客户端TCP/UDP，不含内部DNS/资源或全部设备流量。
- memory字段为`inuse/oslimit`；每个订阅首条inuse为0，随后输出真实进程RSS字节，oslimit为0。memory-stats1.2.0的always_use_statm在Linux/OpenWrt读固定statm并按页大小换算，Darwin使用Mach resident_size；绑定前验证可采集，运行时采样错误由server监督回收并传播。connections.memory读取最近一次成功采样缓存。Rust全局采样器即使没有memory订阅也每秒更新，Go则在Memory()调用时更新；该更及时缓存为明确Rust策略，不把两个进程的RSS绝对数值相等当作共同合同。
- 控制text WS采用tokio-tungstenite0.30.0，只启用handshake、关闭默认TLS，复用已有tungstenite0.30；未开启axum会脱离原owner的默认on_upgrade任务，也未将现有代理binary-byte WS codec改作控制面。升级循环、HTTP流和采样器保持明确所有权，controller的32连接permit及JoinSet在升级后继续有效；shutdown、accept错误和取消须释放socket、计时器、buffer及预算。
- 全局8MiB输出预算保持不变：traffic/memory每条16KiB；connections WS每条4MiB，包含512KiB元数据复制、最多1MiB含换行输出和tungstenite扩容后近2MiB保留Vec。snapshot WS原子借5MiB准入，再split释放1MiB余量，因此最多一条持久snapshot WS；这避免两条快照流独占预算，但其他普通响应、规则视图和背压流仍可占满预算，DELETE不获得无条件永不503的保证。
- HTTP流在认证与请求body期限后免除有限响应to_bytes收集，permit随body和Hyper持有frame保留；socket连续写阻塞5秒、WS发送/flush5秒后退出。有效流可超过30秒，普通请求30秒和health/provider-update35秒期限不扩大。WS frame/message输入各4KiB，读缓冲4KiB、写缓存有显式上限；Ping/Close按协议处理，不保留消息历史或引入无界队列。
- 认证与query token优先级、精确小写Upgrade及CORS保留；只对`/connections`、`/connections/`、`/traffic`、`/memory`的HEAD在认证前405，阻止axum自动执行GET创建流和不足额保留的快照，不扩展其他方法规则。非法、非正及溢出interval在101前400；Go在升级后处理坏间隔的行为单列差异，不向Go发送会导致其ticker panic的非正测试。

验证设施新增`tools/streaming_interop.py`与10项合成自测，复用原生Go post-up/controller就绪屏障，功能请求和报文不重试。独立Go8组基线通过；最终新Release的Go/Rust两端16项严格检查、2项Rust策略通过，覆盖认证、首发与周期、真实TCP5B+UDP11B、共享样本和HTTP/WS RSS缓存。最终`./build.sh check`的fmt、严格clippy及workspace **1588项Rust通过**（API101/core206），完整Python **387项通过**。

workspace Release、ARM64 musl Release及设备库harness构建通过。主机主程序 **11,715,232B**，SHA256 `c3a6283d9fc065a43f59b32218425ab8432ecc22fb82ad7ec9351f94de4c500b`；ARM64静态主程序 **11,690,448B（约11.15MiB）**，SHA256 `3782ab016cf51fd0cc6347d8501c164ce437e3779ca60f8bc479050532b39814`，无INTERP/NEEDED。固定源码和两份独立产物保存在`target/accepted-streaming-3782ab016cf5/`。

- 新周期流16项严格/2项Rust策略通过，TCP连接20项严格/2项策略、UDP连接16项严格/2项策略、普通TCP176、HTTP30、controller176项严格/14项策略及普通UDP61项严格回归通过，合计 **495项严格检查**。traffic/memory不再列为未实现策略，新增真实流验收替代原501断言；HTTP的3项差异、UDP7项观察/6项差异及TCP1项相同观察继续单列。
- 新Release主机真实时钟三流同时运行32.188秒：connections WS、traffic HTTP、memory WS各收32份样本。九包config/dns/rule-provider/transport/routing/outbound/core/api/app的ASan、TSan各 **1056项通过**，nightly重建std、RUSTFLAGS/RUSTDOCFLAGS一致，无新增忽略或豁免；不代表第三方C/汇编全插桩、全workspace或设备sanitizer已覆盖。
- miwifi私有namespace **52项库测试通过**：app真实TCP/UDP API2、core connection14、API streaming14/protocol3/write-timeout1/statistics5/connection7/server平台与原期限6。另有 **7项实际CLI检查**：配置校验、3项连接查询/删除、正RSS缓存与内核单位对照、traffic与memory HTTP流。traffic持续32.7秒输出32份样本；memory两份从0转为真实RSS。最小合成实例缓存8,159,232B，独立内核VmRSS为8,126,464B，验证来源和单位，不作负载峰值或生产内存结论。
- 两轮临时文件、进程及namespace均精确清理，生产PID13785、原执行文件与宿主网络指纹不变。未重启或切换生产Nikki、读取真实订阅或连接真实节点。设备库测试覆盖真实WS socket；CLI流验收为HTTP，不冒充设备CLI WS/Go差分或完整LAN接管。

原始失败保留：旧06853af UDP Release对新增流的8项Rust功能、2项策略全部失败，同次Go8组通过。首次集中编译的ApiState测试fixture字段和http Extensions接口接线遗漏已修。审查后按tungstenite Vec保留容量将snapshot WS收费由3MiB改为4MiB，补HEAD与准入余量测试，未扩大8MiB总预算或降低输出上限。首次设备脚本在52项库测试通过后，因本地变量覆盖probe响应元数据而出现KeyError('bytes')；保留失败及清理证据，只修临时脚本并续验CLI，使用同一冻结源码与产物，没有重跑已通过的库矩阵。

总记录`target/streaming-final-acceptance.json`。分项证据：`target/streaming-{check-final,python-batch,release-final,cross-final,final-asan,final-tsan}.log`、`target/streaming-interop-final.{jsonl,stderr}`、`target/streaming-{tcp-connections,udp-connections,tcp,http,controller,udp}-regression.{jsonl,stderr}`、`target/streaming-real-time-{acceptance.log,summary.json}`、`target/streaming-final-{frozen-inputs,artifacts}.json`及`target/streaming-final-musl-test-{artifacts.jsonl,build.log}`。设备库记录为`target/streaming-device-first-{acceptance.log,summary.json}`，CLI续验为`target/streaming-device-cli-final-{acceptance.log,summary.json}`；前者保留局部成功与脚本失败，后者不伪报重跑库测试。红测为`target/streaming-old-udp-release-red.jsonl`。

早期/定向记录为`target/streaming-python-first.log`、`target/streaming-go-baseline.{jsonl,stderr}`及`target/streaming-{targeted-first,targeted-second,api-reviewed,check-first}.log`，不代替最终产物验收。日志事件流、配置重载及内部DNS/资源连接展示仍未实现，不把本批称为完整控制面或生产Nikki替代。RSS跨平台、musl构建和私有设备验证须独立记录；未连接真实节点，不外推LAN/IPv6接管或负载长稳，历史TCP/UDP/VMess/Reality未归因失败继续保留。


## 2026-11-13：有界日志HTTP/WS与安全tracing桥接

新增`GET /logs`的HTTP逐行JSON和WebSocket text事件流，复用现有controller认证、CORS、原连接owner与输出预算。级别缺省/空值info，精确接受debug/info/warning/error/silent；warn、INFO、trace等在升级前400。普通格式为type/payload（warning），只有format=structured启用发送时本地HH:mm:ss、level/message和空fields数组（warn）。chrono复用既有0.4.45格式化；Linux缺少TZif时补齐`/etc/TZ`的有界POSIX回退，详见下述设备记录。末尾换行计入8KiB帧上限。订阅不补发启动日志、回放文件或输出周期心跳。

- 新`mihomo-log`只发布九个已审计应用message模板和最多八个数值/布尔/固定枚举字段，拒绝未知格式化message、任意Debug、敏感字段和第三方wire内容。事件不可由外部任意字符串构造；这是一份有界安全投影，不声称所有应用tracing都已暴露。mode真实更改以AtomicU8.swap判断后记录固定DEBUG；选择操作成功记录固定INFO，不包含用户节点名。
- 文件EnvFilter只作用fmt Layer，桥接Layer独立；文件silent仍允许debug订阅。现有文件格式、路径、旋转、异步输出保持原能力。总线256槽、每payload最多1024B，无receiver不保留，无producer await或每订阅者队列；慢订阅按lag丢旧消息。日志每流64KiB、WS输入frame/message各4KiB、写/send/flush5秒，原32连接和8MiB输出预算不增加。
- HTTP合法写半关闭仍可接收后续日志，不把读EOF当作full-close。无可交付事件60秒后以Connection:close退出，过滤事件和lag不续期；该有界idle是明确Rust策略，不冒充Go协议或即时判断客户端完全断开。WS静默连接不受此60秒强制关闭，Ping/Close/EOF、服务shutdown和取消回收owner/receiver/预算。socket及编码buffer先于subscription/permit销毁，正常与abort均如此，既有周期流也应用该销毁顺序修正。

工具`tools/log_interop.py`及9项合成自测已完成；独立Go-only **9组通过**，完整Python **396项通过**。工具覆盖权限/非法级别升级前拒绝、HTTP/WS默认info及文件silent下debug、structured本地时间/空fields、format大小写回退和warning/error/silent过滤低级事件。共同触发只使用授权mode/选择操作及一次loopback SOCKS echo，不重试功能动作。Go的101先于Subscribe且无订阅ack，工具明确记录100ms静默观察不是严格协议屏障；Rust单测另以receiver_count和预算确认ready。

最终`./build.sh check`的fmt、严格Clippy与workspace **1619项Rust通过**，0失败/忽略；完整Python设施 **396项通过**。新日志库12项、API119项（含5项时区边界）和core原子mode并发用例均纳入门禁。

- 新Release日志Go/Rust **9组共同对照、两端18项严格通过**；周期流16、TCP连接20、UDP连接16、基础TCP176、HTTP30、controller176、UDP61项严格回归通过，合计 **513项严格检查**。另有19项Rust策略检查，不能并入共同严格数；HTTP/UDP已知差异继续单列。旧6b319f9产物的Go9通过/Rust9失败红测保留，不用新产物绿色覆盖历史失败。
- config/dns/rule-provider/transport/routing/outbound/core/api/app/log十包ASan与TSan各 **1087项通过**，nightly重建std且RUSTFLAGS/RUSTDOCFLAGS一致，无新增忽略或豁免；时间oracle修正后，API各119项另行补跑通过。该oracle修正只改测试文件，530份冻结输入逐文件核对，生产源码与产物未变，因此保留同一Release/互通证据；不宣称第三方C/汇编全插桩、全workspace或设备sanitizer已覆盖。
- workspace Release、ARM64 musl主程序及库harness构建通过。主机 **11,783,088B**，SHA256 `5b52c04648feb6a94565c60b7e4f7e3e69461c85efb78ef59fe904b11a9234fc`；ARM64 musl **11,794,616B（约11.25MiB）**，SHA256 `6da9e5aa86d086f390828a0208793fb16653cd43831771f47670207b37f6fb02`，ELF64/AArch64、无INTERP/NEEDED。OpenWrt时区修复增加33,672B；tz-rs 0.7.3仅启用alloc、无传递依赖、无内置时区数据库，规则按structured订阅缓存并在发送时计算DST。
- miwifi私有namespace合计 **68项唯一库测试、8项CLI检查通过**，其中已通过且源码未变的app/log/core共15项保留，修时间oracle后续验API53项及CLI。覆盖合成配置校验、connections GET/DELETE、普通与结构化日志、非法级别400及未授权401。两种格式各单次触发三条debug/debug/info，文件silent保持0B；structured本地时间与独立设备date在08:19:24–08:19:44窗口内一致。每次触发记录collector存活和相对时间，无功能请求重试。当前验收轮次均清理私有资源；后两轮确认生产PID13785及可执行文件、宿主网络不变，没有切换Nikki、修改UCI/宿主路由防火墙、读取真实订阅或连接真实节点。

失败与修正均保留：首轮门禁因新增测试未用import被Clippy拒绝，删除后通过；原子mode定向筛选首次命中0项，不计通过，修正筛选后1项通过。首轮设备4.7秒采集器仅收到两条DEBUG，第三次操作仍204，且临时变量覆盖了报告的生产身份基线，该轮不据此认定生产前后身份一致。后续延长采集器期限并记录单次触发时序，三事件均收到，但独立date揭示产品真实缺口：设备TZ未设、localtime悬空，chrono输出UTC，比`/etc/TZ=CST-8`的系统时间少8小时。补齐POSIX回退前先成组编写5项边界测试（原实现3通过/2失败），再实现并集中验收。修复后的设备日志套件仍有1/13失败，原测试也使用会回退UTC的chrono作oracle；改用独立系统date后保留原时间窗口断言并续验通过，没有放宽本地时间要求。最终采集中三次触发的总开销约9.9/11.4秒，采集器有界20.7秒；这些时序属于本轮，不能反推首轮每次操作的精确耗时。

最终汇总为`target/logs-final-acceptance.json`，独立产物保存在`target/accepted-logs-6da9e5aa86d0/`。最终证据含`target/logs-accepted-{check-final.log,frozen-inputs.json,api-asan.log,api-tsan.log,device-summary.json}`、`target/logs-clock-{artifacts.json,regressions-summary.json,asan-final.log,tsan-final.log,device-summary.json}`及对应原始日志/JSONL；三次设备未通过记录为`target/logs-device-final-summary.json`、`target/logs-device-cli-summary.json`、`target/logs-clock-device-summary.json`。分项早期记录及原子筛选0项日志继续保留，旧时区产物独立保存在`target/logs-preclock-artifacts/`；不沿用6b319f9统计流产物hash或旧绿色。配置重载、内部DNS/资源连接展示及完整Nikki/LAN/IPv6生产接管仍未完成；不连接真实节点，不以主机测试代替OpenWrt验收，历史TCP/UDP/VMess/Reality未归因失败继续保留。


## 2026-11-13：配置重载的运行代与共享连接基础

**完整公开重载尚未实现，`PUT /configs`继续501。** 本批引入core RuntimeGenerations/RuntimeGeneration，复用Arc/Mutex/Weak和既有认证crate，编译快照、认证及General/runtime/log小型视图成组发布，不保留整份原始Config、不新增第三方依赖或任务。候选编译纯粹，app仍负责必需资源初始化；expected过期、容量不足、不同进程注册表或旧对象重新发布均拒绝，现役代和旧连接不变。共享ConnectionRegistry保留UUID、应用字节累计、RSS缓存和关闭通知，默认独立Snapshot构造语义不变。

普通TCP入口已在协议首字节后捕获认证、SOCKS握手后取得选路代并持有至relay/DROP/半关闭结束。最多四个仍持有Snapshot或Authenticator的退休代，单独克隆内部Arc也计入；释放引用后下次提交回收弱记录。ever_published仅在初始/成功发布置位，禁止A→B→A重新发布旧对象后误接收stale候选。容量不等于RSS上界，也不代替退休后台资源的关闭。

- 最终`./build.sh check`的fmt、Clippy `-D warnings`及workspace **1636项Rust通过**，0失败/忽略，含core新增13项与app新增4项。17项覆盖真实TCP跨代连接可见/取消、累计量、规则/组选择独立、编译失败不改现役状态、认证/路由成组发布、旧pin存活、容量及独立组件Arc、ABA、并发读者/发布者、旧隧道双向/半关闭、新REJECT、首字节前换认证及握手跨发布后选路。既有Python396项设施源码未改，未为Rust变化重复执行；不把临时Go-only脚本称为新Python设施回归。
- workspace Release、ARM64 musl主程序及六包Linux库harness构建通过；534份源码/manifest/工具输入在验证期间逐文件核对未变。主机 **11,766,704B**，SHA256 `cee9368e93955b497b85ca135133a1852748b3a5cdd0258930bfb247153d3e14`；ARM64 musl **11,775,840B（约11.23MiB）**，SHA256 `b42c8b1566d35dcbb20f319936635ca2e924101ef42e6b46fcc0d2f736ddaef6`，ELF64/AArch64、无INTERP/NEEDED。
- 十包config/dns/rule-provider/transport/routing/outbound/core/api/app/log的ASan、TSan各 **1104项通过**，nightly重建std、RUSTFLAGS/RUSTDOCFLAGS匹配，无新增忽略或豁免。仍不宣称第三方C/汇编全插桩、全workspace或设备sanitizer覆盖。
- 新Release的既有功能Go/Rust回归 **513项严格检查、19项Rust策略检查通过**：日志18、周期流16、TCP连接20、UDP连接16、普通TCP176、HTTP30、controller176、UDP61。它们验证现有已实现功能不回归，不是Rust公开reload互通。
- 固定Go另有 **5组Go-only重载合同观察通过**：旧SOCKS隧道/半关闭、新规则拒绝、通过新控制视图关闭旧tracker并保留累计、首字节前已connect后换认证、greeting完成后换规则再CONNECT，以及force=false保留实际mixed监听（部分断言归入同组）。每个功能动作只执行一次，使用native post-up ready；Go无accept ACK，连接后100ms quiet不证明服务端已经accept，明确保留此边界。该脚本与输出均为临时证据，不声称Rust已经通过这五组公开接口对照。
- miwifi私有namespace **43项库测试、9项CLI检查通过**，库测试包括全部17项新增及TCP/UDP连接API、controller平台、日志流/本地时钟回归；CLI校验合成配置、connections GET/DELETE、两种日志及非法级别/未授权，并验证PUT configs为501。两种日志各单次触发三条debug/debug/info、文件silent仍0B，structured时间与独立设备date一致。私有资源清理完成，生产PID13785、可执行文件及宿主网络前后不变；没有切换Nikki、修改UCI/宿主防火墙路由、读取真实订阅或连接真实节点。

审查发现的两个基础漏洞先加入成组红测：仅Weak<Generation>追踪退休代可被独立Snapshot/Auth Arc绕过，以及允许退休对象重用会形成ABA；首次9项中7通过/2失败，随后分别改为追踪实际组件Weak及单次发布位，最终完整门禁通过。保留`target/reload-generation-retention-red.log`，不放宽断言或跳过失败用例；首次定向`generation`筛选命中20项（含既有同名用例）通过，不能把20都算作新增。

最终汇总`target/reload-generation-acceptance.json`，独立产物`target/accepted-runtime-generations-b42c8b1566d3/`。原始证据包括`target/reload-generation-{first,check-final,release,cross,asan,tsan,device-acceptance}.log`、`target/reload-generation-{frozen-inputs,artifacts,regressions-summary,device-summary}.json`及各互通JSONL/stderr；Go合同在`target/reload-go-generation-oracle{.py,-first.jsonl,-first.stderr}`，未把target或真实配置纳入提交。

后续仍需完整app重载协调器：当前HTTP会话与UDP ASSOCIATE仍固定原快照，DNS/TUN/provider/API、自动组及持久化任务仍属于启动资源，TERM也只回收启动resolver；测试手工清理候选不是生产生命周期接线。应完成候选资源预检与隔离、force监听复用/更换且保留已accept流、DNS/Fake-IP继承、全局预算/统计、持久化代际隔离、并发/取消/TERM及退休资源排空，再开放PUT并进行完整Go/OpenWrt验收。Go HTTP旧认证/上游池、来源UDP NAT和Fake-IP克隆的具体差异不能被“所有请求固定整代”替代。内部DNS/资源连接展示、完整Nikki/LAN/IPv6接管及负载长稳仍未完成；历史未归因失败继续保留。

## 2026-11-13：重载候选的缓存写入隔离

本批完成候选资源准备的持久化边界，**公开`PUT /configs`仍501**。common新增ResourceEpoch，复用Arc/Weak、原子位及独立Mutex；候选与现役共享写入栅栏，未发布/退休权限在执行写闭包前拒绝。Core采用短锁预检、释放锁等待IO栅栏、短锁二次校验发布；pin不等待文件IO，提交失败不消费候选。app未来必须由受监督blocking worker执行可能等待IO的提交，不能阻塞Tokio连接handler。

选择候选初始化只读恢复，将新增默认选择标dirty，实际替换在权限内复核；Fake-IP候选自动延后持久化，初始/周期/最终flush均受权限保护，拒绝不清dirty。规则资源候选下载进入0700私有暂存目录，catalog仅更新候选内存；复用已有nix的mkdtemp，无新增crate。取消等待后blocking工作继续持有Arc暂存所有者，最后释放时清理。正常规则缓存替换与catalog提交在同一权限内，避免退休代迟到写入。

- 最终`./build.sh check`的fmt、严格Clippy及workspace **1664项Rust通过**，53个suite、0失败/忽略。本批新增28项：common5、Core发布3、选择5、DNS8、provider7。覆盖未发布/退休拒绝、失败可重试、慢IO不阻塞pin、真实Fake-IP桥接、候选只读/延后flush、下载暂存/取消/损坏拒绝。Python工具源码未变，396项沿用既有记录，本批未重跑。
- workspace Release、ARM64 musl主程序及八包Linux库harness构建通过。538份源码/manifest/工具输入在验证后逐文件SHA核对未变。主机 **11,800,368B**，SHA256 `d3e61278bdb5d6f32c6713e355b6bb9b51b7b0b8fdf1c3be9066ada678685dd9`；ARM64 musl **11,806,680B（约11.26MiB）**，SHA256 `8b3b664d25d27c51defcf5a1049b3d118805d11e80481dd213d26e0a1dd1ad10`，ELF64/AArch64、无INTERP/NEEDED。
- common/config/dns/rule-provider/transport/routing/outbound/core/api/app/log十一包 **ASan1145项通过**，退出0；最终完整 **TSan1145项通过**，退出0，无诊断。nightly重建std，RUSTFLAGS/RUSTDOCFLAGS一致，不新增suppression、不降低并发、不跳用例。首轮TSan另有告警，详见下段；不宣称第三方C/汇编全插桩、全workspace或设备sanitizer覆盖。
- 新Release的既有功能Go/Rust回归 **513项严格检查、19项Rust策略检查通过**，八工具均退出0；日志18、周期流16、TCP连接20、UDP连接16、普通TCP176、HTTP30、controller176、UDP61。它们验证已实现功能不回归，不是公开reload互通，也不是本批新内部权限的Go对照。
- miwifi私有namespace **67项库测试、9项CLI检查通过**，覆盖全部28项新增、旧运行代/连接API、日志流/本地时钟；CLI明确检查PUT configs为501。两种日志各单次触发debug/debug/info、文件silent仍0B。私有资源清理完成，生产PID13785及`/usr/libexec/mihomo-rust-8d6cb156f312`、宿主网络前后不变；没有切换Nikki、修改UCI/宿主防火墙路由、读取真实订阅或连接真实节点。

首轮门禁app为228通过/3失败，均为新增provider夹具：有效缓存优先使预期下载/取消未发生；带空格域名并非既有DomainSet语义的非法源；unsafe路径已在Core编译阶段被正确拒绝，helper却提前unwrap。修正只改测试：保留合法现役cache，以缺失的候选路径触发网络；非法下载用确定无效UTF-8；在真实Core边界断言非法路径；取消连接接受EOF或ConnectionReset。未放宽超时、改变缓存优先语义或跳过失败用例，定向provider7、generation12及后续完整门禁通过。原始失败保存在`target/reload-epoch-check-first.log`。

首轮TSan app的231项断言全部通过，但报告1项`nix::Errno::last_raw/openat`与已结束线程`std::set_errno/ReadDir::next`在同一errno地址上的冲突，进程SIGABRT、Cargo退出101；其余十包当时未运行。独立安全Rust最小程序不含项目依赖，只共享只读Arc目录/File及Relaxed完成计数，在2048个独立短命线程中执行std目录读取和nix缺失文件openat，也出现2项同类errno告警并退出134。只读复核未发现共享可变非原子数据或UB；当前Darwin ARM64 TSan runtime的TlsSize返回0、TLS begin/end相同，证据支持线程局部errno地址复用的外部sanitizer生命周期限制。原始项目报告和最小复现完整保留，不把首轮记作通过。随后使用`--no-fail-fast`执行完整十一包，默认测试并发及相同插桩参数，1145项全部通过、退出0；一次绿色也不证明项目不存在其他竞争。

最终汇总`target/reload-epoch-acceptance.json`，独立产物及原始证据保存在`target/accepted-reload-epoch-8b3b664d25d2/`。其中包含首轮失败、ASan、首轮/最终TSan、errno独立小项目及日志、冻结输入、Release/ELF、设备结果和全部互通JSONL/stderr；未将target、真实配置或凭据纳入提交。

仍需完整app协调器：provider的activate_staged是逐文件验证/写入，中途失败不回滚已保存文件或已内部发布的代；候选选择只读成功不证明最终路径可写；Fake-IP目前只恢复已保存缓存，未继承现役未落盘映射。完整多文件激活事务/回滚、活跃状态继承、所有后台owner及blocking任务的取消/排空、HTTP/UDP/DNS/TUN/API切换仍待实现。只有这些接线及Go/OpenWrt验收完成后才能开放公开重载，不能用本批缓存隔离绿色替代。

## 2026-11-13：运行代后台所有权与活跃 Fake-IP 继承

本批把启动路径的GeoIP、DNS、TLS、resolver、provider、健康检查及持久化准备统一到GenerationResources，真实ProxyServer复用该路径。后台有独立JoinSet/stop；单独停止后台不关闭旧流使用的resolver，整体退出同时通知入口与后台、排空入口/流，再最终保存和关闭。finish保留首个错误并继续其他清理，退休代跳过最终写入、按预期消费退休写权限拒绝的Interrupted，其他IO错误/panic仍传播。**这不是完整重载协调器，公开`PUT /configs`继续501。**

候选DNS显式注入现役Arc<FakeIpPool>，同规范化CIDR共享有界LRU、双向索引和游标，包含未落盘及准备后的迟到分配；各代过滤、TTL、client/resolver独立。关闭旧DNS不关闭共享池；mode/范围不兼容及关闭DNS时拒绝该继承路径。Core只允许同连接注册表、同写入栅栏的未发布候选从当前前驱继承，OnceLock竞争后核对实际pool身份；已初始化独立池、异栅栏、非当前前驱均拒绝。

- 最终`./build.sh check`的fmt、Clippy `-D warnings`及workspace **1687项Rust通过**，53个suite、0失败/忽略。新增23项：DNS7、Core桥接6、app owner10；另在既有common测试中验证同栅栏与未发布/退休区别。覆盖未落盘/迟到/并发分配、过滤/TTL变化、规范化CIDR、非法前驱/候选、OnceLock已有独立池、失败清理、后台停止保留隧道半关闭、最终保存/首错、跨代关闭隔离及provider激活。Python工具源码未变，396项沿用既有记录，本批未重跑。
- workspace Release、ARM64 musl主程序及八包Linux库harness构建通过，542份冻结输入与两个主程序的SHA在验证后逐文件核对。主机 **11,817,072B**，SHA256 `22863a16e70176f09c8d214ea9d5319ff265152f95fa196a7473b83adeb1ebe6`；ARM64 musl **11,824,904B（约11.28MiB）**，SHA256 `620ee177474d66f0a260d0b902103c637c078e4086c847e80125a356b66046fd`，ELF64/AArch64、无INTERP/NEEDED。
- common/config/dns/rule-provider/transport/routing/outbound/core/api/app/log十一包 **ASan1168项通过**、命令退出0，无诊断。TSan使用`--no-fail-fast`完成相同十一包 **1168项断言、0失败/忽略/筛选**，但app报告1项errno告警并中止，最终命令退出101，**不能记作TSan全绿**。告警仅为新blocking线程T111的nix Errno::last_raw/openat/provider读取与已结束T107的std::set_errno/ReadDir/remove_dir_all在同一errno地址冲突；与前批无项目代码独立复现及当前Darwin ARM64空TLS跟踪区间一致，归类外部sanitizer生命周期限制并保留报告。其余十包退出正常，无其他类型诊断；未新增suppression、降低并发、跳用例或盲重跑取绿。nightly重建std，RUSTFLAGS/RUSTDOCFLAGS匹配；不宣称全workspace、第三方C/汇编全插桩或设备sanitizer覆盖。
- 新Release既有功能Go/Rust回归 **513项严格检查及19项Rust策略通过**，八工具均退出0；日志18、周期流16、TCP连接20、UDP连接16、普通TCP176、HTTP30、controller176、UDP61。验证现有行为不回归，不是Rust公开reload或本批新内部owner的Go互通。
- miwifi私有namespace **90项库测试、9项CLI检查通过**，覆盖全部23项新增及既有epoch/运行代/连接/日志回归。CLI验证合成配置、connections GET/DELETE、非法日志级别400/未授权401、两种日志流及PUT configs为501；普通/structured各单次触发三条debug/debug/info，文件silent为0B，structured发送时间与设备独立date一致。私有资源清理完成，生产PID13785及`/usr/libexec/mihomo-rust-8d6cb156f312`、宿主网络前后不变；没有切换Nikki、修改UCI/宿主防火墙路由、读取真实订阅或连接真实节点。

首次完整门禁1686项通过后，独立审查发现候选provider虽已准备但后台start未执行activate_staged，会立即NotConnected。补充的完整候选owner测试先明确失败（exit101），再将start改为权限检查、异步激活、二次权限检查后创建后台任务；新用例迭代file/inline/http，HTTP验证准备不写现役cache、启动后正确落盘并清理暂存，后续完整1687项通过。没有放宽断言、跳过测试或把首次绿色当成未覆盖行为的证明。继承审查还补齐同registry异写栅栏与同栅栏非当前前驱的拒绝，避免从独立候选空池丢失现役映射。

最终汇总`target/reload-owner-acceptance.json`，独立产物及原始证据保存在`target/accepted-reload-owner-620ee177474d/`；包括首次1686项记录、provider新用例红测、最终门禁、ASan/TSan、Release/ELF、冻结输入、互通JSONL及设备结果。前批独立errno小项目与失败日志一并保留，明确它是沿用的诊断证据，本批未重新运行该复现。构建产物、真实配置与凭据均未纳入提交。

仍需受监督的完整协调器：丢弃prepare/start/serve/finish future不能保证异步排空；取消必须保留并等待后台及blocking句柄。provider激活仍逐文件且发生在内部Core发布后，失败不保证回滚文件/运行代；候选选择仍需活跃未落盘状态继承及最终可写性预检。监听复用/变更、HTTP/UDP/DNS/TUN/API/日志切换、资源预算与退休旧流的完整生命周期、Go公开重载及OpenWrt生产验收尚未完成。本批未切换生产服务，也不把上述内部测试写成公开热重载支持。

## 2026-11-13：启动准备的合作取消与阻塞工作回收

ProxyServer新增bind_in_dir_with_shutdown：停止信号到达时发送watch取消，再继续等待原binding及清理，不通过select丢弃准备。只有私有Cancelled标记映射None；真实IO Interrupted、其他初始化错误及worker panic保留失败。main在初始化前固定同一INT/TERM future，成功后借给serve，启动取消正常退出0、不初始化日志。原bind无取消入口仍保留，false sender持有到准备结束。

GeoIP/DNS/TLS/resolver/选择恢复、provider路径/TLS/staging、健康信任及最终selected初始化均经明确await的blocking工作，阶段边界检查true/closed取消，false通知不取消。初始HTTP fetch取消关闭连接，不能被HTTP cache/payload降级吞掉；publish/preflight等待已开始工作，完成错误优先于取消。绑定/UI/TUN阶段前后及最后一次await后复查停止，返回前释放已绑定资源并关闭resolver。完整reload supervisor、任意drop future的异步回收及提交事务仍未接线，**PUT /configs继续501**。

- 首轮`./build.sh check`的fmt、Clippy `-D warnings`及workspace **1706项Rust通过**，53个suite、0失败/忽略。新增19项：marker/wait2、provider5、owner7、公开bind4、真实进程1（分别发INT和TERM）。覆盖预取消无副作用、sender关闭、false通知、HTTP头/体取消、payload不吞取消、候选保留现役状态、阻塞工作等待、真实IO错误及panic、信号future复用及正常退出。之后只改两份Python验证工具文件，Rust/manifest及主程序SHA保持未变，未重复编译Rust来代替工具诊断。
- Python设施 **404项通过**，使用`-Werror`，含流量工具新增8项。最初八组Go/Rust回归有512通过/1失败，后纠正工具合同并复验完整streaming工具16项，连同其余七组最终 **513项严格检查、19项Rust策略通过**。未改超时或自动重试，原失败单列如下。
- workspace Release、ARM64 musl主程序及八包Linux库harness构建通过；546份冻结输入保存工具修正前后两个版本，仅streaming工具及其测试变更，生产Rust/manifest逐文件一致。主机 **11,883,664B**，SHA256 `815279bb304d17410d92f9a395b189ffff6cf4060479067458569c1cb513ad6d`；ARM64 musl **11,886,624B（约11.34MiB）**，SHA256 `a48d47e5e15f3311caa852d999ed5dc970a4381eb87eb2ecd421b8d25955296e`，ELF64/AArch64、无INTERP/NEEDED。
- 十一包library **ASan1186项通过**、退出0，无诊断；完整TSan使用`--no-fail-fast`运行，**1185通过、1失败、2项errno/TLS报告、退出101**，不能记作TSan全绿。失败是既有owner最终保存测试在DNS准备时得到cannot read Fake-IP cache，发生于首个std::errno报告处；没有放过缓存错误或更改产品降级。nightly重建std，RUSTFLAGS/RUSTDOCFLAGS匹配，无新增suppression、降低并发或盲重跑取绿；范围不是全workspace、第三方C/汇编全插桩或设备sanitizer。
- miwifi私有namespace分阶段 **108项唯一库测试、11项CLI检查通过**。库补验17组覆盖全部18项新增library；CLI单独复验既有9项及两项真实进程取消：观测HTTP GET后向已验证namespace/exe/argv/start-time的核心发TERM/INT，均退出0、下载socket EOF、stdout/stderr空，未初始化日志或写下载cache。两种日志流、本地时钟及PUT configs=501仍通过。各轮私有资源清理完成，生产PID13785及`/usr/libexec/mihomo-rust-8d6cb156f312`、宿主网络前后不变；未切换Nikki、修改UCI/宿主防火墙路由、读取真实订阅或连接真实节点。

流量回归原失败为Rust HTTP/WS同序号帧不相等。源码核对固定Go和Rust均为独立发送ticker加全局采样ticker，不提供同序号帧同窗保证；工具还不能假设一份TCP/UDP载荷必在同一窗、双向必同窗或同窗只能读一次。修正wire验收为分别检查四帧完整schema/无符号整数、总量精确16、速率不超过实际总量、每向见到正流量并最终归零，保留UDP只发送一次；单全局窗口及读取不consume由已有paused-time单测严格验证。新增8项验证工具测试覆盖错位、分窗、异向、重复快照及各种无效样本，不为通过修改产品ticker。原错误未记录实际样本；Go、新Rust、旧accepted Rust各一次诊断均通过，因此**仍不能精确归因原事件**，不以新绿色覆盖旧失败。

TSan首报在File::open失败后、实际读取errno前插入__tsan_read4；两份报告均涉及已结束线程的errno地址复用。新增独立纯std小项目（无依赖/unsafe、2048个短命线程、目录只读、结果用原子收集）实际输出wrong_not_found=1、first_raw_errno=25（ENOTTY），伴随3份errno/TLS报告并退出134，直接复现缺失文件被误分类。该证据强力支持项目同类失败的工具链污染解释；项目read_error包装已丢失raw errno，不能宣称项目实测也是25。主TSan的1项断言失败及全部报告仍保留，不把单次重跑绿色当作解决。

设备首轮在未改动的API日志套件中12通过/1失败，失败是结束后重绑端口AddrInUse，尚无精确归因；同一harness和2线程补验13项通过，未改测试断言/产品/并发。补验库108项通过后，新增CLI验收的/proc task children查询失败，调整临时设施为namespace/exe/argv身份发现，再单独完成11项CLI；未将该设施失败当成产品失败或删除原始记录。两次失败轮次均清理完私有资源，primary_failure_preserved=true。

最终汇总`target/reload-cancel-acceptance.json`，独立产物及原始证据保存在`target/accepted-reload-cancel-a48d47e5e15f/`。包括原始门禁、Python、首轮/修正后流量对照、三版本单次诊断、ASan/TSan、纯std errno复现、Release/ELF、两份冻结输入及三轮设备记录；临时设施源码与构建命令保留，target/真实配置/凭据未纳入提交。

本批只保证明确保留并等待的合作取消路径。丢弃prepare/start/serve/finish future仍不保证异步排空，完整协调器必须监督并保留句柄；慢文件系统不承诺硬停止期限。UI准备内部既有timeout会丢弃Tokio FS future，不纳入本批“全部UI工作已join”的保证。活跃选择继承、文件激活事务/回滚、所有监听/HTTP/UDP/DNS/TUN/API/日志切换及公开Go/OpenWrt重载验收仍待完成。

## 2026-11-13：内部运行代缓存事务与活跃选择交接

候选准备现在继承现役尚未落盘的手动选择供 provider 下载使用，提交时再次同步最后一次选择。新图按组名和直接成员名恢复，成员消失时使用新图默认值并保留期望名称，显式 PUT 可以替换该历史名称。覆盖存储开关矩阵、嵌套组、未初始化持久化的连续提交；交接期间 PUT 快速返回409，失败后旧选择重新可改。

内部 owner 的提交路径在同一个资源写栅栏内激活最多64份 provider 缓存和最终 selected-cache，然后发布 Core 快照。后续替换失败会逆序恢复旧 inode、内容、权限与 mtime，并移除原先不存在的目标及新建空目录；恢复失败保留私有 journal/backup，阻断后续持久写入和发布。活跃 provider 的读取、解码及 catalog 发布也被同一栅栏覆盖。文件不是在文件系统层面同时原子可见，未实现跨进程提交或崩溃后自动恢复。

- 集中 `./build.sh check` 最终退出0：fmt、Clippy `-D warnings`、**1735项 Rust**通过，53个 suite，0失败/忽略；比上一批增加29项测试。包括两个本地HTTP provider与最终选择提交，三个替换位置逐一失败、rollback失败阻断、旧catalog pin隔离、过期候选和配置根软链接。初轮因生产构建丢弃测试用索引触发 `unused_enumerate_index`，门禁退出101、尚未运行测试；移除冗余枚举并使用已完成替换数作注入位置后，完整门禁通过。没有修改断言、跳过测试或扩大豁免。
- 主机 workspace Release 和 ARM64 musl 主程序均构建通过。主机 **12,482,928B**，SHA256 `26923fe3c17f6594f0b03c78ced37926aee3c33d92bdb8feb25e3fd155369e8d`；musl **12,494,816B（约11.92MiB）**，SHA256 `dacf737952ac40a157640c6da7798c3545d566a51d6232dfdf68cb922ea204b7`，ELF64/AArch64，无 INTERP/NEEDED。496份最终Rust/manifest/build输入在门禁、Release、互通及sanitizer后逐文件一致。
- 仅相关 `mihomo-common`、`mihomo-core`、`mihomo` 三包 library 的 **ASan/TSan各540项通过**，两轮退出0，0失败/忽略，本次无对应sanitizer诊断。nightly重建std，RUSTFLAGS/RUSTDOCFLAGS一致；TSan使用 `--no-fail-fast`，未新增suppression、降低并发或失败重试。范围不是全workspace、第三方C/汇编全插桩或设备sanitizer；此前十一包TSan的errno告警和失败记录仍保留，不能据本次较小范围通过宣称已修复。
- 固定Go基线仍为 Go1.27.3、revision `ac017cdd246ce8bd547653d927e7bf77d7ee73d5`、modified=false。新Release本地合成回归 **444项严格检查、19项策略检查通过**，四个工具全部退出0：TCP176、controller176、provider TCP68（34组两端共同用例）、provider UDP24（12组两端共同用例）。选择重启持久化、禁用存储不读写、失效成员回退均通过；UDP旧association在资源更新后的Go缓存行为和Rust逐包新选路按既定策略分列。本批没有改工具或自动重试功能请求，不把这些既有功能回归算作新公开重载互通。

默认 Core 单文件提交还补齐了 rename 后目录同步失败的分类：此时磁盘已改变，返回 `RecoveryRequired` 并保留旧运行代、阻断后续写入；rename 前失败仍可修复后重试。同步错误未被吞掉，错误文本不含资源路径或凭据。新 owner 多文件路径使用完整回滚，清理已提交备份失败仅报告待清理，不反悔已发布配置。

公开 `PUT /configs` 仍为501，受监督的完整重载协调器、取消后排空、监听/HTTP/UDP/DNS/TUN/API/日志切换及实际Go公开重载互通仍待实现。本批未做OpenWrt设备功能验收、切换Nikki、修改UCI或防火墙、读取真实订阅或连接真实代理节点。部署脚本断网修复另行提交为 `2d92c72`；其本地超时/重连模拟不等于设备切换验收。

验收汇总为 `target/reload-activation-acceptance.json`，独立产物和原始日志归档于 `target/accepted-reload-activation-dacf737952ac/`；首轮Clippy失败、最终门禁、四份互通日志、sanitizer及输入清单均保留。构建产物、真实配置和凭据不纳入提交。

## 2026-11-13：已绑定入口的运行代读取与请求Lease

解除长期listener对启动snapshot的硬绑定：普通DNS UDP每条查询、TCP同一连接的每帧查询各自取得当前Lease；TUN DNS复用相同实现，TUN数据TCP及透明/TUN UDP的新flow取得当前snapshot，旧flow继续使用原代。DNS Lease同时持snapshot和raw DNS runtime，保护Weak dialer和退休判定。controller按HTTP请求固定一次运行代，重用静态路由表、TLS、统计与输出预算；health缓存固定最多5代且仅Weak身份，活动统计流不固定旧代。API secret/CORS/UI按绑定时设置保持，对齐参考Go HTTP PUT不重建ExternalController的合同。

- `./build.sh check`最终退出0，fmt、Clippy `-D warnings`与workspace **1756项Rust通过**，53个suite，0失败/忽略。新增21项：DNS source7、API运行代7、app source/UDP/TUN/真实listener7。覆盖在途旧query完成、同TCP下一帧用新代、回复背压/timeout/取消释放Lease及额度、!Sync Lease可用、动态API视图/选择/health/provider更新、活动traffic流释放旧snapshot、新UDP/TUN流改路由和旧流半关闭。真实ProxyServer构造/serve路径验证DNS及API在内部提交后读取新代。首轮编译因测试夹具使用旧Hickory Record.data()接口退出101，未运行测试；改为当前data字段后完整门禁通过，无放宽断言或跳过用例。
- 主机workspace Release及ARM64 musl主程序构建退出0。主机 **12,466,624B**，SHA256 `3b6541ff286df92d436ff5951543cc9bd995be53f7e9b4a341bf3fc8e57a7bf9`；musl **12,486,984B（约11.91MiB）**，SHA256 `fe232498e5f1de4b89baa6be83445eada9109065f76cc60471e52fc430947b0e`，ELF64/AArch64，无INTERP/NEEDED。501份最终Rust/manifest/build输入在门禁、Release、sanitizer及互通后逐文件一致。
- 相关`mihomo-dns`、`mihomo-api`、`mihomo`三包library的 **ASan511项通过**，退出0、无诊断。TSan使用`--no-fail-fast`，**510通过、1失败、1份errno/TLS报告，退出101**；其中本批新增21项均通过，不能据此把整个TSan记为全绿。nightly重建std，RUSTFLAGS/RUSTDOCFLAGS匹配，无新增suppression、降低并发、跳测试或失败重试；范围不包括全workspace、第三方C/汇编全插桩或设备sanitizer。
- 固定Go1.27.3基线（revision `ac017cdd246ce8bd547653d927e7bf77d7ee73d5`，modified=false）对新Release的九工具本地合成回归 **703项严格检查、19项Rust策略通过**：TCP176、HTTP30、TCP connection20、controller176、streaming16、log18、DNS190、UDP61、UDP connection16。各工具首轮退出0，无修改设施或功能重试。选择持久化、日志和周期流、connections关闭及`PUT /configs`=501仍通过。这是既有公开功能回归，不是新公开reload的Go互通。

TSan唯一断言失败是既有`cancelled_candidate_discards_staging_and_does_not_close_or_write_current_resources`在初次DNS资源准备中得到`cannot read Fake-IP cache`。报告同时显示blocking线程T24的std::errno/File::open/FakeIpPool::load读取与已经结束的T8线程std::set_errno/ReadDir/remove_dir_all写入同一地址冲突。该指纹与此前无依赖纯std小项目已独立复现的Darwin errno污染一致，支持外部sanitizer生命周期问题的解释；本批没有重新运行那个复现，项目包装仍未保留raw errno，不能断言本事件实际也是ENOTTY/25。保留全部栈和非零退出，不通过容忍坏缓存或重跑绿色关闭历史问题。

本轮UDP 24000B超大报文受宿主`EMSGSIZE`限制，工具明确记录`oversize_exercised=false`；两端8192B基线通过，不能将受限路径计为超大报文验收。Go日志无订阅确认，trigger前quiet等待仍仅为观察；旧HTTP/UDP策略差异及DNS缓存观察分别记录，不计入严格断言。

本批未进行OpenWrt设备功能验收、生产Nikki切换、UCI/防火墙修改或真实订阅/节点访问。仅完成入口的代读取和Lease，尚未实现完整请求监督、提交取消、旧后台退休及resolver最终排空；端口/地址/TUN栈/预算/日志切换也未接线。公开PUT仍501。Go合同核查另确认payload优先于path、force仅严格字符串true、传统监听force=false时保留、HTTP PUT不重建controller；这些是后续协调器的参考合同，不能写成Rust已支持。

验收汇总`target/reload-readers-acceptance.json`及独立产物/原始日志归档`target/accepted-reload-readers-fe232498e5f1/`保留首轮编译失败、最终门禁、九份互通、ASan/失败TSan、输入清单与两个产物。构建产物、真实配置和凭据不纳入提交。

## 2026-11-13：受监督的固定监听资源重载与原生 SIGHUP

`ProxyServer::reload_handle` 提供非阻塞单飞准入，返回 receipt；丢弃 receipt 不取消已接受工作。服务拥有完整准备、提交和退休任务，文件入口仅重读绑定时的绝对运行目录 `config.yaml`。Unix main 在绑定前注册 SIGHUP，运行中提交重读请求，结果以固定、脱敏的错误原因写入滚动日志；重复信号返回 Busy，不覆盖正在执行的请求。

本批允许规则、认证、节点、组、provider、模式、profile 和兼容 DNS 上游/策略变化。controller（含 secret/UI/CORS）、传统监听有效配置、活动 TUN 及其派生地址/DNS hijack、并发容量和有效日志设置变化返回 RequiresRestart。传统端口 None/0 视为禁用，DNS 比较实际启用的监听地址；非活动 TUN 差异不影响固定资源。**公开 `PUT /configs` 仍为501，未实现 Go 全量重载、force 语义或监听/TUN/日志/预算重绑。** 这些明确拒绝不等于最终迁移目标已完成。

准备失败及可恢复提交失败保留旧代和旧后台。共享 CAS gate 将停机与提交准入串行化；已经获准的提交会被等待并接管，进程已停止时不启动新后台。新 owner 先接管再停止旧后台；退休 owner 最多4份，以100ms定时检查和请求前检查回收，使用 `Arc::try_unwrap` 避免 Weak 升级竞态，旧业务 pin 存在时保留 resolver。显式停机关闭准入、取消准备并等待阻塞工作/已准入提交，随后排空监听和连接，最后关闭各代 resolver。未知激活 worker panic 作为致命 Unavailable；若发布已完成但未返回 owner，退出仍在流排空后关闭实际当前快照。恢复失败保留 journal/backup，不当作普通可重试错误。任意 abort/drop serve future 仍不承诺异步排空，慢文件系统不承诺硬退出期限。

- 集中 `./build.sh check` 完成 fmt、Clippy `-D warnings` 和 **1790项 Rust**，54个 suite、0失败/忽略，较前批新增34项。其中退休/回收8项、固定资源政策10项、监督器13项、真实进程3项。覆盖 dropped receipt、慢 HTTP 取消无迟到写入、共享 gate 无需等待 supervisor poll、停机期间已准入提交、Weak 升级竞态、容量恢复、异常激活/孤立发布清理及固定运行目录。最终 exec 观察句柄在取回退出码前已过期；最终日志到最后一个 doctest 全部通过，且系统已无对应 Cargo/build 进程，未为获取退出码重跑。汇总保留该观察限制，不伪造进程退出码。
- 首轮门禁编译失败包括 loader 参数借用及使用私有 Tokio TryAcquireError 方法；修正后另一轮 library 308项通过，新增进程测试两项因 Darwin accepted socket 继承 nonblocking 而失败。仅将夹具 accept 返回流显式设回 blocking，保留原超时和断言，定向2项通过后再增加故障清理用例，最终完整门禁通过。原始日志分别保留，不以最终绿色抹除失败。
- 全部 Python 设施 **415项通过**（`-Werror`），含新 SIGHUP 工具11项。验证 API marker 不能独立充当重载完成确认、新凭据健康 nonce 的单独 readiness、重试预算、协议与资源边界；产品功能请求没有自动重试。
- 主机 workspace Release 和 ARM64 musl 主程序构建均退出0。主机 **12,583,264B**，SHA256 `b244af7874459a3ae443e7dca92e615fc04667ce2d687c1609e2f07024d0e6e1`；musl **12,607,456B（约12.02MiB）**，SHA256 `b1b3d13a2bb25feacde04ee25d5becf5889ccc42fd17cb34b0b48538810daef9`，ELF64/AArch64，无 INTERP/NEEDED。506份 Rust/manifest/build 输入在完整门禁后至最终验证逐文件不变，另外冻结57份 Python 工具输入。
- 本批仅 app `mihomo` library 的 **ASan/TSan各311项通过**，两轮真实退出0、无诊断，TSan使用 `--no-fail-fast`。nightly重建 std，RUSTFLAGS/RUSTDOCFLAGS匹配，未新增 suppression、降低并发或盲目重试。范围不是全workspace、第三方C/汇编全插桩或设备 sanitizer；较小范围本轮通过不证明此前 Darwin errno/TLS 问题已修复，原失败及纯 std 复现继续保留。
- 新原生 SIGHUP Go/Rust 对照单次退出0：**4组共同合同，两端合计8项严格检查通过，1项Rust策略通过**。覆盖初始认证 DIRECT 隧道、新认证/REJECT 及旧流继续传输、再次 HUP 后 DIRECT/第三组认证/旧流半关闭尾数据/PID不变、坏 YAML 拒绝后最后有效配置继续生效；Rust 单列端口变更 RequiresRestart 且旧监听保留。使用固定 Go1.27.3、revision `ac017cdd246ce8bd547653d927e7bf77d7ee73d5`、modified=false。Go先重建hub路由再Apply，因此工具在新API marker之后，还要求新凭据经专用 DIRECT health origin 的精确 nonce；9项 readiness 明确不计严格通过，真正功能请求各一次。这不是 HTTP PUT 或重绑互通证明。
- 新 Release 的九个既有功能工具首轮全部退出0，**703项严格检查、19项策略检查通过**：TCP176、HTTP30、TCP connection20、controller176、streaming16、log18、DNS190、UDP61、UDP connection16。产物前后完整SHA不变。15项观察与1项日志限制单列；UDP 24000B两端均因本机 EMSGSIZE 未执行，8192B基线通过，不能据此声称超大报文通过；Go日志仍无订阅确认。

汇总为 `target/reload-supervisor-acceptance.json`，独立主机/musl产物、输入及完整原始记录保存在 `target/accepted-reload-supervisor-b1b3d13a2bb2/`。本批未连接设备、切换生产Nikki、修改UCI/宿主防火墙、读取真实订阅或连接真实节点；没有新的OpenWrt功能验收。部署断网修复单独保留现有提交，不与本批Rust改动混合。

## 2026-11-13：HTTP 配置重载与常规 TCP 监听迁移

运行时 `PUT /configs` 及尾斜线入口现已通过中立 API trait 接入同一有界 supervisor。成功204等待资源提交、监听安装 ACK 和旧后台停止；请求断开或操作期限到达仅放弃观察，已接受任务继续执行。JSON接受object/null、未知字段、忽略大小写的字段名和最后一个非null字符串；非空payload优先，否则加载运行目录内的绝对path或固定默认config.yaml。请求不写回YAML、不改变默认文件或资源根。body保留64KiB上限及5秒读取期限，操作31秒、连接35秒；严格拒绝尾随JSON，与Go单次Decode不同。

HTTP始终保留现有controller地址、secret/CORS/UI；不复刻Go更新UI下载器的副作用。`force`仅第一同名query值严格为`true`时生效。其余值保留实际HTTP/SOCKS/mixed/redir/tproxy端口、allow-lan和bind-address，再编译候选，因此GET /configs不会展示未应用的监听。`force=true`允许普通HTTP/SOCKS/mixed迁移、关闭、再启用及同端口协议交换。新地址先预绑定，按有效地址复用现有socket；准备失败不发布Core或覆盖缓存。单manager持三个槽、公平选择accept及进程共享semaphore，更新不取消旧连接，停机abort/join全部handler。预绑定端口可在内核backlog接收TCP连接，但应用安装前不accept；Core发布与监听安装不是一个原子操作，204才确认两者均完成。

HTTP文件读取复用已有nix/openat的O_NOFOLLOW、O_NONBLOCK及普通文件/stamp检查，最多4MiB；显式路径须在固定运行目录内，拒绝越界、`..`、symlink和FIFO。没有外部SAFE_PATHS。当前DNS实际监听、TUN、并发容量、有效日志设置及透明入口完整重绑仍未实现；合法但需要这些变化的配置返回409，非Linux开启TUN在解析阶段返回400。透明入口活动时普通端口变化也拒绝，防止绕过静态自环guard。相同端口的重叠wildcard/具体地址迁移若无法预绑定，会保留现役服务并返回503，尚无关闭后重新绑定的回滚事务。**这不是全量Go重载或设备接管验收，SIGHUP仍使用上一批的固定绑定政策。**

- 集中 `./build.sh check` 最终真实退出0：fmt、Clippy `-D warnings`、**1824项Rust**通过，54个suite、0失败/忽略。新增34项：API11、真实app HTTP12、TCP manager10、已准入提交与manager先停止交错1。覆盖payload/path/default身份、实际监听视图、认证与选路切换、三个端口迁移/禁用/启用、同口Mixed→SOCKS、旧流半关闭、占用端口保留provider/cache、断开后单飞继续下载、路径/FIFO/4MiB边界、actor身份/过期安装/容量及错误脱敏。默认未安装回调的独立ApiServer仍501；真实运行时空body PUT按坏JSON返回400，旧HUP进程用例相应更新。
- 首轮门禁只在测试echo夹具的while-let风格被Clippy拦下；修正后第二轮331项app通过、3项新夹具失败。两个用例在Darwin误把Linux配置解析拒绝当作重载策略，改为按平台检查400/409并直接构造配置验证纯策略；慢provider候选的MATCH REJECT原本就禁止bootstrap下载，显式设置合成provider的proxy DIRECT后继续严格检查单飞、缓存和路由，未延长超时或重试功能。修正后HTTP12项定向通过，再完整门禁通过。并行审查另修复固定accept优先顺序导致的饥饿，以及正常停止期间已获准commit误把关闭manager的ACK当致命错误；后者有真实manager先停、activation hook后释放的严格用例。
- 最终 **431项Python设施**在`-Werror`下真实退出0，新增HTTP工具16项。首轮428项中既有TUN整数sleep监督器夹具1项报sleeping文件缺失；未修改该夹具、期限或产品，单次定向诊断通过，工具修正前全量428项及最终431项均通过。原失败没有现场stderr/调度证据，**仍未精确归因**；保留原始非零退出，不以新绿色证明根因已解决。
- workspace Release及ARM64 musl主程序真实退出0。主机 **12,699,968B**，SHA256 `51e149cedde91cd58adac6c20b5c4e2fa5a22f1f6efd68f6c907aef9ca749a91`；musl **12,718,112B（约12.13MiB）**，SHA256 `a164dc8efe0c0efc91f3d0416ea96a2bce9f78a8fce77e05fd5a76f4650febc3`，ELF64/AArch64，无INTERP/NEEDED。512份Rust/manifest/build输入在最终门禁后逐文件不变；199份vendor输入与前批冻结哈希一致，另冻结59份Python工具。
- 相关app/API两个library的 **ASan/TSan各471项通过**（334+137），两轮真实退出0、无sanitizer诊断。nightly重建std，RUSTFLAGS/RUSTDOCFLAGS匹配；TSan使用`--no-fail-fast`，未新增suppression、降低测试并发或失败重试。范围不是全workspace、C/汇编全插桩或设备sanitizer；此前Darwin errno/TLS失败及独立std复现仍单列，不据较小范围本轮通过宣称已修复。
- 新原生HTTP PUT Go/Rust工具首次真实退出0：**8组共同合同，两端合计16项严格检查通过；4项Rust策略通过**，功能无重试。共同覆盖payload优先/不写文件、absent/False/1保留监听但更新认证规则模式、force=true迁移三种TCP端口/旧隧道半关闭、同口SOCKS→Mixed并验证新SOCKS及HTTP CONNECT、一次性alternate path、{}回原默认文件、保持旧hub secret/CORS、坏YAML保留最后有效配置。两端同口旧隧道均保留，观察另列。Rust策略覆盖安全路径/文件上限、HTTP body上限、占用端口503事务保旧、合法DNS/log/runtime变化409及平台TUN拒绝。Go先重建Socks再Mixed，源码显示反向Mixed→Socks可能先遇到旧Mixed占用，因此共同组在运行前修正为可比方向；没有把Rust反向转换单测算作Go共同通过，也没有为取绿降低readiness。Go204本身不证明监听成功，工具仍用独立marker+新认证health nonce确认准备，真正功能请求各一次。
- 新Release的九个既有工具首轮 **703项严格、19项策略通过**；上一批原生SIGHUP回归 **8项严格、1项策略通过**。与新HTTP工具合计 **727项严格检查、24项策略**，所有11个工具真实退出0、无功能重试，产物及工具前后完整SHA不变。既有15项观察和日志1项限制不计严格；UDP 24000B仍受宿主EMSGSIZE限制，不能称超大报文路径通过。Go参考仍为Go1.27.3、revision `ac017cdd246ce8bd547653d927e7bf77d7ee73d5`、modified=false。

汇总 `target/reload-http-acceptance.json` 及独立产物/原始证据归档 `target/accepted-reload-http-a164dc8efe0c/` 保留全部门禁失败、夹具诊断、最终回归、sanitizer、ELF与冻结输入。本批未SSH、切换生产Nikki、修改UCI/防火墙、读取真实订阅或连接真实节点；尚无新的OpenWrt设备功能验收。构建产物、真实配置和凭据不纳入提交。

## 2026-11-13：独立 DNS 双协议监听动态重载及私有设备验收

HTTP配置重载现在可启用、迁移和关闭独立DNS UDP/TCP监听，不受force控制；SIGHUP及库handle也使用同一DNS资源计划，传统TCP的force政策不变。复用Tokio、标准Arc/Mutex及已有wire处理，无新增依赖。单manager共用原32请求、16 TCP会话预算及跨全部修订的48任务上限，TUN继续使用同一预算；候选先完整预绑定UDP/TCP，任一失败释放候选，Core、缓存及旧监听不变。同地址复用原socket并逐query取得新代；地址变更/关闭停止旧recv/accept，闲置和半帧TCP立即退休，已完整准入查询保留旧lease并完成回复，随后关闭会话，UDP从旧socket回复。

DNS安装ACK等待旧绑定的全部任务被JoinSet回收，之后旧端口才可立即复用；任务Id与独立Arc身份的48槽元数据不持监听FD，不为每代新增任务集或预算。旧查询排空期间新计划可处理新流量，与Go先Shutdown后新bind的具体时序不同；成功响应均确认旧查询完成及旧端口释放。Core发布、普通TCP安装和DNS安装并非一个原子操作。单pending ACK加容量1更新队列保持有界；全局停止优先拒绝ACK再取消/join任务，已准入Core提交仍由supervisor保留并等待，不在停机后迟到安装。无法安全迁移的Fake-IP池/模式变化继续拒绝；活动透明入口的静态自环guard、活动TUN及其派生、日志/容量/controller约束仍检查原始current/candidate。策略比较不再为调整监听克隆整份Config，也不把候选DNS覆盖到旧配置而掩盖TUN派生变化。

- 最终 `./build.sh check` 真实退出0：fmt、Clippy `-D warnings`、**1847项Rust**通过，54个suite、0失败/忽略。新增23项：DNS manager12、真实app DNS8、绑定/TUN原配置政策2、已准入提交与DNS manager先停止1。覆盖同址、迁移、empty/0、normal enable开关、旧TCP/UDP在途、独立force、文件重读、两协议占用503保旧auth/route/DNS、共享预算/48任务、队列/过期/身份、观察者丢弃及停机回收。首轮仅root测试把Secret按普通字符串构造而编译失败，改用已验证配置解析生成Secret，未放开生产Secret API。
- 首轮ARM64 library编译另发现Linux专属旧夹具仍访问拆分前的 `server.dns.as_ref()`；普通TCP manager接线后旧 `server.listeners[0]`也不再是mixed。适配为DNS control及实际mixed socket coverage，保留IPv4/IPv6自环断言。只增加cfg(test,Linux)只读检查入口及调整该Linux测试；随后完整host门禁、Release、cross和两包musl测试程序构建通过。修订前后515份输入另存两版，仅上述两个测试相关文件变化，最终验证后逐文件一致。主机Release SHA不变，既有互通证据仍对应实际最终二进制。
- **446项Python设施**在`-Werror`下退出0，新增DNS工具15项；上批HTTP工具不再把DNS变化当409，新的成功/事务失败矩阵接替该过时断言。相关app/API/DNS三个library的最终 **ASan/TSan各599项通过**（345+137+117），两轮真实退出0、无诊断。nightly重建std，RUSTFLAGS/RUSTDOCFLAGS匹配，TSan使用`--no-fail-fast`；未增加suppression、降低测试并发或失败取绿。Linux夹具适配前的两轮599项结果也保留，最终两轮使用最终冻结输入。范围不是全workspace/C汇编全插桩或设备sanitizer，此前Darwin errno/TLS报告和Python TUN睡眠夹具未归因事件仍单列，不能称已修复。
- 主机workspace Release、ARM64 musl主程序及DNS/app两包library测试程序均真实退出0。主机 **12,733,680B**，SHA256 `a24d7db66e5e807553bd5d799a7953906de6494f40eb06c7a0c7ca86a970a391`；musl **12,745,216B（约12.15MiB）**，SHA256 `2458904e7182e90207339a271926625f5c5f59250f2e132106deb06522755bb9`，ELF64/AArch64，无INTERP/NEEDED。DNS harness SHA `b9713b86b82b7e36911e110e09ed02ea961f7ec24c8403350d6f511f249fdf9d`，app harness SHA `9fa6597d5436ff06cfe8b7d148beac034f1950352e72d7569465be11d2ca941b`。
- 新原生DNS Go/Rust对照首轮退出0：**6组共同合同，两端12项严格检查、3项Rust策略通过**，功能无重试。同址旧TCP在途时204可返回，旧答后同会话下一query新代；force=false/true迁移完成旧UDP/TCP回复并关闭旧TCP，独立DNS禁用/再启用、normal enable开关、ACK后旧端口立即重绑均通过。Go迁移时同步Shutdown等待旧请求，因此工具把PUT放在有界单HTTP提交线程，先看独立API marker，再释放旧上游，最后收204；不以等待204后才释放构造死锁，也不把marker计严格通过。Rust单列TCP/UDP占用503保旧与Fake-IP不兼容拒绝。Go/Rust功能上游查询分别19/23，额外4次为Rust策略；每端7项readiness另列。
- 新Release的11个既有工具首轮 **727项严格、24项策略通过**，与新DNS工具合计 **739项严格检查、27项策略**，12个真实工具均退出0，产物及工具前后SHA保持。既有15项观察、HTTP同口旧流2项观察及日志1项限制单列；UDP24000B仍因本机EMSGSIZE未执行，8192B基线通过不能算24KB通过。Go参考仍为Go1.27.3、revision `ac017cdd246ce8bd547653d927e7bf77d7ee73d5`、modified=false。
- miwifi私有loopback namespace首次执行 **23项新增库测试 + 1项既有Linux IPv6 coverage回归**全部通过，六个lane均观测真实退出0，未降低libtest线程数。所有24项名称、stdout/stderr及上传产物SHA保留，TMPDIR和timer的工作目录均在本次私有目录内。独立CLI另有 **7条记录**：配置校验exit0；初始和迁移后UDP/TCP各一条IN A查询；force=false HTTP迁移204；身份检查后TERM并确认进程退出。legacy CLI探针只校验198.18/16及host offset至少4，未暴露精确IP或证明CLI映射跨迁移保持；TERM未采集退出码，不能写成设备主程序exit0。设备库测试、CLI检查和host Go差分分别计数，不冒充设备Go互通。

设备总监督器真实exit0、耗时67.84秒、attempts=1；清理完整，生产PID/exe/start-time/软链接及宿主routes/rules/addr/link指纹前后相等。未切Nikki、改UCI/宿主防火墙路由、安装veth、读取真实订阅或连接真实节点；本批仍不覆盖LAN/Nikki生产接管、IPv6真实DNS流量、TUN动态重绑或负载长稳。临时验收设施运行前修正了timer只允许私有目录ELF的调用方式，不以env作为timer child；产物、脚本、日志及24项明细保留在target，不纳入提交。

验收汇总 `target/reload-dns-acceptance.json`，独立产物和完整证据归档 `target/accepted-reload-dns-2458904e7182/`；包含Secret编译失败、首轮Linux夹具编译失败、最终门禁、两版输入、前后sanitizer、native互通、设备记录和清理审计。完整TUN/日志/容量及透明入口重载仍待推进。

## 2026-11-13：受监督日志级别重载

CLI通过同一supervisor支持完整HTTP PUT、SIGHUP和库handle改变有效日志级别；文件路径、大小、备份数仍需重启。嵌入式ProxyServer只有附加实际日志control时才允许改变级别，没有control时继续拒绝，None与info按同一有效值处理。复用既有tracing-subscriber reload层，仅更新文件fmt filter，保留单worker、滚动文件和独立LogBus DEBUG订阅。provider/selected文件批次先激活，filter更新作为同一epoch回调最后一个可失败步骤；失活filter返回固定错误并回滚缓存，成功后才由Core发布。PATCH log-level和动态sink替换没有放开。

- 最终 `./build.sh check` **1,858项Rust测试、54个suite全部通过**，fmt与Clippy `-D warnings`通过；净增11项Rust用例，原binary日志测试移入library。覆盖实际级别过滤、vendor OFF、独立LogBus、subscriber生命周期、HTTP/handle实际接线、旧流保留、新流规则、无control拒绝、失活logger缓存bytes/inode回滚、准备失败与日志路径/轮转守卫。
- Python设施 **454项通过**（`-Werror`），新增8项HTTP日志设施用例。首轮工具设施发现非法regex量词，修正后通过；原生功能请求没有借此重试。实际文件政策只生成DEBUG mode和INFO selector事件；WARN/ERROR阈值由Rust局部真实事件用例覆盖，不把Go文件过滤计为共同保证。
- 最终ASan、TSan各 **618项通过**（app364、API137、DNS117），真实exit0，未见sanitizer诊断；不是全workspace、第三方C/汇编或设备sanitizer验收。首轮完整门禁5个core网络用例超时，第二轮Reality ClientHello捕获用例超时：六项literal-only夹具显式使用合成resolver，移除与协议合同无关的Apple同步系统DNS发现，不改变原期限、并行度和断言。交点已由源码确认，未把移除该依赖说成已完全证明所有超时根因。原始失败保留。
- 日志集成用例独立运行另暴露了观察方式错误：全局callsite缓存及per-layer subscriber的宽松enabled语义都不能准确代表文件filter。改用reload handle读取已安装EnvFilter阈值，实际输出由局部事件捕获与CLI排空后的文件记录独立验证；最终独立运行和全量均通过，不以并行测试掩盖观察点问题。
- 主机workspace Release及ARM64 musl构建均exit0。主机 **12,750,672B**，SHA256 `1893a50382331eb08c8f8d886aeb9b562b7e9ce61af58f632cab1c9d48d711ee`；musl **12,758,200B（约12.17MiB）**，SHA256 `58736d10f5e5979f3f557c0d27cf409e8120dab85d3a128b8eed9e97cd25cde4`，ELF64/AArch64、无INTERP/NEEDED。未新增依赖或日志线程。
- 新Release的12个原生Go/Rust工具首次真实运行全部exit0：**741项严格检查、28项Rust策略通过**。HTTP扩为9组共同合同，包含info→silent→debug→warning→error→info，每阶段GET有效级别和独立功能数据流；Rust单列排空后DEBUG/INFO文件序列及拒绝path/size/backups时旧filter保留。既有TCP、HTTP、controller、连接、streaming、日志、DNS、UDP、SIGHUP及DNS重载继续回归，工具及两端二进制SHA前后不变。既有UDP差异、24KB报文受宿主EMSGSIZE未执行及Go日志无订阅ACK等限制继续保留，不计为严格通过。
- 独立CLI SIGHUP另有 **两端12条级别切换记录 + 2条Rust策略记录**，不与上述工具计数混用：每阶段独立marker+health nonce准备、GET级别、一次性功能流和PID不变；Rust在退出后核对实际文件事件，另验证path+level拒绝保留现役行为。readiness不计功能通过，未重试功能请求，Go没有文件filter声称。

验收汇总 `target/reload-log-level-acceptance.json`，独立产物及全部现有失败、最终回归、sanitizer、native记录和冻结输入归档 `target/accepted-reload-log-level-58736d10f5e5/`。本批未SSH、切换生产Nikki、改UCI/防火墙路由、读取真实订阅或连接真实节点；交叉构建不等于新版本OpenWrt运行验收。完整日志路径/轮转、TUN、透明入口guard和容量动态调整及生产LAN长稳仍待推进，不标记整个迁移完成。


## 2026-11-13：文件日志目标与轮转参数事务重载

完整HTTP `PUT /configs`、SIGHUP及附加完整文件日志control的库handle现可更新`log.log-file`、`log.log-max-size`、`log.log-max-backups`与级别，不依赖HTTP force。无control仍拒绝日志变化，只有filter的control仍只支持级别。`PATCH /configs`日志级别、controller、活动TUN、容量及透明入口完整重绑不在本批支持范围。

日志继续复用tracing、tracing-appender有界1024队列及唯一worker，数字轮转复用file-rotate 0.8.0；最小vendor补丁增加fallible初始化/扫描，传播打开、重命名、重开错误并检查文件类型、硬链接与数字溢出。macOS额外复用caseless 0.2.2处理Unicode规范等价和大小写别名，Linux普通文件保留字节敏感语义，OpenWrt不引入caseless运行时依赖。旧/新日志族、provider文件及隐式HTTP缓存、config.yaml、选择/Fake-IP缓存、GeoIP别名和已接受的显式HTTP配置源均在准备前保护；既有inode与双向目录祖先冲突也拒绝。保护实际绑定的日志目标，不仅依赖配置声明。显式HTTP源只保留最后一次成功发布的一个路径，payload优先时不采用未使用path。

候选先完成日志准备再启动provider IO；同一epoch事务内先激活provider/选择缓存，日志作为最后一个可失败步骤提交，随后无失败地发布Core。日志提交失败回滚候选文件；安全准备可能留下新建的空文件/目录，不盲目删除路径。worker串行切换唯一rotator，同路径参数变更也不会生成两个写入者。级别在事件产生时过滤，队列中的格式化记录使用worker写入时的目标；ACK不保证排空或重新过滤队列。缩小容量/备份数由下一次非空写入或轮转应用，不即时截断历史超限文件或立即清掉所有旧备份。不承诺跨进程、外部logrotate/并发文件系统修改或崩溃原子性；tracing-appender上游有界shutdown及故障路径stdout/stderr行为仍未改写。

- 最终`./build.sh check`真实exit0：fmt、Clippy `-D warnings`与**1909项Rust、54个suite**通过，0失败/忽略，较上批净增51项。覆盖事务保旧、provider/显式源碰撞、实际附加sink、父目录别名、硬链接、特殊文件、全部数字备份族、GeoIP大小写别名及双向目录命名空间。新增namespace八项先1绿/7红，再同断言全绿，原始失败保留。
- **464项Python设施**在`-Werror`下通过。vendor独立**24项单测**（19项上游、5项新增）及**6项doc test**通过，4项上游既有ignored单列。app/API/DNS三个library **ASan/TSan各669项**（415+137+117）通过，真实exit0、无观察到的诊断；不是全workspace、第三方C/汇编全插桩或设备sanitizer验证，历史Darwin errno/TLS事件继续保留。
- workspace Release、ARM64 musl主程序及app library harness交叉构建exit0。主机**12,950,160B**，SHA256 `ee252e3efffcf5543808992611722d9538f4b8b8a62766cfc4493fca95c398d8`；musl **12,821,920B（约12.23MiB）**，SHA256 `29d177877f65cbf9c772365b1b6bebafcaab2e3fd2d9372df4a8dbe28fd87768`，ELF64/AArch64、无INTERP/NEEDED。521份Rust/manifest/build输入及63份工具输入在最终验证后逐文件哈希未变。
- 12个既有原生Go/Rust工具**741项严格检查、29项Rust策略**通过，所有进程exit0、功能无重试。合法日志路径变化从旧409拒绝矩阵移除，非法目标用503并验证旧filter保留；HTTP共同九组不变。新Rust-only实际文件工具**4项严格检查**通过：完整PUT迁移目标、同址1MiB→64KiB/一个备份、独立进程64KiB/零备份、准备/配置源/provider碰撞保旧。轮转两条各执行512组成对模式/选择操作以产生记录，并非失败重试；退出成功、worker排空后检查文件。不将Rust自定义文件能力计为Go相同实现。
- 额外SIGHUP验证**12条两端级别记录及3项Rust策略**，含Rust实际路径/大小/备份/级别迁移与拒绝保留；readiness及Go文件过滤限制仍单列，未重写成完整Go文件日志等价。Go参考为Go1.27.3、revision `ac017cdd246ce8bd547653d927e7bf77d7ee73d5`、modified=false，完整SHA `a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e`。
- miwifi私有namespace四个library lane **58项通过**：资源29、sink7、新集成11及既有logging11，新增唯一47项，真实exit0、30.209秒、一次执行。harness SHA `0548bc619d925a57e3bacba02aac9a3fed6a112cb853775ff74b7446c8015e03`。**没有设备main CLI记录**，不宣称设备CLI日志重载、生产接管、LAN或设备Go互通。清理完成，生产PID/exe/start-time/link前后一致，父网络指纹均为`48b97f80e3402c6e4010037d58ca29d89f25909ffd4ee1277b927c61a4407b67`；未切换Nikki、修改UCI/防火墙/路由、读取真实订阅或访问真实节点。

保留验证过程中的非零结果：vendor首次独立测试的workspace归属错误，添加独立workspace后通过；首轮备份目录断言发现提前创建base，调整为先检查备份后原断言通过；第二轮启动负例精确phase文本因提前资源校验而更新，退出码/stdout/脱敏断言保留。后续全量门禁一个DNS夹具在UDP bind报AddrInUse，增加仅在发流量前针对AddrInUse的UDP/TCP端口成对预留（最多32次）后定向及最终全量通过，未修改协议期限、查询、fallback或断言。中间绿色门禁、Unicode同inode诊断及仅清理旧增量编译缓存的记录也保留，不能只保留最后一次绿色。

汇总`target/reload-log-sink-acceptance.json`与独立归档`target/accepted-reload-log-sink-29d177877f65/`包含冻结输入、文档、原始失败与最终验证、设备证据及产物哈希。构建产物、真实配置及凭据不纳入提交。完整迁移目标继续，不能将本批有限范围验收标为全部功能或OpenWrt生产验收完成。


## 2026-11-13：轻量 PATCH 模式与文件日志级别

`PATCH /configs` 现支持顶层JSON `mode`、`log-level`分别或同时更新，值按ASCII大小写规范化，GET返回规范小写；支持字段为null及空对象不改变状态。全部字段先验证，再由服务自有supervisor应用；未知字段501、重复键/尾随JSON/错误类型400沿用原Rust严格政策，不能说与Go所有解析策略一致。无日志control的库嵌入对非null级别返回501；单独静态API仍保留mode-only fallback，已接入reload callback的mode-only也走服务准入。并发更新与PUT/SIGHUP共享一个permit及停机gate，忙时409。旧的reload-only callback默认拒绝PATCH，不退回绕过准入的直接修改。

复用现有tracing-subscriber filter reload、Tokio有界队列和单飞supervisor，没有新依赖、后台任务、线程或队列。配置层导出五值LogLevel，core用原单字AtomicU8打包mode与级别并显式CAS部分更新，GET同一次load取得两值。唯一可失败的filter更新成功后，再发布成对metadata并更新CurrentConfig的后继重载基线；失败时保留两项旧值及显式配置源。filter和metadata不是跨组件瞬时原子操作，成功回执确认两者已安装，队列仍使用既有异步写入语义。相同级别不重置filter。PATCH不写YAML、不改路径/轮转、不编译或退休运行代、不重读provider/DNS，不消耗四个退休槽，也不取消旧连接；客户端丢弃/超时仅结束观察，停机gate赢先则不执行排队修改。

- 最终`./build.sh check`真实exit0：fmt、Clippy `-D warnings`、**1936项Rust、54个suite、0失败/忽略**，比前批净增27项：config1、core4、API11、app11。覆盖五级别/大小写/null、组合错误不半应用、单load/CAS并发、过滤器失活、后继PUT与file reload基线、观察取消/停止、共用Busy及退休槽满仍可更新。实际文件测试在worker排空后逐级核对DEBUG/INFO/WARN/ERROR共10条，断言和并发未放宽。
- **475项Python设施**在`-Werror`下通过，新增11项工具设施。相关config/core/API/DNS/app五个library最终 **ASan/TSan各1089项**（145+253+148+117+426）通过，真实exit0、未观察到sanitizer诊断。nightly重建std并匹配编译/doc flags，TSan使用`--no-fail-fast`；未新增suppression、降低测试并发或业务重试。这不是全workspace、第三方C/汇编全插桩或设备sanitizer验收，历史Darwin errno问题仍分列。
- workspace Release及ARM64 musl构建exit0。主机 **12,950,272B**，SHA256 `a6ad3f043911022485de41ccf2afa75507d15aa3754767e7df292f7a34d7e06f`；musl **12,827,256B（12.233MiB）**，SHA256 `2708a696db55736ec6015d099bb64511ad6f64605ab427b83b610b0ec159e5fe`。ELF64/AArch64、无INTERP/NEEDED，另保存llvm-readelf输出。524份Rust/manifest/build输入、65份工具输入在最终验证后逐文件哈希未变；Python工具在前一Rust-only夹具修正之前已通过，其65份工具哈希与最终完全相同。
- 新原生PATCH工具 **8组共同场景、两端16项严格检查及1项Rust策略**通过：五级别、ASCII大小写、null/空对象、mode+level、非法组合保旧、PATCH后PUT、PUT后PATCH及失败PUT保旧，均检查实际GET和合成loopback数据流；payload/PATCH不覆盖默认配置文件。Rust独立进程在成功退出、WorkerGuard排空后核对DEBUG/INFO文件过滤，不将它算Go文件实现等价，也不宣称该原生策略生成WARN/ERROR；后两种由Rust真实文件单测覆盖。
- 加上12个既有Go/Rust工具，共 **757项严格检查、30项独立策略**通过；另复跑Rust-only文件迁移/轮转/碰撞工具 **4项严格检查**。14个工具进程均exit0、功能无重试，原生输入/两端二进制前后完整SHA不变。各组内部动作与重复回归不计作额外独立共同case。旧UDP超大报文宿主限制、Go日志readiness等观察仍与严格结果分开。Go参考仍为Go1.27.3、revision `ac017cdd246ce8bd547653d927e7bf77d7ee73d5`、modified=false，SHA `a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e`。

保留本批全部失败及修正证据：首轮Clippy指出新工具链弃用fetch_update，改显式compare_exchange_weak循环，保持Rust最低版本；第二轮仅新增测试误把Dispatch传subscriber作用域函数，改用dispatcher API。随后实际文件阈值用例定向11项通过，但全量只收到4/10条；锁定tracing实现的单Dispatch快路径会用重载线程的默认subscriber，原fixture只在emit时临时进入，生命周期不完整。测试现于Tokio默认current_thread全生命周期持有default guard，完整app426、最终全量及两种sanitizer通过；未降低计数或并发。`target/patch-log-dispatch-scope-analysis.md`含源码引用，也明确没有对原失败轮缓存分支和逐事件采样，不冒充已确认那4条的组成。生产CLI永久global subscriber未改。

首轮五库TSan **1088通过/1失败**，无竞争诊断；既有UDP端口规则夹具先选TCP零端口再占同号UDP，后者AddrInUse。现在发流量前最多32次成对预留，只跳过AddrInUse，原规则、WAIT和业务请求次数不变。该目标定向TSan通过后集中复验。其后一个全量轮次出现7项原生TLS根加载错误及1项既有连接外层15秒超时；错误固定脱敏，**未记录原轮底层OSStatus，具体原因仍未精确归因**。独立native-certs诊断（1次顺序+8次并行）随后均加载156根、零错误，DNS组8项及连接专项定向通过，再于未修改TLS/期限/并发/CA环境的条件下完成最终全量。不能将后续通过说成已修复macOS信任库间歇故障。另保留一次Python测试exit0而驱动source guard因同时进行的Rust CAS修正退出1的记录，随后在冻结输入下475项重新通过；没有隐藏驱动非零结果。

本批**没有PATCH的OpenWrt运行、设备CLI、LAN、真实节点或生产功能验收**，只完成ARM64构建。子代理在交叉审查时误续旧部署任务，执行了三次与本批无关的设备只读查询（Nikki/init辅助脚本及旧部署status），已纠正；未部署、重启、写UCI/配置、读取真实profile或请求真实代理。该偏差单列于`target/patch-log-incidental-device-read.json`，不作为PATCH设备通过证据。构建前仅清理旧增量编译缓存，源码、二进制、归档和原始日志保留。

汇总`target/patch-log-acceptance.json`及归档`target/accepted-patch-log-2708a696db55/`包含冻结输入、文档、全部失败与最终记录、诊断、两平台产物和哈希。TUN、容量、透明入口完整重绑及其他迁移缺口继续推进，本批不标记整体迁移或设备接管完成。


## 2026-11-13：动态容量与探测退休行为

完整 HTTP `PUT /configs`、SIGHUP 与库重载入口可更新 `runtime.tcp-max-connections`、`runtime.udp-max-connections` 和 `runtime.health-check-concurrency`，无需 HTTP force。`runtime` 是 Rust 扩展，不作为 Go 原生字段或资源策略的等价支持。TCP 默认/最大仍为256（1..256），UDP为64（1..64），健康探测并发为8（1..8）；超范围配置继续拒绝。本节更新此前“容量变化需重启”和“回复前排空全部旧后台”的行为边界，历史验收记录不因此重算。

- 复用 Tokio FIFO semaphore 的独立 `mihomo-budget` 保存可调整额度、已准入占用及收缩欠额。TCP 预算覆盖普通、透明和 TUN 数据入口；UDP预算覆盖 SOCKS association、透明与 TUN flow。所有相关 listener、新旧 flow/连接持同一预算，不因重载另分配容量。已返回或由调度器预留的许可属于已准入工作，缩容不撤销；当前占用超过新额度时，新工作继续按入口原有拒绝/等待策略受限，随旧许可释放恢复准入，不主动断开旧连接或重放数据。TUN内部额外上界、包队列、DNS work/client、每监听器缓冲及API输出等独立限制不随这三项额度调整。
- 健康预算由 `RuntimeGenerations::Shared` 持有，初始、候选及退休 snapshot 共享同一 `Arc<Budget>`；API 单节点/组测速与自动组均通过它准入。候选编译不改变现役额度，完整重载额度不变时也不会让新旧代各获得一套容量。单节点 delay 满载返回503，组 delay 在原请求 deadline 内等待；自动组先获得许可，再开始原网络 deadline，不能因本地容量等待发布节点失败。各代历史状态和组请求的额外门禁保留原合同。
- 退休与全局停止分开处理。旧健康调度器停止新调度，释放未使用的预留许可及预算等待 future，再确认准入已经停止；已知调度错误不能发成功退休确认。owner 等待周期 provider/persistence 等后台和已开始的文件提交结束，但不等待已入网健康探测完成才回复重载。原探测在旧 owner 中按原 deadline 继续完成，不续期、重试或进入下一轮，由退休 reaper 保持拥有并收割。全局停止取消并 join 当前及所有退休代的在途探测；旧 resolver 必须等后台结束且无业务 pin 后才关闭。
- 同一激活事务先完成缓存文件和最后可失败的日志提交，随后安装实际 TCP/UDP 额度；Core 在激活回调成功后、ResourceEpoch 栅栏内且 published 锁外安装健康额度，再发布候选配置。配置、准备、stale、退休容量或激活失败保留旧限额。实际预算、日志、配置元数据和运行代是有序安装，不是跨组件瞬时原子操作；ACK 前旧 pin 可短暂观察新额度，成功回执确认本批有效额度与配置视图均已安装。缩容 ACK 不代表存量工作已结束或当前占用已降至新阈值。

本节不新增 PATCH 容量字段、不放开默认硬上限，不实现活动 TUN 重建或透明入口静态自环 guard 迁移。行为说明不替代分层验收证据，不宣称本批设备 CLI/LAN/Nikki生产接管、真实节点、负载长稳或完整 Go 重载等价；最终门禁、产物及实际运行范围另行记录。


本批验证与保留问题：

- 最终 `./build.sh check` 的 fmt、Clippy `-D warnings` 与 **1968项Rust（56个suite，0失败/忽略）**通过，源码530个冻结输入保持不变；相较前批增加32项。`-Werror` Python设施最终 **495项**通过。workspace Release与ARM64 musl构建通过，静态ELF主程序 **12,848,504B（约12.25MiB）**，无动态解释器或动态段；主机Release **12,983,712B**。
- 对budget/transport/TUN/config/core/API/DNS/app八个library运行nightly build-std，编译/doc sanitizer flags匹配。**ASan 1317通过、0失败/忽略、无诊断；TSan 1315通过、2失败、2份errno报告，退出101，未通过**。不使用suppression、降低测试并发、跳过失败或延长deadline。范围不是全workspace、第三方C/汇编全插桩或设备sanitizer。
- 固定产物运行15个原生工具：新增Rust容量4组覆盖真实HTTP隧道和半关闭、SOCKS UDP双向、跨代单节点503/组排队、完整PUT/SIGHUP和失败provider保持实际旧额度；既有13个Go/Rust工具合计 **757项严格、30项策略**，另有Rust文件日志4组，全都通过。容量是Rust扩展，不宣称Go原生额度等价；UDP新增原生验收仅SOCKS association，TPROXY/TUN的数据面额度由主机库测试覆盖，未作为设备运行通过。测速未准入判断仅150ms有限负观察，发送事件不作为服务端已准入屏障。功能请求无重试，readiness/只读观察另列。

首轮编译的遗漏类型/导入已修正，原始编译失败和修复前1967项门禁保留。原生容量工具在执行前只读审查时纠正了把单节点delay误当排队的oracle，设施用例同步补齐，不能称原生二进制先失败后修复。Python两轮分别在旧TUN设施的sleep标记和mv stub标记等待处失败；原3秒窗口混合了helper超时回收与子进程启动，随后在未确认完整标记时读文件。改为按helper完成、标记完整发布分阶段等待，保留原3秒/2秒阶段界、整数sleep、文件0600、原子可见性及子进程回收断言；sleep记录原子发布。没有改变生产TUN工具、业务重试或网络期限。最终495项全量通过；所有失败原文保留。旧HTTP工具移除过时的容量409期待，由新成功/失败事务矩阵接替，并修正SCOPE元数据。

TSan的两项失败分别是准备资源路径校验错误和provider取消夹具等待origin超时；两份报告都显示新blocking线程在std `fs::metadata`读取errno，与已经结束的独立fixture线程在`ReadDir/remove_dir_all`写同址errno冲突。用同一nightly、重建std与TSan参数再次运行无项目依赖/unsafe的纯std小项目：2048个短命线程，实际输出`wrong_not_found=1`、`first_raw_errno=25`并报2份errno竞争、退出信号6，独立复现缺失文件被误分类。证据支持外部Darwin工具链/TLS生命周期问题方向，不能据此证明本项目两次实际错误也是25，亦不能把TSan标绿；项目的固定脱敏错误未保留原始errno。定向诊断只单列，不覆盖原始全量失败，也没有通过容忍资源校验失败或修改生产逻辑取绿。

本批没有SSH、真实订阅/节点访问、设备运行或生产服务切换；ARM64构建不代表OpenWrt/LAN/Nikki接管验收。为完成验证仅清理本批前的非活动增量缓存，保留源码、当前缓存、二进制、归档与原始日志。汇总与失败原文见`target/capacity-reload-acceptance.json`，独立哈希归档为`target/accepted-capacity-reload-b1f74124634c/`。TSan未解决问题、活动TUN/透明入口完整重绑及其他迁移缺口继续保留。


## 2026-11-13：TCP HTTP/1 与 TLS 嗅探运行时接线

`sniffer` 从仅有独立解析器接入了实际TCP选路：SOCKS4/5、HTTP CONNECT、透明/TUN TCP共用有界collector，配合Go风格协议/端口/域名/地址策略。HTTP复用已有httparse，TLS复用已有rustls Acceptor；无新外部依赖版本、运行时、线程或全局任务队列。默认禁用且不额外读流或复制握手前缀；策略随完整PUT/SIGHUP候选更新。override=false仍按识别域名匹配DOMAIN/域名规则集，拨号保留原IP或域名；override=true才改目标。旧连接和在途owner保持原snapshot，识别的sniffHost与dial host分别记录并计入原保留预算。详见README配置示例和ARCHITECTURE合同。

- 最终 `./build.sh check` 的fmt、Clippy `-D warnings`、**2005项Rust（56 suites，0失败/忽略）**通过，相比上一容量批次增加37项（config6、common1、core5、sniff11、app14）。最终 `-Werror` Python设施 **513项**通过，新嗅探工具设施18项；加强oracle前509项的通过记录另存，不替代最终版。
- 对common/rules/rule-provider/sniff/config/core/API/DNS/app九个library重建nightly std，编译与doc flags匹配：**ASan 1294项通过，0失败/忽略、无诊断**；**TSan 1294项断言通过，0失败/忽略，但报告1处errno竞争，退出101，未通过**。没有suppression、降低并发、跳过失败、延长deadline或重跑取绿；不是全workspace、第三方C/汇编全插桩或设备sanitizer验收。此前容量批次的std-only错误分类复现仍是历史证据，本轮没有重跑该复现，不能据它确定这次报告的根因。
- 固定二进制执行16个原生工具全部通过：新增Go/Rust每端6组、共12项共同严格检查，覆盖三入口的HTTP/TLS原始载荷、认证、精确一次前缀重放和半关闭，override与端口/force/skip过滤、server-first/不完整头截止回退，以及完整PUT/SIGHUP和失败候选保留最后启用策略。plain SOCKS sinks直接比较实际目标域名/IP，不解析或拨号SNI；旧流继续双向传输，新流实际检查出站，不将204视为激活证据。额外Rust Fake-IP策略含未知映射合法覆盖恢复、禁止覆盖/非法Host拒绝与已知映射默认不嗅探。连同旧工具共 **769项严格、31项策略**，另有Rust容量4项与文件日志4项；功能请求无重试，readiness/只读观察另列。
- workspace Release与ARM64 musl构建通过。主机二进制 **13,084,160B**，ARM64 ELF **12,958,056B（约12.36MiB）**，无动态解释器或动态段；固定Go基线仍为ac017cdd，SHA256不变。没有本轮SSH、真实订阅/代理节点访问、OpenWrt运行、生产部署或Nikki切换。

TLS只观察MemoryBIO生成的真实ClientHello并原样中继，不构成完整TLS握手、证书或加密节点验收。原生四次write及20ms间隔只证明提交分段，不证明TCP或collector实际读取四次；多TLS-record重组由独立Rust解析器测试覆盖。HTTP读取最多8192B头/64字段，TLS要求完整结构合法的ClientHello；较Go early-SNI/Host可能等待更久。应用wire前缀最多64KiB，另有rustls内部握手缓冲和既有握手分配，不将64KiB当整条连接RSS。HTTP/2 HPACK、QUIC、失败缓存均未实现；启用未实现协议明确拒绝，不能静默改变依赖域名的路由。解析结果限合法非IP ASCII域名并规范小写，不能据共同小写测试声称所有异常域名/元数据大小写等价。Go metadata仅作为观察，Rust字段另作严格断言。

透明/TUN新增测试使用本地TCP流调用共享适配器，证明前缀/路由/跟踪语义，**不证明真实REDIRECT/TPROXY原目标、smoltcp/TUN packet或设备接管**；本批未将这类连接路径声明为Go或设备新验收通过。collector读取RESET/Interrupted亦作为best-effort miss保留前缀，不吞掉已消费字节；原owner继续负责拨号、取消、背压、半关闭和DROP释放。

初次workspace编译通过；首门禁在新增FlowMetadata字段使HTTP CONNECT枚举过大、冗余借用和manual-clamp的Clippy检查失败。CONNECT仅将命令中的FlowMetadata按需Box化，在处理时取回，避免给普通命令引入大尺寸；另外两项按标准建议修正，无allow豁免。下一轮链接因磁盘耗尽退出，停止编译后清理旧增量缓存及未发布working会话，随后完成最终2005项；后续为阶段构建回收已结束的debug增量缓存，源码、原始失败、测试/Release产物及既有归档保留。记录中区分旧缓存与本轮已完成缓存，不称所有缓存都保留。

原生工具执行前的只读审查加强了两处oracle：失败PUT前重新启用嗅探，失败后必须保留最近marker并实际选HIT/SNI，排除错误回退启动禁用配置；Fake-IP负例先确认入站认证/握手成功，避免握手拒绝的假阳性。加强前固定Go-only 6组通过原文与对应工具快照保留，最终双端原生执行使用加强后冻结工具；没有把静态审查发现记成真实二进制缺陷或先失败后修复。

本轮TSan报告的读方为nix::Errno::last_raw/openat，写方为std ReadDir/remove_dir_all；报告仅证明两线程的errno访问涉及同一数值地址，是否地址复用及其原因尚未证实。调用链与证据边界见`target/tcp-sniff-tsan-review.json`。测试断言全过不能抵消竞争报告，也不能自动认作此前Darwin问题同根或无害误报。保留非零结果，不改变生产错误处理规避它。汇总和独立哈希归档见`target/tcp-sniff-acceptance.json`及`target/accepted-tcp-sniff-6faaca01baed/`；整体迁移、完整嗅探语义及设备运行仍未完成。


## 2026-11-13：明文 HTTP/2 prior-knowledge 嗅探

`sniffer.sniff.HTTP`沿用原端口、override、force/skip策略及TCP collector，新增HTTP/2前言、SETTINGS、HEADERS/CONTINUATION与HPACK authority/Host识别。不增加名为H2的sniffer键，不开启H2/gRPC代理传输、h2c Upgrade、HTTP/2代理入站服务或TLS解密。复用`hpack 0.3.0`（新增`log 0.3.9`兼容桥），通过完整representation边界扫描、checked size setter及资源预算封装旧库，不新写Huffman或动态表实现。具体边界/选型见ARCHITECTURE及`target/h2-sniff-dependency-review.md`。

- `./build.sh check` 的fmt、Clippy `-D warnings`、**2023项Rust（56 suites，0失败/忽略）**通过；新增库11、collector5、实际入口/流适配器2，共18项。最终 `-Werror` Python设施 **538项**通过（H2设施20项，容量设施另补5项），533项加强前通过记录保留。相关sniff/app两个library的 **ASan 517项通过、0失败/忽略、无诊断**。
- **TSan 516通过、1失败、1处errno报告，退出101，未通过**。失败是既有`candidate_source_limit_and_unsafe_cache_path_fail_without_live_writes`在`provider_epoch_tests.rs:376`外层5秒等待得到Elapsed，不是实际坏缓存断言或已记录errno值。读栈经候选`Prepared::initialize/provider_store/openat/nix::Errno`；另一已结束线程的reload fixture清理经`ReadDir/remove_dir_all/set_errno`写相同数值地址。当前没有等待阶段与原始errno采样，不能认定根因、同根或无害误报；旧纯std errno=25不移用于此事件。本轮未重跑该复现或TSan取绿，没有suppression、降低并发或延长测试期限。只验两个library，非全workspace/C汇编全插桩/设备sanitizer。
- 新H2最终Go/Rust每端6组、共12项严格检查通过：认证SOCKS4/5与CONNECT、分批提交/合并、continuation/padding/priority、literal/static/RFC7541 Huffman与动态名称索引、authority/host优先级、当前片段重复字段末值和空值清除、精确小写名称、失败回退/原字节重放/半关闭、override=false和disabled、完整PUT/SIGHUP及失败启用配置保留最近marker/新实际出站/旧隧道。所有请求只发一次，不以204代替功能验收。测试sink只解析目标与echo，不DNS解析或拨号合成域名。
- 初次17工具矩阵的Go/Rust部分 **781项严格、31项策略全过**，文件日志4项通过；既有Rust容量3/4（health组失败），因此整轮退出1，原始summary保留。修正容量设施后，仅对目标工具单次重新验收4/4，形成最终17工具范围（共18次子进程执行，包含原失败）的有效结果：**781严格、31策略，另容量4/文件4**。没有把先前3项再加到最终数量，未重跑已过H2/旧Go对照以取绿。
- workspace Release与ARM64 musl构建通过，主机 **13,134,640B**、ARM64静态ELF **12,985,552B（约12.38MiB）**，无动态解释器/动态段。Go基线仍ac017cdd及原固定SHA。没有本批路由器部署、服务切换或设备运行验收，透明/TUN只沿用主机共享流适配器检查，不冒充kernel或packet通过。

当前片段内最后的精确小写authority/host获胜，authority优先；frame尾、padding、END_HEADERS或坏HPACK尾不应阻止已完成候选早成功。Host已可用而后authority尚未完成时不等下一读；重复字段与读取分段可影响结果，这是Go式best-effort选路提示，不是HTTP/2重复头一致性/请求合法性校验。初稿误用了首非空字段及大小写不敏感，源码审查后在首轮功能验证前修正并补原生反例；首次Go-only6组通过属于加强前工具，原输入/工具快照保留，最终双端使用加强后源码。

wire始终<=64KiB、frame<=16KiB、dynamic table<=4096B；encoded name/value各<=8192B、decoded每串<=16KiB/总<=32KiB、64字段。Huffman最短5bit给出8192 encoded最多13107 decoded的数学界；单条pending表示约16400B，不等于追加chunk后的buffer峰值（约24KiB，Vec capacity通常32KiB），还需计表与临时decoded。原生动态表只证明同block名称索引62；完整逐出/编码长串/字段预算等由合成库测试覆盖，不作为Go资源面等价。四次write/间隔只证明提交分段；不宣称每次对应一次实际TCP read、完整H2会话、加密ALPN-H2或设备吞吐，Huffman每串构表的路由器成本尚未实测。hpack库诊断固定OFF，API LogBus依旧只收应用目标，无原始HPACK字段日志。

容量原失败只给“admitted health capacity probe failed”，没有label/status/body，不能精确断定当次哪个probe或HTTP状态。源码存在明确设施缺口：API把耗时截断为毫秒且0ms成功仍返回503，`new-d`接收后可能不足1ms即释放。现在记录monotonic accept时刻，唯一成功响应发送前补足至少5ms（不改变deadline/业务次数/严格200断言），已held足够不sleep；同时记录脱敏/转义/截断body、label、status、dwell并保留异常cause，response仅消费一次。目标验收实际old-a/b/queued-c/new-d均200，delay为319/482/8/7ms；这证明修正后的前提成立，不补造原失败状态。此项为测试设施修复，没有修改生产预算或0ms API语义。

测试/ASan/TSan后只更新两份Rust文件共四行过期Rustdoc，运行语句、测试、限额及行数逐项相同，保存验证时源码和before/after manifest。没有为文档重跑测试或用新TSan绿色覆盖失败；最终Release按最终源码重建后与原生矩阵二进制**逐字节同SHA**，故复用已通过记录，新增容量目标仍用同一产物；ARM64随后用最终源码构建。所有代码/工具source guard、Rustdoc差异、初始/最终矩阵和原始错误独立保存。为避免重复磁盘耗尽，本批在Cargo停止时执行一次`cargo clean -p mihomo --profile dev`，回收119284个dev派生产物（57.5GiB）；含旧debug测试二进制，未删源码、Release归档或路由器旧核心。

一次旧worker误把历史部署请求恢复为本地脚本审查并误派只读子代理，已中止并改用无历史上下文的新worker。该worker报告仅本地pwd/git/rg/cat/sed，未SSH、网络、服务或文件修改；授权子代理亦明确禁止设备访问，未将这段审查作为本批功能证据。新HPACK依赖审查的公开包源获取与合成loopback验收单独归类，不等于生产设备访问。

最终汇总`target/h2-sniff-acceptance.json`，独立哈希归档`target/accepted-h2-sniff-a7a444e3620e/`包含源码/工具/依赖评估、原生输入和两平台产物。TSan问题、QUIC嗅探及其他迁移缺口继续保留，整体迁移目标不标完成。


## 2026-11-13：DNS-over-TLS 上游

新增`tls://host[:port]`（默认853）的强制验证DoT，复用已有url/rustls/tokio-rustls及Hickory，无新增依赖。配置、运行时TLS初始化及策略容量计费覆盖main、fallback、proxy、direct和两种nameserver-policy。域名要求独立的字面UDP/TCP default-nameserver；TLS身份始终是原上游名称，代理接收引导IP。详细消息、预算与Go差异见ARCHITECTURE.md。本批未访问路由器、切换服务、读取订阅或连接真实节点。

- 最终`./build.sh check`的fmt、Clippy `-D warnings`与**2040项Rust（56 suites，0失败/忽略）**通过。新增17项：配置5、端点2、传输6、core运行时4。Python `-Werror` **546项**通过，其中DoT设施8项。相关config/transport/dns/core/app五个library的**ASan1167项通过，无诊断**。
- **TSan1166通过、1失败、1处errno竞争报告，退出101，未通过**。当前失败是既有`fallback_runtime_required_geoip_errors_precede_listener_binding_and_stay_redacted`在`runtime_fallback_tests.rs:38`未得到预期`initializing GEOIP resources`上下文；实际error/chain/kind/errno及失败fixture迭代没有打印。读栈为std errno/stat经`log_resources::metadata/log_locations/validate`到`generation_resources`，此前写栈为已结束provider刷新测试清理线程的ReadDir/remove_dir_all/set_errno。日志校验先于GeoIP，但不能据顺序证明报告导致了断言。与旧H2的nix/openat/provider初始化超时事件只有大类相似，不能断定同根、地址复用或无害；旧std复现errno不移用于本次。未重跑TSan取绿，没有suppression、降低并发、延长期限或放宽断言；Darwin链接器的unwind表大小警告同样保留原文。sanitizer仅五库，非全workspace目标/C汇编完整插桩/设备结论。
- 新DoT固定Go/Rust每端**9组、共18项严格检查**通过：域名UDP/TCP DNS A、字面IP、TXT、HTTP/SOCKS内部地址解析、policy替换main、错误CA与错误SAN必须SERVFAIL且零应用DNS。每个成功场景账本要求恰好一次帧查询，核对TLS版本、无ALPN、原SNI或IP无SNI、完整问题和无明文main泄漏。工具功能请求不重试，Go内部失败hello次数全部保存。先行Go-only9组属于独立预览，不叠加到最终18项。
- 本轮九工具全部成功：DoT、DoH、普通DNS、DNS策略、缓存、DNS重载及TCP/UDP合计**541项严格、19项策略**；独立fallback工具另有**64组Go/Rust共同对照**，单位为成对场景，不与前述逐端断言混加。源码与固定Go/Rust/fixture二进制哈希在运行前后校验。复用DoH fixture的证书和DNS编解码，新增有界DoT listener；DoH H1/H2回归通过。所有CA只注入子进程，不修改系统信任。
- workspace Release及ARM64 musl构建通过：主机**13,151,472B**，ARM64 **13,007,256B（约12.40MiB）**，ELF machine183、无PT_INTERP/PT_DYNAMIC。Go仍为固定ac017cdd及SHA `a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e`。本批没有设备、生产、吞吐或连接复用性能验收。

首次完整门禁在新named/routed测试的128B duplex上得到UnexpectedEof：模拟服务端`write_all`接收明文后密文仍可能因背压留在tokio-rustls缓冲，直接drop截断响应。只在该测试的三个单次成功响应后补flush，生产查询原本已flush；保留小缓冲和全部断言。原日志、验证输入及精确旧fixture保存在`target/dot-stage-initial-gate-failure/`，六项定向传输测试修后通过，再完成最终全量门禁。原失败没有被覆盖，也没有以扩大buffer或新超时换取通过。

TLS1.2/1.3、SNI与IP SAN、坏身份零应用发送、分片/合并响应、错误ID/question、帧缺失及16次丢弃预算、完整TC保留、bootstrap每次attempt共享与释放、拨号失败不直连、超时/关闭/调用者取消由合成库测试覆盖。core测试实际走DNS服务和内部地址缓存、各角色/policy/fallback、SOCKS编码引导IP与原SNI、DOMAIN拒绝零bootstrap。运行代测试为注入私有信任后的真实库内提交，不是DoT专用HTTP PUT/SIGHUP或设备验收；本批没有独立的65535B最大TLS响应实测。

Go的空闲连接复用、复用失败重试、TLS证书名覆盖、skip-cert-verify、proxy/interface fragment及加密bootstrap根未实现；非空query/userinfo/fragment与其他path严格拒绝，不静默丢弃认证/路由语义。查询独占连接是已说明的Rust资源策略，不宣称与Go性能等价。汇总、TSan栈与原始证据位于`target/dot-stage-acceptance.json`、`target/dot-stage-tsan-review.json`及`target/accepted-dot-34bddd4aa807/`；整体迁移继续，所有验证并非全绿。


## 2026-11-13：Trojan TCP/UDP、TLS/WSS

新增独立`mihomo-trojan`与core/transport/app完整出站接线：SHA224密码认证、command1/3、TLS1.2/1.3与SNI/验证、默认/自定义/空ALPN、WSS与有界early-data、显式多目标UDP，接入既有组能力过滤、健康反馈、TCP/UDP跟踪和共享FlowTable。密码缺省或空值均对空字节求摘要，认证凭据不进入Debug/日志。唯一新增外部依赖为`sha2 =0.10.9`，复用现有digest/cfg-if/cpufeatures；选择与边界见ARCHITECTURE及`target/trojan-stage-contract-review.json`。

- 最终`./build.sh check`的fmt、Clippy `-D warnings`和**2066项Rust（58 suites，0失败/忽略）**通过；新增26项：协议15、core8、TLS ALPN2、共享UDP流1。最终`-Werror` Python设施**562项**通过，新增Trojan设施16项。相关trojan/transport/core/app四个library的最终**ASan920项通过，无诊断**。
- **TSan920项断言全部通过、0失败，但有1处errno竞争、mihomo进程SIGABRT、Cargo退出101，仍未通过**。当前读方nix Errno::last_raw/openat经provider_store::read、Prepared::publish的file分支，持ResourceEpoch锁；此前写方是已结束provider_epoch测试清理的ReadDir/remove_dir_all/set_errno，发生于304响应测试结束。线程创建栈不证明当前工作身份，相同数值地址不证明复用、同根或无害；没有原始errno/syscall返回值、原生TLS生命周期与拦截器采样。与前批DoT stat/log_resources断言事件、H2 inspect/openat超时事件分开记录，旧std errno不移用；未重跑TSan取绿，未加suppression、降低并发或改变生产期限。四库范围并非全workspace目标、第三方C/汇编全插桩或设备验收。
- Trojan原生固定Go/Rust出站连接真实Go Trojan TLS/WSS入站，**52项共同严格检查、2项Rust策略、2项Go观察**通过。每端TLS13项/WSS13项共同功能；含SOCKS/HTTP CONNECT、HTTP forward/body/trailers、域名与大TCP载荷、TLS写半关闭、IPv4/IPv6及空UDP、8192/8193帧界、多目标、空密码、私有根验证、坏CA/SNI/密码失败与零origin、默认IP SAN、空/自定义ALPN，以及WSS完整和32B部分首头early-data。WSS不冒充原生TCP写半关闭；ALPN offered列表与资源界由库测试/源码合同覆盖，原生工具未抓ClientHello offered列表。
- 实际Go `udp:false`会跳过不支持的规则再回退DIRECT：工具以错误Trojan密码证明TCP确实拒绝，同时UDP精确echo到本地origin，以排除认证成功路径；Rust两种传输仍要求明确开启UDP，拒绝包且不触达origin。Go行为单列观察，Rust失败关闭单列策略，不把它们当共同严格相等。负例UDP另有本地origin正向控制；不是单凭沉默推导通过。
- 最终十工具全部成功：Trojan、DoT/DoH、普通DNS、策略、缓存、DNS重载及普通TCP/UDP合计**593项严格、21项策略**，独立fallback另有**64组共同对照**（成对场景单位不与逐端断言混加）。各工具只执行一次，无驱动功能请求重试；Go内部重试作为基线行为保留。Go仍为ac017cdd及SHA `a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e`。
- workspace Release、ARM64 musl通过：主机**13,217,744B**，ARM64静态ELF **13,077,472B（约12.47MiB）**，machine183且无PT_INTERP/PT_DYNAMIC。最终仅改测试fixture后，Release从最终源码再构建与原生矩阵产物逐字节同SHA `0d3b798ae46fea465918485cf02147a6f21ef725a155108fc8ce2e495b464d9a`；ARM64由最终源码构建。本批没有SSH、路由器部署/服务切换、订阅、真实代理节点、内核/TUN包、LAN或生产负载验收。

初次Python559项有1处socketpair设施写满后才读取的死锁；改为受等待的并发发送，不扩大socket缓冲。首轮Go-only为21严格通过/6失败、共27组：两秒观察不足以覆盖Go源码中五秒内重试的TLS错误；改Go专用EOF观察上限6秒、保留Rust2秒与真实EOF/零origin要求，生产期限和功能请求次数均未改变。另两项udp:false原假定失败，核对Go源码及错误密码反例后分别归为Go观察和Rust策略，不能靠放宽共同相等断言取绿。增加有意义的WSS32B部分首头场景并补完整性断言后，最终Go-only26严格/2观察通过。初始工具、原失败与加强后工具分别留存；最后仅删除恒为0的冗余observed_differences字段并重验562项，Go预览精确工具快照保留，不叠加预览26项到最终52项。

初次门禁在Clippy发现新测试的loop可写成while-let，未进入功能测试；只改该测试循环后门禁通过。首轮四库ASan **919通过/1失败，无ASan诊断**：新增ALPN成功fixture发完半关闭后立即释放客户端，却要求服务端发送TLS关闭成功，存在生命周期缺口；原错误具体io::Error未打印，不能补造BrokenPipe。保留所有断言，改为完整读取对端关闭再drop客户端并增强错误诊断，相关两项ASan定向通过，最终全门禁2066及四库ASan920通过。产品TLS与协议代码没有因此修改。所有初始日志、源码快照与哈希清单保留，未跳过用例或增加超时来掩盖该问题。

UDP每帧<=8192B，大报文按Go拆成独立数据报，不重组；发送总载荷<=65527B，缓冲和取消语义见架构。严格CRLF、域名source拒绝、短output可重试及65527上限的某些低层API行为是已说明的Rust/cpp资源策略；native最大包界只验8193，65527由库测试覆盖。core域名UDP在首头前已解析IP，不宣称该首头与Go保留Host字节相同。没有Trojan入站、gRPC、证书pin/mTLS、uTLS指纹或专用Trojan重载矩阵结论。汇总与独立哈希归档为`target/trojan-stage-acceptance.json`、`target/accepted-trojan-094d43dedf86/`；TSan与整体迁移目标均未标完成。

## SS2022 出站阶段验证（2026-11-13）

- 支持`2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`、`2022-blake3-chacha20-poly1305`的TCP及显式`udp: true`。PSK解码长度严格为16/32/32B，带padding标准Base64接受CR/LF及Go默认decoder允许的非零尾部bits；拒绝raw/URL-safe及空格。AES最多8个总密钥/7个EIH，ChaCha只接受单密钥；插件/UOT/smux/TLS等额外语义继续隔离。
- `./build.sh check`最终58个suite、**2097通过/0失败/0忽略**，fmt及clippy `-D warnings`通过；新增31项（SS25/core3/transport2/app1）。覆盖精确key、TCP碎片/65535B帧/部分I/O/背压/取消/半关闭/独立读写waker、UDP认证后提交/replay精确边界/双SID/单调60秒quiet/墙钟跳变/容量及DNS scratch接线。Python设施**583项通过**，workspace Release通过；相关四包ASan/TSan各 **945通过/0失败/0忽略，退出0**，本轮TSan无诊断，driver未配置抑制、降低并发或重试；启动时继承的ASAN_OPTIONS/LSAN_OPTIONS/RUST_TEST_THREADS未单独快照。该结果不解释或关闭前批Trojan/DoT等历史errno报告的未归因问题。最终gate后仅Go fixture经gofmt，Rust输入不变，见`target/ss2022-stage-post-gate-format.json`。
- `tools/ss2022_interop.py`最终退出0：**117项严格通过、6项Rust策略通过、19项观察、0失败**。原生Go CLI **54严格（Go27＋Rust27）**；独立Go库fixture **63严格（Go28＋Rust35）**，其中AES EIH子集 **36严格（Go16＋Rust20）**，子集不重复相加。Go-only预检55严格/16观察不重复计入。明细见`target/ss2022-stage-native-ss2022-result.json`。
- 原生CLI基线`ac017cdd`：客户端`sing-shadowsocks2 v0.2.7`、原生单用户服务端`sing-shadowsocks v0.2.12`。三method覆盖SOCKS/HTTP、域名/server-first/70001B流/半关闭、回复密文碎片、HTTP CL/chunked/trailers、UDP IPv4/IPv6/域名/空包/8192B/同关联多目标及错误key不达origin。固定Go请求头也有单次Read限制，因此bridge仅拆回复；不宣称Go请求分片验收。原生listener没有MultiService/身份用户，**未验收原生CLI EIH入站**。
- 独立fixture `tools/fixtures/ss2022_fixture.go`直接使用同版公共`NewService`/`NewRelayService`，不实现或修改密码学，属于独立Go库证明而非mihomo CLI服务端验收。每组新建有界loopback relay链，验证AES的1/7个EIH、TCP/banner/半关闭、空UDP/同关联多目标、错误用户/身份key不达origin，以及Rust 32768B和精确wire最大边界。原生Go CLI有16KiB UDP接收缓冲，实际大包探针与Go出站到库的大包均未完整送达，仅列为观察；不以库结果声称完整CLI 64KiB互通。完整大包严格检查使用IPv4 loopback；IPv6为较小原生报文及库边界测试，不宣称完整IPv6大包互通。单密钥最大单向请求比最大完整echo多8B，其编码正边界由库测试覆盖，未另做native origin-only送达验证；身份链原生验收为1/7个EIH，不宣称逐个中间链长或中间密钥变异已验收。
- Rust六项单侧策略确认每method的错误key/`udp:false`不回退直连，且同关联下一报命中DIRECT可恢复。Go观察为错误key后不逐报恢复、禁用UDP可能DIRECT，另有13项大报文能力观察；观察不折算成严格通过，不重试功能请求掩盖失败。
- 资源边界：复用`shadowsocks 1.24.0`/`shadowsocks-crypto 0.6.2`公共v2 crypto，以薄framing处理上游TCP首头单Read碎片假设及高层UDP每线程102400项cache。上游outbound `generate_nonce(..., false)`不插入nonce集合，不将其误述为nonce_set增长。TCP最大明文帧65535B；UDP每关联最多两个服务端SID、每SID `[u64; 128]` replay窗口、previous至少60秒单调quiet，坏包不提交状态或续期。UDP buffer65536B/wire65507B，IPv6＋7EIH请求开销最多174B，DNS scratch预留192B。私有socket队列仅向上请求131072B，不改sysctl，不等于RSS。
- 同一Release完成12工具原生矩阵：**794项严格、33项Rust策略**，另有fallback **64组共同对照**（统计单位不同，不相加）；全部退出0且有效，源码/二进制哈希核对通过，子进程重试0。SS2022的117/6包含在合计内，工具与逐项结果见`target/ss2022-stage-native-summary.json`。主机Release为13,369,248B，较13,217,744B基线增加151,504B（约148KiB）；不据此推断musl体积或设备RSS。
- ARM64 musl构建退出0，ELF machine183（AArch64），无PT_INTERP/PT_DYNAMIC；主程序 **13,220,888B（约12.61MiB）**，较上一Trojan13,077,472B增加143,416B，SHA256 `f6fb963bc6e52e0a23846fa3c28d0ca2cddb5fe0370eded01365973b70e4c29a`。主机Release SHA256 `06d00049cd97bb4eb79aa5ead994d4dfab83cdf8a98a8751e66734e6b0e9a56f`；产物见`target/ss2022-stage-musl.json`及`target/ss2022-stage-binaries.json`。runtime tree按精确crate名核对无aws-lc/async-std/smol额外runtime，唯一Tokio1.54.1；`sha1_smol`仅SHA1实现，证据见`target/ss2022-stage-runtime-tree.json`。
- 本批未访问或部署路由器；Rust SS入站、原生CLI EIH、设备加密节点/内存/长稳均未验收。旧经典SS的历史限制保留其批次时点，不替代本批独立库完整UDP边界结果。门禁、Release、Python及ASan/TSan记录为`target/ss2022-stage-*-exit.json`，协议结果另见上述JSON。


## 本地 GeoSite 与 DNS selector 阶段验证（2026-11-13）

本批支持运行目录内 `GeoSite.dat` 的顶层 `GEOSITE,selector,target`、DNS `nameserver-policy`、`proxy-server-nameserver-policy`及direct-follow、活动 `fallback-filter.geosite`。启动/完整重载准备引用类别，缺资源/类别、坏库、不支持正则或预算越界使准备失败，失败候选保留现役代。`-t`只做配置和selector语法校验，无引用不读目录/库，disabled DNS和空fallback不激活各自selector；日志和provider可写缓存路径保护覆盖GeoSite文件及大小写别名。完整资源和依赖合同见ARCHITECTURE.md。

- 最终 `./build.sh check` 的fmt、Clippy `-D warnings`与 **2143项Rust（58 suites、0失败/忽略）**通过；比SS2022阶段2097新增46项：geodata21、config5、DNS7、core5、rules3、API1、provider1、app2、inbound1。最终gate与Release均退出0，见 `target/geosite-stage-check-final.log`、`target/geosite-stage-check-final-exit.json`、`target/geosite-stage-release-exit.json`。不把只写完测试、定向通过或Go-only预检当作全量/真实互通结论。
- 最终 `python3 -Werror -m unittest discover -s tools -p 'test_*.py'` **603项中602通过、1失败，退出1**。失败为未修改的 `test_supervisor_hold_supports_integer_only_sleep_and_reaps_it_on_term`，在其启动辅助程序后原3秒等待内未发现helper.pid，尚未进入验证TERM回收阶段；原始log没有证明具体进程/调度/文件阶段根因。只运行一次带诊断的该单项，1项通过、`original_failure_root_cause_proven:false`；这不解释、关闭或替换整轮失败。本批未为取绿改变等待、并发、断言或重跑整套，不能称Python全绿。证据为 `target/geosite-stage-python-final.log`、`target/geosite-stage-python-final-exit.json`、`target/geosite-stage-tun-diagnostic/result.json`及同目录诊断记录。
- 新 `tools/geosite_interop.py` 用相同合成protobuf与固定Go默认succinct执行真实Rust/Go二进制，**146组共同成对场景通过、0失败**，另 **2项Rust策略通过**（缺失/损坏资源拒绝启动）。TCP45、HTTP CONNECT45、SOCKS UDP45、DNS11，结果见 `target/geosite-stage-native-geosite-result.json`；该146为pairs，不能再按两端各146重复统计。覆盖Full/Domain/Plain/Regex、大小写、标签界、前导/尾点的入口范围、IDNA/Unicode文字、正则类/ASCII Perl classes/word boundary/inline flags、首匹配规则、属性AND与false/整数0、类别反选和字面bang属性，以及DNS policy前后块/逗号OR/proxy/direct-follow/活动fallback。只用本地marker/echo/DNS与合成配置，不读取真实订阅或数据库，不连接真实节点。
- TCP SOCKS/HTTP场景账本要求零目标DNS，UDP使用可由DNS表达的目标并要求一次实际A查询、正确IP回复source，REJECT的UDP要求零DNS；**UDP前导点不在该原生范围**。HTTP沿真实authority路径验证，SOCKS TCP/UDP与HTTP的规范化边界分列，不从低层matcher直接推导全部入口行为相等。core另用本地DNS请求计数0验证GeoSite路由不解析目标；DIRECT实际拨号可能创建resolver对象，创建对象不等于发起查询，不以OnceLock为空替代网络证据。
- 同一Release完成14工具全部有效、退出0，输入与二进制哈希复核、子进程重试0：旧工具 **824项逐端严格断言、33项Rust策略**，独立GeoSite **146组共同对照/2策略**，fallback **64组共同对照**。三种单位保持分列，GeoSite/fallback pairs不加入824。详见 `target/geosite-stage-native-summary.json`；Go仍固定ac017cdd和SHA `a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e`。主机Release **13,850,640B**，较SS2022的13,369,248B增加481,392B，SHA `3449f2137fd089833a2c2ae270118f6c85cc2c4fc3e1135dd7f36808549251a7`；不据此推断musl体积或设备RSS。
- Go-only首轮93个计划场景中47通过/46失败，原错误属性反选预期、Plain/Regex原串大小写、leading-dot及UDP来源/DNS判据与实际Go合同不符，原始结果保留于 `target/geosite-stage-go-preview-summary.json`及first-failures目录。审查固定Go源码后修正oracle：`@!key`是字面key、`!category@key`才反选筛选后集合，明确原串/入口规范化，并核对真实UDP来源及查询计数。v2 **101通过/0失败**、扩展HTTP后的v3 **146通过/0失败**仅为Go预检，不与最终146对照重复累加，也不以错误预期改生产语义。
- 库回归先证实 **36通过/3失败**：Unicode类别EqualFold首条选择、leading-dot与wildcard末端所需输入；修复为Go EqualFold/首匹配及精确DomainSet分支后，geodata **39通过/0失败**。另有HTTP/UDP FQDN两个新增回归先 **0通过/2失败**，修复入口尾点规范化后，最终workspace含新增inbound/app三项均通过。HTTP wire Host保持原值，路由身份规范化；没有修改原串matcher或TLS证书身份合同。red原文见 `target/geosite-stage-library-red.log`、`target/geosite-stage-fqdn-red.log`，定向后结果见 `target/geosite-stage-targeted.log`及最终gate。
- 中途定向八库有一项core测试误以 `state.resolver.get().is_none()`代表无DNS，DIRECT创建resolver后该断言失败；改为本地DNS计数0的更直接证明，最终通过。首轮完整gate另有旧config测试仍期待GeoSite Unsupported，在新功能正确接受时失败；改为两角色accept、selector精确收集与Debug脱敏，其他无效域名/身份/容量断言保留，缺显式proxy nameserver另明确验证为Validation。未跳过或放宽目标能力边界，原失败保存在 `target/geosite-stage-targeted.log`及 `target/geosite-stage-first-failures/`。
- regex仅支持已审计Go公共语法子集，不支持Unicode properties等越界语法；不能由146组合成库推导完整Go正则/全量真实GeoSite.dat兼容。Plain/Regex默认原串case敏感，Full/Domain用Go单标量lower；类别/key按EqualFold，多个属性key为AND，false/整数0算存在，`@!key`不表示属性反选，空host不被 `!` 命中。源64MiB、保留32MiB、64selector及PikeVM预算见架构；保留预算不是RSS/编译峰值。
- 相关geodata/rules/rule-provider/config/DNS/core/API/app八个library的 **ASan/TSan各1324项（8 suites、0失败/忽略、0诊断）**通过，两次Cargo最终退出0；见 `target/geosite-stage-asan-exit.json`、`target/geosite-stage-tsan-exit.json`和对应log。环境快照中ASAN_OPTIONS/LSAN_OPTIONS/TSAN_OPTIONS均为空、RUST_TEST_THREADS未设置；没有使用suppression、降低并发或重试取绿，见对应 `*-environment.json`。范围为这八库，不等于全workspace目标、所有C/汇编插桩或设备sanitizer。本轮无诊断不解释或关闭前批errno报告，Python未归因失败仍保留，不能称本批所有验证全绿。
- ARM64 musl构建退出0，静态ELF **13,716,456B（约13.08MiB）**、machine183、无PT_INTERP/PT_DYNAMIC；较SS2022的13,220,888B增加495,568B，SHA `ea750ef40879dd1f450690c6030cc435113c8833e96ff9ce5807bdebe0132e6a`，见 `target/geosite-stage-musl.json`。运行时依赖树仅Tokio1.54.1，无额外runtime；新增锁定prost0.14.3/derive0.14.6、regex-automata0.4.18、regex-syntax0.8.11，证据为 `target/geosite-stage-runtime-tree.json`。体积不代表设备RSS、内存/CPU或真实库性能验收。
- 本批无SSH、设备部署/切换、GeoSite设备功能/内存/CPU/长稳、生产Nikki/LAN或真实库验收。classical provider GEOSITE、fake-IP GeoSite filter、自动下载/更新、loader选项、mph、GeoIP.dat与其他迁移缺口保持未开放；历史TSan事件及本次Python失败均未因其他通过结果关闭。汇总目标为 `target/geosite-stage-acceptance.json`，独立归档目标为 `target/accepted-geosite-ea750ef40879/`；具体归档完成状态由最终汇总记录，文档不以目标路径代替产物存在证据。


## Fake-IP GeoSite：主机功能验证与未通过项（2026-11-13）

- 接线与合同：`fake-ip-filter` 接受 ASCII 忽略大小写的 `geosite:` 前缀；第一段冒号 payload 按逗号 OR，额外冒号后的内容沿固定 Go `parseDomain` 忽略。普通 wildcard 与 GeoSite 先 OR，再应用 blacklist/whitelist；raw selector 保留并与规则/policy/活动 fallback 合计最多64个。每条完整源文本253B、1024条上界不变。仅启用 Fake-IP 时绑定资源；normal/redir-host 不要求文件，但启用 DNS 的 malformed selector 仍严格拒绝，不宣称等价于 Go 对 inactive 配置的全部容忍度。禁用 DNS 沿原惰性合同。
- 生命周期：资源绑定先于 pool 继承/load/flush；缺库、缺编译 selector 或坏库使启动/候选失败，不把资源错误视作不命中。同一范围重载共享 live pool 的映射/游标，独立 filter/catalog/client response cache；已分配 hostname 新近排除时转真实 DNS，但原 reverse mapping 保留，以后恢复合成复用旧地址。同名 dat 替换及失败候选不影响现役 catalog 或未保存映射。上述重载/资源/缓存边界由主机 Rust 用例覆盖，未计为 Go 原生 reload 互通。
- 测试先行与修正：配置 RED 6通过/5失败，旧门禁拒绝新 GeoSite 场景；匹配器测试先于实现编写，新 API 缺失的静态 RED 不称为已执行测试。定向首轮出现2项新测试超时，已由 Hickory `Name::PartialEq` 的 FQDN 标志及 strict echoed-question 比较定位：仅测试请求补根尾点后41项通过，未修改生产比较/deadline。首轮 gate 的进程信号夹具收到 WouldBlock，独立本地套接字诊断确认 Darwin 接受 O_NONBLOCK；显式 blocking 后保留原3s、TERM/INT与所有断言，定向及最终门禁通过。原始日志、源码快照和诊断均保留。
- 集中主机结果：最终 `./build.sh check` **2169项/58 suites/0失败或忽略**；`python3 -Werror -m unittest discover -s tools -p 'test_*.py'` **619项通过**；Release 与 ARM64 musl 构建通过。新 native **88组 Go/Rust common pairs**（DNS86/TCP2）：A 黑白名单、四类域名/属性/反选/OR，以及 AAAA/TXT/HTTPS/SVCB 上游计数；真实 SOCKS 使用实际分配 Fake-IP，恢复域名后匹配顶层 GEOSITE marker，零额外 DNS。Go-only预检的88项是观察，不重复加进paired；额外冒号、空属性片、资源失败与 pool 交接未列入这88项。单独本地主程序CLI5项证明 `-t` 不加载资源，缺失/损坏库错误先于占用端口的绑定；normal/redir test-mode不读取坏的未使用库。
- 扩展原生回归**未全通过**：15工具中，新Fake-IP88组、既有GeoSite146组/2项Rust策略、fallback64组均通过；其他工具共**823项严格通过/1项失败，33项策略通过**，与成对场景不混加。失败为 `ss2022-library/2022-blake3-aes-256-gcm/rust/eih-7/tcp-large-banner-half-close-and-http`，既有Go库夹具在就绪前退出（本工具116严格通过/1失败、6策略通过）；现有夹具丢弃stdout/stderr，原因未证明，未改并发、重试或重跑以换绿。
- Sanitizer **分列**：相关 config/dns/core/app 四库 ASan **1060项通过、无诊断、exit0**。TSan **1058通过/2失败、2处errno竞争、exit101，未通过**；失败是 `generation_resources::prepare_cancel_tests::cancellation_waits_for_the_started_blocking_initialization_before_cleanup` 的 Elapsed，以及 `runtime::tests::http_connect_fragments_and_early_payload` 的日志资源校验错误。原始报告保留；相同errno类别的历史独立复现不等于解释了本轮失败，也未新增豁免、延长限时或关闭既有事件。
- 夹具修复独立提交 `66bbdcd`：synthetic timer在创建helper前安装TERM handler，pending TERM在child归属确定后回收；3阶段确定性RED各失败后修复通过，启动失败在清理前保存有界文件/owned进程证据。当前619项通过及该修复**不证明前批603项中缺helper.pid的原因**。部署后本地接管必要条件检查另见提交 `fa74512`；本功能批次按用户要求不部署、不重启Nikki。
- 产物：host **13,850,784B**，SHA256 `4572b70c1b284c85d10b3298c0c86dd6abb726ebf2771c0c0270090bd80f50f3`；ARM64 musl **13,717,240B**，SHA256 `644b5c314500ec42809f3c12b11dc5037a3a758287287c23d481cd8a88c16e84`，ELF机器183、无PT_INTERP/PT_DYNAMIC，比前批增加784B。构建成功不算设备功能、内存、CPU、吞吐或长稳验收。本批未接线rule-set filter/rule mode/classical provider GEOSITE/下载/mph/IPv6 Fake-IP；整体迁移目标仍active。

汇总：`target/fakeip-geosite-stage-acceptance.json` 的 `all_verification_green=false`；冻结源码、二进制及原始报告归档为 `target/accepted-fakeip-geosite-644b5c314500/`，独立审查以实际manifest成员及内容哈希为准。


## 实现质量 review 批次（2026-11-14）

完成五项 review 结论，功能与边界见 ARCHITECTURE.md 同名节。WS 独立并发握手实际 RED 为19通过/4失败，修后23通过；已接纳后的容量/PATCH拒绝为0通过/2失败→2通过；DNS解析差异为3通过/3失败→6通过。诊断字段/动态key预算的原始RED、初轮Clippy和补充位置断言失败均保留。位置用例现明确验证原基线没有位置，不制造位置；原始故障复现断言未弱化。

最终v2冻结输入673项源码/manifest/脚本，门禁2205通过/61套件/0失败或忽略；Release通过。六库为config、transport、DNS、core、app及新endpoint叶库，ASan/TSan各1259通过/6套件，无诊断、无豁免、未降低并行或延长断言期限。初步v1结果不计入最终v2总数，不以本轮绿色关闭历史失败。

| 原生工具 | 本轮通过范围与计数单位 |
| --- | --- |
| Trojan/WSS | 52项逐端严格断言，另2项Rust策略 |
| HTTP reload | 9组Go/Rust共同场景（18项逐端断言），另6项Rust策略 |
| SIGHUP reload | 4组共同场景（8项逐端断言），另1项Rust策略 |
| file log reload | 4项Rust-only场景 |
| UDP | 61项逐端严格断言 |
| DNS | 190项逐端严格断言 |
| DoT | 9组共同场景（18项逐端断言） |
| DoH | 10组共同场景（20项逐端断言） |

CLI额外3项：坏YAML、缺失配置文件重载各只产生一次带stage/field或io-kind的安全事件，旧SOCKS服务继续可用，SIGTERM有序退出且stdout/stderr无运行日志；这是3项场景/2条故障事件，非独立严格ready屏障。所有网络端点及信任材料均合成且本地拥有，没有真实订阅/节点。Python设施未改变，本轮未重跑；此前619通过不重复计为本轮结果。

主机Release 14,017,040B，SHA256 `2494c76a75725a561ff715cd347889c0a0a9db09290170629aa3ed0bc4bcc37d`；ARM64 musl **13,880,688B（约13.24MiB）**，SHA256 `ebb90276a6a01ff92765f6ea20b728236c2080f34b066dd6f4d78e16ade6d69a`，ELF machine183，无PT_INTERP/PT_DYNAMIC。musl相对前一Fake-IP产物增加163,448B，是整批差值，不归因于单个依赖。

证据为 `target/quality-review-stage-v2-{gate,release,asan,tsan,cross}.log` 与对应exit、native-summary、cli-result及acceptance.json；原始RED和v1结果位于同目录独立前缀，未覆盖。归档 `target/accepted-quality-review-ebb90276a6a0/` 保留源码、文档、二进制、脚本和原始结果。

**范围限制**：仅当前批次所选检查通过。历史Fake-IP TSan两项失败/两处errno报告、SS2022 Go库fixture提前退出及更早TUN helper.pid失败仍未证实根因；不得用本轮绿色宣称它们已修复。本轮没有SSH、Nikki切换、部署或OpenWrt运行验收；完整功能迁移和生产接管仍未完成。后续架构建议仅记录，没有混入本轮实现。


## 同代 DNS/代理 TLS 复用（2026-11-14）

复用现有 `TlsClient` 的七个 Arc 配置；新增 core 的 owned factory 初始化入口及 DNS 纯需求查询，不增加配置字段、依赖或运行时任务。仅 core 管理的代理与加密DNS共享，health/API/provider保留各自owner。普通TLS/WS/Vision/Reality的连接实现沿用既有代码，不把本轮结果外推成全部TLS只读一次根库或历史变慢原因已定位。

测试先行：三组旧API实际RED为0通过/3失败，复现需求未汇总、DNS忽略本代测试CA、DNS忽略缓存TLS错误；后续五组工厂契约测试写于实现前，未宣称它们在旧API上运行过。中间集中检查app为2通过/2失败，严格复现StageDns而非StageTls；core为6通过/2失败，原因是两个routed=true夹具漏了respect-rules必需的显式bootstrap。补为owned UDP端点并新增WouldBlock断言，原routed=false复现断言未放宽；完整原日志和源码快照保留。

最终新增12组（core8/app4）定向通过，工作区2217通过/61套件/0失败忽略。验证覆盖全部六种合法加密DNS上游角色的TLS需求、禁用/普通/Reality三态、借用factory零/一次执行、8线程并发成功/失败缓存、初始化顺序不覆盖CA、不同运行代不同CA、使用skip代理profile后的真实DoH仍验证、DoT真实初始化接线、TLS失败前缓存保护、失败候选保旧池/缓存、GeoIP/GeoSite优先级及预取消。模板工厂计数证明客户端初始化次数，不是native库内物理文件读取次数或性能基准。

最终四库为transport、DNS、core、app，ASan/TSan各1090通过/4套件，无报告、无抑制、没有降低并行或延长原断言期限。Release与ARM64 musl构建通过。Python设施未修改、未重跑，旧619项不计为本轮结果。

| 本地原生工具 | 本轮通过数量与单位 |
| --- | --- |
| TLS | 25项严格互通用例（Rust frontend14/Go frontend11） |
| DoT | 9组共同场景，18项逐端断言 |
| DoH | 10组共同场景，20项逐端断言 |
| DNS reload | 6组共同场景，12项逐端断言；另3项Rust策略 |
| HTTP reload | 9组共同场景，18项逐端断言；另6项Rust策略 |
| SIGHUP reload | 4组共同场景，8项逐端断言；另1项Rust策略 |
| Trojan/WSS | 52项逐端严格断言；另2项Rust策略 |
| DNS | 190项逐端严格断言 |
| UDP | 61项逐端严格断言 |
| file log reload | 4项Rust-only场景 |

TLS工具的CA及OpenSSL材料仅在临时目录中合成，受控SSL_CERT_FILE/SSL_CERT_DIR仅给三个Rust verified-root子进程；不修改系统信任，不连接真实节点。DNS reload原生工具覆盖普通DNS/Fake-IP；加密DNS的不同代CA隔离由core真实TLS测试证明，不冒充Go加密DNS重载共同验收。CLI另3项验证安全单次重载事件、旧服务继续可用与正常TERM；其就绪观察不是严格协议ack。

主机Release 14,017,088B，SHA256 `9771878efb4567b89b4d4209a143b7260fbac4a5aa7e98e81e274269a00db932`；ARM64 musl **13,880,496B（约13.24MiB）**，SHA256 `6017a73df7f3ee9a048a70a3cc881a72c5dd9da7215d78cf95898bb1e54e1c60`，ELF machine183、无PT_INTERP/PT_DYNAMIC。musl相对前批仅减少192B，不以这个差值推导运行内存收益。

最终证据为 `target/shared-tls-stage-{focused,gate,release,asan,tsan,cross}.log` 与各exit、native-summary、cli-result及acceptance.json；源码冻结675项。原始RED、排序RED和夹具失败均独立保留，未覆盖或以盲目重跑关闭。
归档 `target/accepted-shared-tls-6017a73df7f3/` 保留源码、二进制、原始结果和执行脚本。

**范围限制**：仅当前批次所选验证全绿；历史Fake-IP TSan失败/errno报告、SS2022 Go fixture就绪前退出及TUN helper.pid原因仍未证实。没有SSH、部署、Nikki切换、真实订阅/节点或OpenWrt运行验收。初始化工厂为可信同步代码，不可重入同snapshot的TLS/DNS初始化；公开接口约定见ARCHITECTURE.md。目标继续保持active，完整功能迁移与生产验收未完成。


## Fake-IP rule-set 黑白名单（2026-11-14）

功能覆盖和资源契约见ARCHITECTURE.md同名节。支持prefix大小写、raw provider names、逗号OR/首colon、domain/classical及既有格式/发布器；IPCIDR provider和rule模式仍拒绝。构造先验证绑定再碰pool，按需single serving pin，动态过滤不缓存，旧reverse保留至正常淘汰。

测试先行原始三库RED为config2通过/3失败、core0/4、DNS0/6，共2通过/13失败；初步实现17项通过后，独立审查补出的inactive65条引用一致性测试实际0通过/1失败，修复纯语法/活动绑定分层后18项集中通过。旧拒绝清单只将现已合法的rule-set引用换成malformed空payload；旧bool断言仅按Result接口精确unwrap，没有放宽条件。额外filter绑定用例计入最终门禁，全部原日志/输入留档。

最终 `./build.sh check` 2236通过/61套件/0失败忽略，Python636通过（新增工具设施17项），五库ASan/TSan各1287通过/5套件/无报告，无新豁免或并发/期限放宽；Release与ARM64 musl通过。Rust gate冻结678项（排除并行开发的两新Python）；Python/native前另冻结2项，最终680源输入联合一致。门禁初次focused动作因已有独占日志而在spawn Cargo前退出，改新phase名后运行；未覆盖先前17通过证据。

| 原生工具 | 本轮数量与单位 |
| --- | --- |
| 新Fake-IP rule-set | 27组共同场景（54项逐端场景）；另5组启动拒绝（10项逐端）和1项Rust保旧策略 |
| Fake-IP GeoSite回归 | 88组共同场景 |
| provider TCP | 34组共同场景，68项逐端断言；另4项逐端策略检查（Go/Rust各2项） |
| provider UDP | 12组共同场景，24项逐端断言；另2项Rust策略 |
| 普通DNS | 190项逐端严格检查 |
| DNS reload | 6组共同场景，12项逐端；另3项Rust策略 |
| HTTP reload | 9组共同场景，18项逐端；另6项Rust策略 |

新工具provider仅由DNS filter引用，避免RULE-SET路由掩盖加载接线；覆盖MRS、空domain、原名/Unicode、Classical TCP/UDP与三种零端口元数据、HTTP add/remove、interval0暖缓存不fetch、500失败保cache/metadata和兼容reload。27组中每组可含多次wire检查，不能把组数当数据包数。CLI另3项验证单次安全故障事件、旧服务可用与TERM；ready观察不等于协议ack。

### Go内存池重载观察与Rust强策略

最初完整Go预跑26通过/1失败，其reload错误仅operation-failed；两次增加阶段/地址证据的单案例诊断均保留原NE断言且退出1。后者实际抓到old=fresh=198.18.0.4，新分配前old→HIT，新分配后old→MISS且0DNS。固定Go ac017cdd源码的memory store CloneFrom只复制LRU、不迁移offset/cycle，可解释现象；具体fresh hostname没有sink ledger，不能把源码推导说成已抓取主机名。范围仅store-fake-ip:false，不称Go bug或外推持久化路径。

校正工具的比较前提后，完整独立Go v2基线27组/5拒绝通过并固定该重用观察；paired按相同Go SHA、合同版本、完整labels和oracle核对。共同reload已明确命名filter-preallocation-reverse；原fresh!=old断言仍为必须执行的Rust强策略，并增加fresh后old→HIT、fresh→MISS，两者0DNS。原Go noncollision依旧false，绝未计成共同通过或说原强断言已修复。同名real↔fake缓存两组以及Go游标一组均独立观察，不混入共同通过；缺观察、观察变化或Rust策略缺失都失败。

主机Release 14,033,696B，SHA256 `3d0da76c349eb5c0dd8a3e6bd6163d48edf31ae204ec27a8da7dc920ff335aba`；musl **13,888,704B（约13.25MiB）**，SHA256 `605563138bd80d3a14bf144b9ecaf7e6236049d269c8c11bfbffe5c6a07fcd00`，ELF machine183，无PT_INTERP/PT_DYNAMIC。比前批增加8,208B，是整批差值，不据此推导RSS。

证据为 `target/fakeip-ruleset-stage-*`：原始RED、inactive-limit-red、Go preflight失败及两次diagnostic、源码/合同审查、focused-final/gate/python/release/asan/tsan/cross、七工具native-summary、CLI及acceptance；归档 `target/accepted-fakeip-ruleset-605563138bd8/`。

**范围限制**：当前修正后所选合同通过，原Go更强前提的失败和既有历史TSan/SS2022/TUN helper.pid未被抹去或关闭。无SSH、部署、Nikki切换、真实订阅/节点或OpenWrt运行验收。rule模式、IPv6 Fake-IP、动态代理成员、地理库下载及完整生产接管仍需后续迁移/验收，目标保持active。


## DNS 纯编译计划复用（2026-11-14）

core 保留 `CompiledDns`，资源准备直接绑定同一计划；已解析端点、policy、Fake-IP 与 fallback 匹配结构可复用，clients/cache/budget/停止状态仍按实例独立。保留独立公开入口校验、disabled fallback 惰性、normal/redir 活动资源边界、全局 GeoSite64与原 policy 存储预算。无新增配置、协议支持、依赖或后台任务；rule filter mode 继续拒绝。

新增17组测试：12组完整计划/绑定，3组policy分层，2组filter纯计划。初版定向DNS/core为464通过；最终 `./build.sh check` **2253通过/61套件/0失败忽略**，fmt与Clippy通过。首轮全量在编译阶段遇ENOSPC且退出记录也无法写入；确认Cargo结束后仅清理可重建debug incremental和最旧rcgu.o对象，保留源码、二进制、日志和归档，原输入恢复门禁通过。独立审查随后补强同一角色缓存测试的右侧proxy/direct查询及关闭后新查询，最终源码再次通过门禁；前版输入、测试与日志分别留存。冻结最终682项Rust/manifest/tool输入。没有宣称新增API在旧实现上运行过RED。

Release和ARM64 musl构建通过，ASan为DNS/core/app三库 **945通过/0失败/无报告**。**完整同范围TSan未通过：944通过/1失败/1处errno竞争报告**；失败为既有 `geoip_resources_are_loaded_from_explicit_directory_and_shared_by_runtime` 在日志路径验证阶段返回错误，报告涉及std metadata读取errno与另一测试目录清理时set_errno。原始IO kind未在panic中保留，不能据此认定误报、具体泄漏或与历史报告同根因。保存原始失败二进制与日志；同一二进制的单个exact诊断1通过/480过滤，只证明单跑未复现，不关闭完整失败。未增加抑制、放宽断言、降低完整验证并行或用重试覆盖原结果。

额外 std-only 诊断使用同一nightly、真实 `-Zbuild-std` 插桩与原TSan选项，固定8 lanes×256轮；无mihomo或第三方crate依赖。live线程的8个errno地址不同、sentinel异常0，但文件系统线程轮换复现3处errno/set_errno报告及1次missing metadata被分类为Uncategorized/errno25，原进程signal6（记录exit -6）。同源码、同nightly build-std及相同参数的无sanitizer对照单次退出0、异常0。它证明项目代码并非独立复现该签名和实际错误分类所必需；不能据此称误报、判定具体toolchain/runtime组件、证明仅TSan触发、证明原GeoIP失败与其同因或关闭历史报告。复现源码、Cargo manifest/lock、原始日志、两个诊断二进制、stdlib errno源码与工具链身份一并保存，诊断未改动生产实现。

| 本地原生工具 | 本轮数量与单位 |
| --- | --- |
| Fake-IP rule-set | 27组共同/54项逐端；另5组启动拒绝/10项逐端及1项Rust强策略 |
| Fake-IP GeoSite | 88组共同场景 |
| provider TCP | 34组共同/68项逐端；另4项策略（Go2/Rust2） |
| provider UDP | 12组共同/24项逐端；另2项Rust策略 |
| 普通DNS | 190项逐端严格检查 |
| DNS reload | 6组共同/12项逐端；另3项Rust策略 |
| HTTP reload | 9组共同/18项逐端；另6项Rust策略 |
| DoT | 9组共同/18项逐端 |
| DoH | 10组共同/20项逐端 |

九工具全部退出0；CLI另3项检查安全重载诊断、旧服务继续可用及TERM。临时编排汇总器将DoT结果字段误写为common_strict_groups，原DoT已退出0；保留KeyError及原脚本，按真实common_strict_cases9/strict18核对并采用原结果，仅继续未执行的DoH与CLI，没有重跑成功工具。Go rule-set memory cursor与原noncollision=false观察沿用前批独立完整Go基线，未改判共同成功。Python设施未改动、未重跑，不重复计入旧636项。

主机Release 14,033,920B，SHA256 `fbc82dc8291a980543f983e840c678b81ab95249d5d9667b8db73657f19de403`；ARM64 musl **13,893,264B（约13.25MiB）**，SHA256 `dccc9b41b4bf860f011977121fd92c0f45482bd112209a292a93b193ac9e18e5`，ELF machine183、无PT_INTERP/PT_DYNAMIC。比前批musl增加4,560B，不据此推导运行内存或启动延迟收益。

证据前缀为 `target/dns-compile-stage-*`，包含原ENOSPC日志、v1与最终输入/门禁、source/native独立审计、原TSan失败及exact诊断、九工具原始结果、CLI和二进制身份。**本批不标为全绿**；历史TSan、SS2022 Go fixture及TUN helper.pid问题仍未关闭。没有部署、SSH、Nikki切换、真实订阅/节点或OpenWrt运行验收，完整迁移目标保持active。

本批归档为 `target/staged-dns-compile-dccc9b41b4bf/`；使用 staged 名称明确保留 TSan 未通过状态，非全绿验收归档。


## Fake-IP 有序 rule 模式与有界正则（2026-11-14）

`dns.fake-ip-filter-mode: rule` 复用 `CompiledDns` 的纯编译、资源绑定与运行代生命周期，支持 DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD、DOMAIN-REGEX、DOMAIN-WILDCARD、GEOSITE、RULE-SET、MATCH。首命中取 fake-ip/real-ip 动作，无命中或空列表默认 fake。RULE-SET/GEOSITE 为单 payload，保留名称大小写和冒号的字面意义，不采用 classifier 的逗号 OR；普通规则按 Go 保留 wire 查询大小写，只将 payload 小写，REGEX 默认 ASCII IgnoreCase。Classical provider 的普通三类规则仅在新 rule-filter 上下文采用该语义，既有 routing/policy/黑白名单及 domain/MRS provider 不变。

规则最多1024条、每条4096B、合计1MiB；active provider最多64项，GeoSite并入既有全局64 selector上限。绑定全部资源先于 Fake-IP pool/persistence IO，即使第一条 MATCH 已决定全部流量，后续坏规则和缺资源仍拒绝。每次查询最多固定一次 serving provider catalog，并在返回/真实DNS await/分配前释放；两个固定64槽 memo 只在本查询使用，同一 provider/GeoSite 只匹配一次，资源更新不被跨查询缓存掩盖。资源失败和正则越限不当作 nonmatch 或降级到真实DNS。normal/redir-host 仅校验过滤语法与正则 profile，不绑定过滤资源或应用 active 引用64限制；disabled 保留惰性。

`mihomo-regexp` 是基于 fancy-regex 0.16.2 的受限叶包，复用已锁定的 regex-automata/regex-syntax，仅新增 bit-set0.8.0/bit-vec0.8.0。没有第二运行时、线程、动态编译或 TLS/DNS 依赖。immutable bytecode/NFA 共享，每次绑定独立 cache/scratch，空 catalog 不分配运行期 mutex/cache/scratch；64式、4KiB/式、AST1024节点/深32、16捕获/16委托、compiled总4MiB、cache512KiB、scratch256KiB、单式1M/查询4M weighted work边界见 ARCHITECTURE 和 crate README。仅接受 ASCII DNS presentation≤1024B、无literal LF/CR；支持常用后向引用、lookaround、定宽lookbehind、atomic及量词/断言内capture，拒绝Unicode原文/超ASCII escape/properties、变长lookbehind、条件/平衡组、混合编号、重复命名以及forward/open/self reference。不是完整 regexp2，也不把计算预算视为 wall-clock deadline 或外部provider算法计量。

固定 Go 原生语法/大小写/presentation 探针先建立合同；新增配置10组、有序过滤7组、运行时6组及transport key1组测试，regex与VM边界测试另行覆盖。原始 native paired 第一次为74共同、12拒绝通过，Rust策略9通过/1失败，失败为 `^\1(a)\.discovery\.test$` 未按合同退出1。保留原JSON/log、源码指纹和host/musl二进制，不通过放宽工具断言消除失败。随后先补两组引用回归，再于优化前按源顺序追踪已闭合capture，拒绝forward/open/self，保留量词、断言、嵌套与分支中的合法后向引用。独立只读审查核对 parser编号与group0优化顺序。新增两组未在旧实现单独运行RED，原生失败是既有缺口的实际证据。

其他资源审查修复包括：两种numeric `\k`形式的引用ID在backend BitSet分配前受限；重复后向引用的width传播使用checked加乘防溢出；重复外部引用的查询级memo避免1024条规则重复扫描。没有执行未修复的大ID输入，未降低断言或扩大sanitizer豁免。vendor原始crate归档和10份逐源SHA均已独立核对，原始依赖unit suite作为来源保留但未执行，不能称上游suite通过。


最终 `./build.sh check` **2298通过/62 suites/0失败忽略**，fmt与Clippy通过。相关 regexp/config/transport/DNS/core/app 六库 **ASan、TSan各1349通过/6 suites/0失败忽略/0诊断**，两次Cargo均exit0；nightly重建std、RUSTFLAGS/RUSTDOCFLAGS一致，ASAN_OPTIONS/LSAN_OPTIONS/TSAN_OPTIONS为空，RUST_TEST_THREADS未设置。不是全workspace sanitizer、第三方C/汇编全插桩或设备验收；本轮无报告不解释或关闭此前errno/GeoIP失败。前向引用修复前的门禁2296、六库ASan/TSan各1347和native失败均保留。Python全量设施652项通过使用本批既有结果；新旧冻结清单的全部Python源码SHA相等，Rust-only修复后未重复运行或重复计数。

| 本地原生工具 | 最终本轮数量与单位 |
| --- | --- |
| Fake-IP rule | 74组共同/148项逐端；另12组启动拒绝/24项逐端、10项Rust策略 |
| Fake-IP GeoSite | 88组共同场景 |
| provider TCP | 34组共同/68项逐端；另4项策略（Go2/Rust2） |
| 普通DNS | 190项逐端严格检查 |
| Fake-IP rule-set | 27组共同/54项逐端；另5组启动拒绝/10项逐端、1项Rust强策略 |
| DNS reload | 6组共同/12项逐端；另3项Rust策略 |
| HTTP reload | 9组共同/18项逐端；另6项Rust策略 |
| provider UDP | 12组共同/24项逐端；另2项Rust策略 |
| DoT | 9组共同/18项逐端 |
| DoH | 10组共同/20项逐端 |

十套本轮工具全部exit0，CLI另3项验证安全单次故障事件、旧服务继续可用及TERM，2个诊断事件、0功能请求重试；readiness观察不算协议ack。新rule共同范围覆盖八类两动作、顺序/default、ASCII高级capture与大小写、Go十进制DNS presentation、GeoSite/MRS/Classical、HTTP更新/500/cache、reload、query types/hosts/inactive。任意binary-label Fake-IP分配不在共同保证内；binary-label共同场景通过real-ip分支验证匹配，未扩展既有pool/persistence的严格hostname边界。

新工具合同为 `fakeip-rule-v2-ascii-regexp-profile`；独立完整Go基线的binary SHA、oracle、74共同labels、12拒绝、3项独立观察和7项regex发现均核对。Go未持久化内存池重载的noncollision=false、地址重用与reverseMISS仍为单独观察，不计共同成功；Rust必须验证fresh不同于old、分配后old→HIT/fresh→MISS且零DNS。只改Rust时复用相同合同/工具/固定Go的完整基线，未将缺失或失败策略改作观察。独立native审计核对全部本轮退出记录、逐项结果、辅助计数、最终binary SHA和703份冻结输入，未借上批通过结果充数。


主机Release **14,184,256B**，SHA256 `28ed4798d2c7b9ceff20195e9a84d39578c301df7b3388af13671917b0304819`；ARM64 musl静态主程序 **14,020,920B（约13.37MiB）**，SHA256 `565cfe1b64031ebb019d443034197ac43b8ed8228d6f899e91eeaa990a5a2e1f`。ELF machine183、无PT_INTERP/PT_DYNAMIC；比前批DNS编译计划增加127,656B，是整批差值，不据此推导RSS或启动延迟。

最终证据前缀为 `target/fakeip-rule-final-*`，包括703份源码/manifest/tool指纹、门禁/Release/sanitizer/cross环境与退出记录、十工具原始JSON/log、CLI、vendor核对、独立native审计及acceptance。修复前 `target/fakeip-rule-stage-*` 原始失败、输入、host/musl二进制和两个原源码的精确SHA恢复副本一并保留；其Python652与完整Go v2基线按不变源码/合同复用。归档为 `target/accepted-fakeip-rule-565cfe1b6403/`。

**范围限制**：本批最终所选合同通过，不能外推完整regexp2、任意binary-label Fake-IP分配、IPv6合成、动态代理成员、GeoSite自动下载、生产负载或OpenWrt运行验收。历史TSan/GeoIP、SS2022 Go fixture和TUN helper.pid未关闭。本轮没有SSH、部署、Nikki切换、真实订阅或代理节点流量；整体迁移目标保持active。


## IP-SUFFIX 与 SRC-IP-SUFFIX（2026-11-14）

按同地址族的末 N 位匹配，保留原地址的host bits，IPv4 0..32、IPv6 0..128；/0仍要求已知同族IP，mapped IPv6 payload不隐式Unmap。复用std IpAddr与XOR/trailing_zeros，无新增依赖/任务/IO。IP-SUFFIX支持src/no-resolve，来源别名支持可选no-resolve，重复/未知参数严格拒绝；参数ASCII忽略大小写及严格性与Go的精确小写/忽略额外参数分列。普通目的规则复用既有惰性DNS，source不解析、no-resolve保留已有IP匹配，classical/外层RULE-SET的src交换及DNS host-only未知IP语义完整接线。API和连接身份保留原payload拼写，provider按固定Rule与payload/target实际capacity计费。

先补11组rules、6组core、2组provider与1组API测试后实现；独立逐位oracle遍历IPv4全部33种/IPv6全部129种位宽，覆盖hostbits、族/mapped、缺失IP、参数拒绝及顺序。core用owned受控DNS验证top-level/classical先前匹配零DNS、实际到达才解析、后续no-resolve使用已解析地址；UDP的命中DROP与fallback DIRECT可区分。资源测试验证预算恰好足够可发布、少1B拒绝，不把IP后缀当CIDR前缀。旧f2785ba二进制实际-t退出1拒绝IP-SUFFIX的RED已保留；新增单元组未在旧实现逐组运行，不宣称全部RED已执行。

Go工具原始预跑第一轮在ready接线发生Candidate.config字符串/字典TypeError，未得到完整矩阵；第二轮完整Go为24共同通过/2失败/4拒绝通过，IPv6非字节命中与真实DIRECT共用的fixture低65位期望有误。独立整数mask诊断显示ffff:ffff:ffff:ffff::1/65低65位为2^64+1，而::1为1。修正命中/DIRECT输入为ffff:ffff:ffff:fffe::1/65，不命中保留与其bit64一位差的ffff；原HIT、MISS和echo require断言未放宽。原两轮log/JSON/source/指纹保留，工具合同升级ip-suffix-v2-owned-loopback；成组新增调用级ready及独立数学oracle设施回归，最终11项定向通过。

最终独立完整Go基线26共同场景、4启动拒绝通过；paired **26组共同/52项逐端、4组拒绝/8项逐端、3项Rust参数策略**通过。marker覆盖SOCKS5/HTTP/UDP、hostbits/非字节/族、src、no-resolve、Classical与外层src交换；24普通行有精确DNS查询ledger（实际解析1次，其余0）。IPv6 marker行只是地址metadata，真实网络路径另由owned ::1 DIRECT与半关闭完整echo验证；API库存及held连接身份各为实际观测。API/owned-direct两行没有另行断言DNS ledger，不能把它们计为零DNS证明；classical允许解析的域名正路径由core受控DNS覆盖，原生矩阵不外推该项。

独立只读审计核对完整标签、Go/Rust二进制SHA、oracle、原始PASS日志/JSON/exit0和708份冻结输入，并确认旧失败false与全部require AST保留。十套既有本地原生回归（Fake-IP rule/GeoSite、provider TCP、普通DNS、旧rule-set、DNS/HTTP reload、provider UDP、DoT/DoH）均在新产物重跑exit0，CLI3项通过；不同单位不混加，逐套计数保留在native-summary。未复用旧工具结果冒充本轮执行。


最终 `./build.sh check` **2318通过/62 suites/0失败忽略**，fmt与Clippy通过；最终Python全量 **663项通过**。rules/rule-provider/core/API/app五库 **ASan、TSan各1052通过/5 suites/0失败忽略/0诊断**，两次Cargo均exit0，nightly重建std、RUSTFLAGS/RUSTDOCFLAGS一致；ASAN_OPTIONS/LSAN_OPTIONS/TSAN_OPTIONS为空、RUST_TEST_THREADS未设置。Rust门禁期间仅Python设施修复并行，Rust冻结清单与最终708份输入对应子集逐个SHA一致，未把变更中的Rust作为同一通过产物。不是全workspace sanitizer、第三方C/汇编全插桩或设备验证，本批无诊断不关闭历史errno/GeoIP等报告。

Release与ARM64 musl构建通过。主机主程序 **14,184,336B**，SHA256 `caa8e2361535dadd00d31144555707194fe662d711d9d3dce0d4a91731513368`；musl **14,023,304B（约13.37MiB）**，SHA256 `8550a07c94758f4e61167abb13184b166dcc5f284649442049259c5cbc4c6eb9`，ELF machine183、无PT_INTERP/PT_DYNAMIC。比前批增加2,384B，不据此推导RSS、吞吐或启动延迟。

证据前缀为 `target/ip-suffix-stage-*`、`target/ip-suffix-rust-stage-*`、`target/ip-suffix-final-*`，包含原RED、两轮工具失败及源码、最终合同/oracle/基线、门禁/Release/Python/sanitizer/cross、十一套原生工具/CLI和独立审计/acceptance；归档 `target/accepted-ip-suffix-8550a07c9475/` 保存源码、日志/身份及主程序，sanitizer可执行文件的原路径与SHA另列，不称归档包含全部测试二进制。

**实用性与后续**：常见显式代理闭环已齐，当前批次后转向架构、诊断和资源实测，不继续追长尾功能。Nikki生产替换仍需外部静态配置/路由接管及当前产物的LAN、IPv6、加密透明路径与长稳验收；proxy-provider与核心TUN自动接管的缺口按实际部署需求决定，不能忽略字段伪装完成。本轮无SSH/部署/真实订阅或节点流量；历史TSan/GeoIP、SS2022 Go fixture与TUN helper.pid未关闭，整体目标继续active。


## 服务退出诊断与首错保护（2026-11-14）

为监听与运行代后台JoinSet按Tokio task::Id登记静态服务身份，区分returned-error、unexpected-return、panic、cancelled。ErrorKind与原source链保留，Display/Debug脱敏；正常停止/退役、health ACK、旧代Interrupted过滤及resolver延后关闭保持。main在最终消费处只记录一次固定service/exit/kind；log桥接增加精确值白名单，不放开任意字符串。源码不增加新依赖/运行时/线程/连接状态，公共接口仅增加只读runtime_failure/RuntimeFailure。

新增19组回归：诊断5、后台owner6、实际serve6、日志桥接2。真实RED包括监听身份1通过/3失败，跨监督器首错0通过/1失败（原PermissionDenied被排空BrokenPipe覆盖）。take_result只转移结果，不提前finish；已观察首错在所有cleanup完成后仍保留。原RED源码、指纹和失败二进制保存。前期两个夹具编译问题（Arc借用/局部Debug测试类型）及普通监听过强unreachable假设造成app477通过/21失败也完整保留；修正兼容分类，未跳用例或放宽断言。另3处旧测试只将直接spawn改为登记helper，原断言不变。

最终app/log定向 **512通过/2 suites/0失败忽略**，`./build.sh check` **2337通过/62 suites/0失败忽略**，fmt/Clippy通过。app/log两库 **ASan、TSan各512通过/2 suites/0失败忽略/0诊断**，均exit0；nightly重建std、RUSTFLAGS/RUSTDOCFLAGS一致，三个sanitizer OPTIONS为空、RUST_TEST_THREADS未设置。不是全workspace、第三方C/汇编或设备sanitizer，不关闭历史errno/GeoIP报告。712份源码/manifest/tool输入冻结；Python源码与上一批逐文件SHA一致，沿用已完成663项结果，本批未重跑Python全量。

独立Release进程的owned IO故障通过：先验证第一次Fake-IP查询成功且真实周期缓存落盘，再将自有缓存路径换成目录、发第二次单次查询；后续周期写失败触发正常status1。core.log只出现1条service=dns-persistence/exit=returned-error事件，stdout/stderr为空，监听端口释放，真实上游fixture零查询。每个功能请求仅一次，无功能重试；测试仅破坏target下自有路径。此证据覆盖周期服务失败，不外推panic hook输出或所有最终flush。CLI另3项安全重载/旧服务继续可用/TERM通过。

原生基础TCP **176项严格检查、1项Go/Rust一致观察**通过，涵盖SOCKS4/5、HTTP、认证、代理链、规则、半关闭及启动/关闭。十一套其他本轮工具中 **10套通过、DoH未通过**：IP后缀26共同/4拒绝/3Rust策略、Fake-IP rule74/12/10、GeoSite88、providerTCP34、普通DNS190、rule-set27/5/1、DNS reload6/3、HTTP reload9/6、providerUDP12/2、DoT9共同均保持各自原单位和辅助断言。

**保留的本轮DoH失败**：Rust10项全通过，Go9通过/1失败，h1-udp-service-a报告Python OSError `[Errno 48] Address already in use`；合计19项逐端通过，strict_failed2含逐端失败和共同完整性各1，共同9/计划10。原日志没有traceback，未定位到具体绑定调用，不能据可能的fixture TCP/UDP分步绑定路径断定原失败同因；未修改工具、重试候选或把该项改作观察，不能称本轮原生全绿。

临时汇总器另有DNS无JSON分支误读上批日志的问题；本轮DNS命令实际已exit0。保留原脚本/report，独立审计仅从本轮新log重建190/0及全部十一套结果，输出新的native-summary-audited，不覆盖原证据或重跑成功工具。审计当时CLI尚未执行，后续CLI由独立exit/result证明，不倒填到原审计。主程序与Go/fixture SHA、全部712份输入核对；所有场景仅合成owned端点。


Release和ARM64 musl构建通过。主机主程序 **14,184,848B**，SHA256 `3d89f55443f3ffb2ef3e298278e4b4632303eef43be7ace75e6ef98b5e4adcaf`；musl **14,035,992B（约13.39MiB）**，SHA256 `30f1aeae809e624367cfb2a2b048b690043ec225bb444ec1d0bbd65ad2f1cb6e`，ELF machine183、无PT_INTERP/PT_DYNAMIC；比前批增加12,688B，不据此推导运行内存或性能。

证据前缀 `target/service-diagnostics-*`，包括RED/初版失败、源码和二进制、最终focused/gate/release/sanitizer/cross、真实IO故障、原生工具及CLI、独立源/native审计与stage-result；归档 `target/staged-service-diagnostics-30f1aeae809e/` 使用staged名称明确保留DoH未通过。最终独立flush仍可能没有服务标签；桥接投影不保证已关闭API的最终事件送达。无SSH、部署、真实订阅/节点、OpenWrt运行或长稳验收；历史TSan、SS2022夹具及TUN helper.pid未关闭，整体目标继续active。

## DNS 准备诊断贯通与实用性收敛（2026-11-14）

本批保持协议和配置接受范围，只完善 DNS 准备失败的静态字段与固定原因码。`CompileDiagnostic` 覆盖完整编译、轻量验证、规则集引用和资源绑定；core 不再将全部失败归为 Unsupported，缓存读取保留 typed metadata，app 的编译/资源重载失败记录 stage/field/code/io_kind。Display/Debug/anyhow 链不保留输入或 backend source；HTTP receipt、失败保旧、惰性配置和绑定先于持久化 IO 的顺序不变。config 修正主/proxy/direct/default/fallback/policy 的 Validation 归属，Unsupported 分类保持。未增加依赖、线程或查询热路径工作。

新增23项成组回归（config7、DNS7、core6、app3），覆盖角色与容量、bootstrap归属、listener-loop、正则不支持/语法/预算、规则集校验、绑定错误及重复缓存读取、anyhow脱敏、typed/file/HTTP来源失败单次日志和旧代继续可用。真实RED为core5项泛化错误失败、资源绑定2项metadata丢失失败；接线首轮暴露5项Debug不含固定code，后续旧listener文案断言改为精确field/reason/code，原ErrorKind和拒绝断言保留。一次构建因ENOSPC中断（连exit记录写入也失败），保留原log及环境失败说明；确认Cargo/rustc退出后仅清理 `target/debug/incremental`，后续关闭增量编译。失败日志及必要二进制另存 `target/dns-diagnostic-retained-failures/`，未覆盖失败取绿。

最终 `./build.sh check` **2360通过/62 suites/0失败忽略**，fmt/Clippy通过。config/DNS/core/app四库 **ASan、TSan各1201通过/4 suites/0失败忽略/0诊断**，均exit0；nightly重建std，RUSTFLAGS/RUSTDOCFLAGS一致，ASAN_OPTIONS/LSAN_OPTIONS/TSAN_OPTIONS为空，RUST_TEST_THREADS未设置。非全workspace或设备sanitizer。716份源码/manifest/tool输入冻结，独立审查逐项核对集合/SHA与最终门禁、新用例标签，未发现弱化断言或扩大配置接受范围。既有Python源码逐文件SHA不变，沿用此前663项结果，本批未重跑其全量。

独立Release进程 **7项通过**：`-t` 对不支持正则、非法正则、缺provider各报告安全field/code；SIGHUP及HTTP各失败一次、各只有1条诊断事件，旧SOCKS仍可响应；随后有效HTTP重载恢复，TERM退出0、日志排空、stdout/stderr为空。所有功能请求单次、无功能重试，仅readiness/event等待。Go/Rust现有DNS重载 **6共同组/3 Rust策略**、HTTP重载 **9共同组/6 Rust策略**通过，均使用当前Release二进制及固定Go `ac017cdd`，Go二进制SHA保持 `a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e`。本批不重跑无变更的全部加密协议矩阵，不将相关范围通过称为全原生回归通过；前批Go DoH端口占用及其他历史失败未关闭。

Release与ARM64 musl构建通过。主机主程序 **14,201,664B**，SHA256 `9721835243df2f9e312d7e7b8bfd57d91901752f51dec70993e7ad88a728fb43`；musl **14,045,840B（约13.40MiB）**，SHA256 `0099c0750b2d42fb9391ae7f19846ac1eb6c2fbae240ea6531bd1972a611969d`，ELF machine183、无PT_INTERP/PT_DYNAMIC，比前批增加9,848B。体积不代表RSS、启动延迟、吞吐或长稳。

证据为 `target/dns-diagnostic-*`，包括原RED/中间失败、冻结清单、完整门禁与sanitizer环境/日志/退出记录、独立进程及Go重载结果、独立审查及stage-result；归档 `target/accepted-dns-diagnostic-0099c0750b2d/`。常见静态代理配置已具备主要功能，下一阶段优先共享启动/重载监听计划，再评估按角色TLS材料共享与DNS成本实测。动态proxy-provider、核心TUN自动路由及当前设备长稳仍是独立缺口。本轮无SSH、部署、真实订阅或节点流量，整体迁移目标继续active。

## 共享常规 TCP 监听计划（2026-11-14）

`tcp_listeners::Plan` 用固定 Mixed/HTTP/SOCKS 槽位统一启动编译/绑定、重载准备和兼容检查；角色转换复用原枚举。General 的固定资源策略改为穷尽字段分类，保留原始 LAN/bind 比较、透明入口 guard 和独立 TUN 派生；不增加依赖、任务或逐连接工作。修复旧 `-t` 接受重复常规端口的缺口：启动及纯校验在必需资源 IO 前返回 InvalidInput；正常 HTTP force=true 重载重复地址为400，force=false仍先保留当前监听。合法但已占用的端口通过纯校验，真实绑定继续 AddrInUse/回滚，未扩大透明重绑能力。

新增7组Rust合同测试，修复前真实RED为4通过/3失败（纯校验错误接受、启动先发生资源错误、重载错误分类）。其余旧测试仅迁移计划入口，原地址/角色/拒绝断言保持。最终 `./build.sh check` **2367通过/62 suites/0失败忽略**，fmt/Clippy通过；717项源码输入集合和SHA由独立审查核对，新7项逐项通过。

app **ASan508通过/0失败忽略/无诊断/exit0**；**TSan507通过/1失败/1处errno竞争/exit101，未通过，末尾SIGABRT6**。失败为既有 `log_sink_reload_tests::sink_open_failure_after_cache_apply_restores_provider_selected_and_runtime`，发生在 Fixture::new 的日志资源准备，尚未进入故障注入或新Plan路径。报告的4B读来自std errno→metadata，写来自已结束的另一测试线程set_errno→Directory::drop→remove_dir_all；两fixture为独立mkdtemp。此证据与线程存储/运行时建模问题相容，但不足以认定误报、排除调度影响、证明同目录销毁或与历史std-only报告同根因。原stat路径、原始errno/kind未保留在panic中，根因仍未确认。新增7项在原完整TSan均通过，不能代替整库通过；保留失败二进制/日志/环境/输入和只读分析，未重跑、抑制、降低并发或放宽断言。两次sanitizer均nightly重建std、RUSTFLAGS/RUSTDOCFLAGS一致，ASAN_OPTIONS/LSAN_OPTIONS/TSAN_OPTIONS为空、RUST_TEST_THREADS未设置，非全workspace或设备插桩。

独立Release进程 **10项通过**：三对角色重复被 `-t` 拒绝，所有合法端口被夹具占用时 `-t` 仍通过；三次HTTP force=true重复配置各400并保留旧监听，force=false忽略请求绑定字段，有效重载随后恢复，TERM排空且只记3条拒绝事件。Go/Rust基础TCP **176项严格检查/1项一致观察**，HTTP重载 **9共同组/6 Rust策略**通过，含角色换位、旧流及半关闭；固定Go版本/SHA与前批一致。均只用合成owned loopback，功能请求单次，不将readiness重复计为功能重试。

首次DNS重载为 **6共同组全过/2 Rust策略过/1策略失败**：UDP占用策略报告Python Errno48，原日志无traceback，未确定具体bind调用。检查发现确定的夹具弱点：仅预留UDP端口不能证明同号TCP起初可用，且释放检查位于多次网络请求之后，可能与夹具自身临时端口使用混淆。现改为独占双协议预检、释放另一协议后单次PUT503、立即重新绑定该协议并持有到旧view/auth/core/DNS检查结束；OSError增加固定阶段，保留errno/source，setup仅保留原32次选择上限，无功能重试。新增4项设施测试，原RED包含顺序/错误阶段失败与未实现helper；首次测试mock返回值错误及所有原日志均保留。定向19项、最终Python全量 **667项通过**；修复后DNS原生矩阵 **6共同组/3 Rust策略**通过。它证明新夹具合同通过，不倒推原Err48确切原因，也不关闭历史DoH端口占用失败。

Rust门禁、Release和sanitizer完成后仅上述两份Python设施源码变动；最终输入审计证明其余715份输入（含全部Rust/manifest/shell）SHA与门禁完全一致，未为Python变更重跑未受影响的Rust套件。TCP/HTTP工具源码未变，实际原生日志与二进制身份分别保存，未混用旧批通过结果。

Release/ARM64 musl构建通过。主机主程序 **14,201,648B**，SHA256 `207a017df39a439556a037c265c6ee294b094df8a26605bae4b01c583ac9f105`；musl **14,042,952B（约13.39MiB）**，SHA256 `5d50f13c74be4114a0aaef024e697ea5031381293f8b70811c74a7e21a4321db`，ELF machine183、无PT_INTERP/PT_DYNAMIC，比前批减少2,888B，不据此推导性能/RSS。RED后可用空间仅185MiB，确认无Cargo/rustc后清理前批ENOSPC遗留的1536份未链接rcgu.o（约4.12GB）；原日志、源码、必要失败二进制及归档均保留，清理清单另存。

证据前缀 `target/listener-plan-*`，含RED、门禁、阶段退出/源码、sanitizer原失败及分析、首次DNS失败和夹具RED/GREEN、最终Python/原生结果及独立审查；归档 `target/staged-listener-plan-5d50f13c74be/` 明确标记未全绿。下一阶段继续评估按角色共享TLS材料及DNS成本实测，不扩展长尾协议。无SSH、部署、真实订阅/节点或OpenWrt运行，整体迁移目标继续active。

## 按角色共享 verified TLS 材料（2026-11-14）

新增 `mihomo-transport::VerifiedTls`：标准 Mutex 保存至多一个成功的 TlsClient，返回七种不可变 ClientConfig Arc 的 clone，不缓存错误或保留回调。每个 Snapshot 独立拥有 Arc owner，无 Snapshot 回引；core verified 代理/DNS、HTTPS测速与provider下载，以及controller初次bind使用同一成功材料。skip-only空根client独立，不污染verified owner；HTTP-only/HTTP→HTTPS redirect惰性、provider失败后可重试及core自身OnceLock sticky failure保持。先成功的source固定本Snapshot verified材料，custom factory需先注入；显式空根在verified profile继续严格拒绝证书。GenerationApi保留监听生命周期的初代TLS，不改成每代首次request同步加载。无新依赖、运行时、线程、配置字段、连接池或验证绕过，未改TLS profile、resumption及资源/路由语义。

成组新增18项Rust回归（transport4/core5/API3/app6）。API既有入口的真实RED **1过/2失败**：Snapshot已注入本地CA，但HealthProbe/controller重新读取系统根而握手失败；错误name/不受信CA仍拒绝。最终覆盖并发单次成功初始化、失败返回且可重试、core失败保持、skip/plain惰性、七profile Arc、owner独立/不强pinSnapshot、同Snapshot多个Fetcher、redirect晚初始化、实际HTTPS provider准备→发布规则/缓存/路由，以及真实HTTPS自动组调度→fresh/选择DIRECT。初版门禁2383通过后，审查要求补实际生产接线两项及factory优先级文档；未用下层构造测试代替生产接线验收。

最终 `./build.sh check` **2385通过/62 suites/0失败忽略**，fmt/Clippy通过；独立审查核对721份输入集合/SHA、新18标签各恰好一条ok。transport/core/API/app四库 **ASan、TSan各1164通过/4 suites/0失败忽略/0诊断**，均exit0；nightly重建std、RUSTFLAGS/RUSTDOCFLAGS一致，ASAN_OPTIONS/LSAN_OPTIONS/TSAN_OPTIONS为空、RUST_TEST_THREADS未设置。不是全workspace/第三方C汇编/设备sanitizer；本轮通过不解释或关闭上一批TSan507/1失败及历史errno报告。

当前Release的原生基础TCP **176严格/1一致观察**、普通TLS **25严格**、Trojan TLS/WSS **52严格/2 Rust策略/2观察**、Vision **56严格/1 Rust策略/2观察**，以及HTTP重载 **9共同组/6 Rust策略**、DNS重载 **6共同组/3 Rust策略**通过。覆盖链路认证、TLS1.2/1.3、SNI/原生临时CA、错误信任拒绝、HTTP1/流半关闭、Trojan UDP/WSS与Vision原始记录交接等原合同。不同单位不混加；不外推全部协议、生产透明接管或完整Go reload。Go固定 `ac017cdd`，SHA `a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e`；DNS fixture SHA `f1c8389d416c93d2596f5d44efb5d187861b84a25a78091389deaa329ae4c76e`，均逐文件校验，仅合成owned loopback和child私有CA。

**保留初次DoH失败**：Go10过，Rust9过/1失败，Rust `h1-literal-ip-service-a` 报Python Errno48，并留下bound TCP/unbound UDP的ResourceWarning；逐端19过，共同9/计划10，strict_failed2含逐端及共同完整性各1。原错误缺完整bind调用栈，不能断定具体调用或历史同因，原log/JSON/源码和失败时Release二进制已保留，未重试功能请求或覆盖初次记录。

源码确认共享 `dns_interop.Upstream.__enter__` 的确定缺陷：同号UDP绑定失败时，context尚未进入，TCP/UDP不能靠__exit__回收。现只对setup tcp-bind/udp-bind EADDRINUSE有界最多32次重选，每次先关闭已建socket；其它创建/配置/listen错误保留固定stage、errno/source并立即返回，worker创建或部分start异常也请求停止、等待并回收。新增5项确定性设施回归，原RED为11个子断言失败及1 error，修复后定向5项通过；完整Python **672通过**。独立AST核对9处serve/answer/query/wire/预算相关函数不变，无REUSEADDR、无DNS/HTTP功能重试。新夹具下普通DNS **190严格**、DoT **9共同/18逐端**、DoH **10共同/20逐端**全部通过；它证明新合同，不反推初次Err48调用已定位或关闭历史DoH失败。

Python夹具修改发生在Rust/Release/sanitizer之后；最终722份输入中，仅原dns_interop.py变化及新增设施测试，其他720份（全部Rust/manifest/shell）与验证时SHA一致。最终源码审查及设施审查分别保存，不为仅.py变化重复未受影响的Rust门禁；普通DNS/DoT/DoH在新设施下实际重跑，未挪用初次或旧批结果。初次DoH失败使所有尝试不能统称全绿，stage-result分别记录 initial/all-selected false 与 final-selected true。

Release与ARM64 musl构建通过。主机主程序 **14,201,760B**，SHA256 `88077500f77496201324a44d095517cbcf01a2237612af0c607d9ee8a2dcc484`；musl **14,044,160B（约13.39MiB）**，SHA256 `693a9bcd18a62b08d9786add9d4a60e9cdf12de06dd7d70b04281e9003962e66`，ELF machine183、无PT_INTERP/PT_DYNAMIC，比前批增加1,208B。工厂次数和握手验收证明材料共享与证书语义，不证明启动延迟、RSS、吞吐或历史访问慢的根因。

证据为 `target/verified-tls-*`，包括API真实RED/二进制、初版/最终门禁、冻结清单、sanitizer验证计数摘要（原日志/二进制已按下节要求清理）、各原生新日志/JSON、初次DoH失败及Upstream RED/GREEN、Python最终回归、源码/设施独立审查与stage-result；归档 `target/staged-verified-tls-693a9bcd18a6/` 保留初次非全绿状态。下一阶段先测DNS冷/热/过期/并发的延迟、握手与容量，再决定有界复用，不继续追长尾协议。无SSH、部署、真实订阅/节点或OpenWrt运行，整体目标继续active。


## ASan / TSan 产物清理（2026-11-14）

按用户最新要求，删除本项目 target 内 ASan/TSan 的专用构建目录、日志、具名元数据、相关失败二进制和归档副本；另扫描通用日志、Mach-O sanitizer runtime依赖、Cargo fingerprint及压缩归档，清理残留。此次释放约 **69.7GiB**，可用空间从约 **3.0GiB** 增至 **72.7GiB**。全部源码输入SHA及正常host/ARM64 musl Release二进制SHA不变。删除清单和空间记录保存在 `target/build-space-cleanup-20261114.json`。

本条更新上文各批次的sanitizer产物保留状态：原始日志、失败二进制及构建缓存不再保留，仅保留当时核验的计数摘要与源码记录；不能继续引用已删除路径作为可读取的原始证据。用户要求清理不构成历史失败已修复，也未在清理后重建sanitizer缓存或重复测试。正常构建、Release/OpenWrt产物、非sanitizer日志及项目源码保留，后续不长期积存这些大型sanitizer产物。


## DNS 成本开发探针与本地 Release 基线（2026-11-14）

本批新增 transport example，复用生产 `DnsClient`/`DnsBudget` 和现有依赖；`serde_json` 仅新增为已有 workspace dev-dependency，无版本升级。产品实现和配置接受范围不变。单线程Tokio只访问owned loopback与临时CA；五种传输各七场景，样本4..256、并发2..16，每场景重新构造origin/client/cache，输出文件create_new禁止覆盖。构造、查询、刷新就绪观察、错误分布分别记录，不测分配、RSS、公网RTT或设备吞吐。

新增6项设施/统计测试：CLI范围/禁止外部endpoint、nearest-rank分位、错误不混入成功、TCP/DoT/H1同连接双问答、H2同连接双stream、held UDP关闭释放socket。早期定向编译失败为Hickory response metadata字段、unused import、类型推断和barrier漏导入，修后6项通过；这些不是行为RED。中间debug N4/C2的35场景通过发生在cold barrier/SERVFAIL分类/归零断言强化之前，不作为最终基线。

首次完整门禁失败于既有 `address_resolver::tests::truncated_udp_uses_tcp_caps_results_and_shutdown_closes_idle_pool` 的夹具setup：TCP bind0成功后同号UDP bind出现Err48 AddrInUse，未进入被测查询。两项同模式夹具改用最多32次双协议绑定，仅setup AddrInUse重选并先回收旧资源，其余错误立即传播；resolver操作、超时和断言未改，生产区源码逐字不变。定向address_resolver **21项通过**；修后最终 `./build.sh check` **2391项/63 suites/0失败忽略**，fmt和Clippy通过。首次失败原log与exit记录保留，不将重跑结果倒推为首次通过。

Release example构建通过，macOS ARM64、rustc1.99.1、单线程runtime分别执行 **N32/C8、N64/C8各35场景，共70场景通过**，功能请求无重试。每组覆盖UDP/TCP/DoT/DoH1/DoH2的uncached、warm-cache、stale-refresh、same-key-cold、distinct-burst、servfail、capacity-cancel。独立审查与逐场景JSON审计确认：

- 未缓存顺序/异键并发/SERVFAIL的实际请求均为N，非UDP接受TCP连接数均为N，加密传输成功TLS数均为N；origin支持持久连接，独立测试证明服务器不要求逐次断连。
- warm-cache仅prime一次上游，后续N次命中不新增网络请求。same-key-cold的8个caller均在放行前首次poll exchange，实际上游仅1次；该延迟含fixture hold，只用于验收合并。
- stale-refresh先真实等待TTL1过期1100ms，返回旧marker/TTL1期间仅发起一次后台刷新，放行后可见新marker，实际上游共2次。刷新就绪观察不进入成功延迟分位。
- SERVFAIL全部为预期Other错误，不计成功延迟。满载固定16个held查询，第二client共用budget收到WouldBlock；取消一个caller仍占满16槽，shutdown后许可回16。全部70场景origin active/open_connections归零。

以下为 **N32/C8这一轮** 的无缓存顺序查询与热缓存局部延迟，单位微秒，nearest-rank；N64轮原始数据另存。不同轮次存在调度/主机热状态差异，不用这些小样本推导协议性能排名、生产RTT或路由器收益：

| 传输 | 无缓存 p50 | 无缓存 p95 | 热缓存 p95 | 无缓存 TLS 握手数 |
| --- | ---: | ---: | ---: | ---: |
| UDP | 174.38 | 222.04 | 2.08 | 0 |
| TCP | 249.54 | 275.75 | 1.21 | 0 |
| DoT | 786.62 | 950.71 | 1.04 | 32 |
| DoH1 | 729.46 | 826.38 | 0.83 | 32 |
| DoH2 | 717.62 | 810.12 | 0.88 | 32 |

N64的无缓存顺序场景中，三个加密传输各64次握手；这证明当前材料共享与同键合并尚未带来跨查询连接复用，支持下一阶段评估有界连接复用。本批没有实现pool或session resumption，也没有解释家庭网络“变慢后重启恢复”的根因。

724份源码/manifest/tool输入集合与SHA冻结，门禁、Release example及两轮探针前后均核对。example二进制 **4,872,576B**，SHA256 `ae1ec39c1ffa44063bbed9cd40413c1f1d05efcd09b8be0885a50d8e4c0833f4`，这是开发探针体积，不是核心体积。原始报告为 `target/dns-cost-stage-baseline-32.json` 和 `target/dns-cost-stage-baseline-64.json`；审计为 `target/dns-cost-stage-audit.json`，门禁/命令/exit/输入见同前缀文件，早期编译及首次门禁失败保留。

由于产品运行时未改，本批未重建主程序或musl，未重跑Python/Go矩阵；此前主程序构建与互通结果保持其原范围，不作为本批新验收。按用户要求未重建ASan/TSan缓存。没有SSH、部署、真实配置/节点、OpenWrt运行或长稳验收；历史未解决项保持，整体目标继续active。


## 直连 DNS TCP/DoT 有界连接复用（2026-11-14）

依据上一批重复握手账本，实现每DnsClient独立的空闲流池；复用已有Tokio/rustls/Semaphore，无新依赖或配置。仅dialer=None的TCP/DoT及UDP截断后的TCP启用，规则驱动路径仍每问重新执行实际路由，DoH仍单次连接。key包含实际地址和DoT原端点/SNI，TLS与运行代通过immutable State隔离；命名DoT每attempt先独立bootstrap，失败不能借旧TLS绕过，成功才按本次IP查池。

每key最多1 idle，同一DnsBudget所有client合计最多8 idle，满时关闭本次归还流；不占原16个网络工作许可，不新增pool等待队列或pipeline。30秒主动过期，由每个使用过pool的client至多一个惰性异步任务维护；无新OS线程或每连接任务。worker只持Shared，无State回引；put取得worker锁后无await地检查closed、插入并建立维护，避免取消窗口。shutdown同步封池/drain，取消并join查询与维护；迟归直接关闭，Drop回收。预算是同一DnsBudget范围，不是跨重叠运行代的进程全局8条上限。

完整匹配且无discard/非TC才回池；完整SERVFAIL可复用但仍按原group合同返回Other，不重试DNS错误码。只有旧池流未收到任何响应字节且遇明确EOF/reset/brokenpipe/aborted/notconnected才重建一次；fresh、证书、协议及部分应答不重试，所有步骤仍在原5秒绝对deadline内。首个长度字节单独记账，半个头也禁止重放。这次恢复可能重发已送达但未应答的标准Query，不承诺严格exactly-once；规则驱动路径不加该重试。

新增18项Rust边界测试：公共14项涵盖TCP/DoT持久复用、client/SNI/CA隔离、SERVFAIL、discard/TC、两种取消、服务端关闭恢复、租借后半帧、主动TTL、shutdown/drop、共享idle8、routed每问拨号及4连接Barrier只留1 idle；另有命名bootstrap失败不能绕过、重建保持原deadline，以及私有shutdown取消所有权/晚归竞争。首批13项测试的真实RED为 **3通过/10失败**，TCP/DoT断言实际2次accept而期望1次；没有编译失败冒充RED。实现后DNS定向75通过，审查补3项后78通过；既有断连、坏包、取消与超时断言保持，没有修改旧测试降低要求。

最终完整 `./build.sh check` **2409通过/63 suites/0失败忽略**，fmt/Clippy通过。随后只在 `dns_stream_pool.rs` 的cfg(test)区域加worker句柄Some断言与EOF等待超时，针对这两项生命周期测试和transport严格Clippy再次通过。726份输入审计确认其余725份完全一致，该文件生产区逐字不变；门禁/主程序Release的validated输入与后续final输入分别保存，不把测试补强说成整轮再次执行。按用户空间要求，本批未运行ASan/TSan或重建缓存；Python设施未改，未重跑其全量。

相同未改的Release探针执行 **N32/C8、N64/C8各35场景，共70通过**；全部查询账本、SERVFAIL Other、same-key8 caller barrier、stale2请求、满载拒绝/取消、关闭后active/open归零及network16归还通过。连接数对照为：

| 场景 | 旧TCP/DoT连接数（N32/N64） | 新TCP/DoT连接数（N32/N64） | 新DoH1/2连接及握手数（N32/N64） |
| --- | ---: | ---: | ---: |
| 未缓存顺序 | 32 / 64 | 1 / 1 | 32 / 64 |
| SERVFAIL顺序 | 32 / 64 | 1 / 1 | 32 / 64 |
| 异键并发C8 | 32 / 64 | 29 / 57 | 32 / 64 |

DoT的握手数等于其连接数，TCP没有TLS；缓存命中仍只有prime一次，stale-refresh仍仅2次查询（TCP/DoT可在同流完成）。同key只留1 idle刻意限制了并发后的复用量，本轮不扩大idle、network、TCP/UDP或测速默认容量。原始时延存在明显轮次波动，不用顺序握手减少推导并发吞吐、RSS、公网RTT或设备收益。

新增独立Release主程序验收只用持久Go DoT夹具和临时CA：两个不同域名服务查询均正确，旧固定主程序2次握手、新产物1次，均实际2条问题且无功能请求重试；证明从进程配置到DNS服务的接线，不只测底层client。相同Go fixture/SHA的原生对照 **普通DNS190严格、DoT9共同/18逐端、DoH10共同/20逐端、DNS重载6共同组/3 Rust策略**全部通过，终止退出与原失败保旧合同保持。不同单位不混加，不称全部协议或完整Go reload回归。Go基线ac017cdd，二进制SHA `a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e`；fixture SHA `f1c8389d416c93d2596f5d44efb5d187861b84a25a78091389deaa329ae4c76e`均核对。

Release与ARM64 musl通过。主机主程序 **14,284,992B**，SHA256 `e7a9bf96fe08c0cb041c6ef28af14bd0543abea072cc6921e327303af59a5c67`；musl静态主程序 **14,129,008B（约13.47MiB）**，SHA256 `cb27d0abe42e0410d16514ef467e790677a046bc0b1ff8d1def7406f9b6d505e`，ELF machine183且无PT_INTERP/PT_DYNAMIC，比前批增加84,848B。体积不代表设备RSS或容量。

证据前缀 `target/dns-stream-pool-*` 包含原RED源码/日志、初版/最终门禁、两份输入与test-only差异、Release/cross/Clippy、两组原始探针及独立主程序前后结果、原生矩阵与audit/stage-result。没有SSH、部署、真实订阅/节点或OpenWrt长稳验收；本轮不关闭历史失败，也未证明家庭网络“变慢后重启恢复”的根因，整体目标继续active。


## 规则驱动 DNS TCP/DoT 准备与连接复用（2026-11-14）

本批扩展上一批直连池：显式prepare返回Some的dialer，每个实际上游attempt先执行当前规则/providers、mode、组健康和手动选择，绑定最终leaf与真实DNS上游IP，再借本client池；None保留旧不复用路径，Err终止。命名DoT先以域名规则决定，拒绝不bootstrap；允许仍逐次独立引导，不由暖连接绕过。key包含State隔离、实际SocketAddr、DoT端点/SNI与最终leaf身份。未使用的惰性connector在流回池前释放，避免Snapshot强引用环；一次旧流恢复沿同一计划，不重新选节点或重置期限。

每key1 idle、同DnsBudget最多8 idle、30秒主动过期和原network/routed/bootstrap 16/8/4保持；不增加依赖或配置。DoH未池化，普通未opt-in dialer仍逐问拨号。取消、部分应答、discard/TC、证书/协议失败、shutdown/drop及迟归合同沿前批，完整SERVFAIL可复用但不增加功能请求重试。

先成组补测试：core真实RED **5通过/6失败**，transport真实RED **1通过/9失败**，失败为复用/握手计数及准备路径尚未接线的行为断言。上述RED之后，首轮实现编译遇到E0505借用与所有权错误，修复后进入GREEN定向验收；该编译失败不计行为RED。实现后core **68项**、transport **109项**，合计 **177项定向通过**。覆盖同proxy双问单连接、A→B→REJECT→A、Direct/Global/Rule切换、provider发布后拒绝/恢复、暖池Snapshot释放、named DoT逐次bootstrap与拒绝先行，以及prepare opt-in/legacy/error、计划身份和同计划重连等边界。

首次完整门禁在transport新增测试遇Clippy的MutexGuard跨await诊断；以词法作用域释放测试锁，未放宽检查或行为断言。修后最终 `./build.sh check` **2425通过/63 suites/0失败忽略**，fmt及严格Clippy通过；原首次失败保留。本批Release、原生Go互通和OpenWrt验收未执行，将与构建体积优化阶段统一安排；不引用后续尚未测得的profile结果。未部署，未重建sanitizer缓存，不关闭历史失败或声称生产长稳已验收。

证据为 `target/dns-prepared-core-red.log`、`target/dns-prepared-transport-red.log`、对应exit与冻结输入，以及 `target/dns-prepared-focused-v2.log`、首次与最终门禁日志；完整门禁按63条suite结果核计2425通过；新Release产物身份待后续统一验收补齐。


## 完整功能Release的ELF体积优化（2026-11-14）

以相同源码`e21e4e73f5c4b87915073909a264ab9787bffbab`、rustc1.99.1进行五组aarch64 musl对比，只改优化级别与LTO。全部保留完整features、unwind、codegen-units=1及符号strip；无新依赖、功能裁剪、可执行壳或压缩包替代。五次cross均退出0，ELF machine183、无PT_INTERP/PT_DYNAMIC；比较的是可运行静态ELF的实际字节数。

| Release组合 | ELF字节数 | 相对O3Thin减少 | 构建树RSS采样最高值MiB |
| --- | ---: | ---: | ---: |
| O3Thin | 14,148,152 | 0% | 1488.1 |
| OsThin | 10,684,096 | 24.48% | 1324.1 |
| OzThin | 10,097,864 | 28.63% | 1302.8 |
| OsFat | 9,262,976 | 34.53% | 2336.4 |
| OzFat | 8,420,072 | 40.49% | 2756.0 |

选择OzFat为普通Release默认：`opt-level="z"`、`lto="fat"`，显式`panic="unwind"`保持原异常隔离。普通host Release及cross均构建成功；musl **8,420,072B（约8.03MiB）**，SHA256 `13696712c407b40b4d75120979d2e354f5eecb6eb8bda473b3cf0bfbc2152b0c`，与实验winner逐字一致；host **7,671,328B**，SHA256 `9f4bdbf119451a4f5d05ef5873525e8cc0dbbfb7f6ed72f278e60721390aaa50`。同源码host O3Thin为14,301,600B，SHA256 `29476eb0e28a856afe21883d9962c6a35a1adcb23689459322aa631aef128b33`；host不是ELF，不能与musl字节混比。

构建内存代价已量测：进程树RSS每0.5秒求和采样最高值约1.45→2.69GiB（1488.1→2756MiB），可重复计入共享页，既不是真实物理峰值也不是设备运行RSS。用户接受构建内存增加。五组共用同一隔离target并保留构建脚本/文件系统缓存，原始耗时只作本轮记录，不计算冷构建提速或变慢倍率。

主机loopback mixed/SOCKS5→DIRECT采用ABBA顺序共8次，每产物4次；每次先预热1MiB，再以64KiB发送/回显锁步传输64MiB载荷，逐字节校验，全部成功且TERM正常退出0，无功能请求重试。吞吐按单向payload计数、实际双向经过核心；测量段约0.12秒，启动、握手、预热、关闭和ps采样不计入墙钟。按四样本中间两项取平均的普通中位为 **538.5261→518.3536MiB/s，局部下降3.75%**；JSON中的nearest-rank p50为538.0744→517.6447，定义不同，不能混用。

ps累计CPU差值为0.06–0.07秒、显示精度0.01秒，不能用于推导精确CPU差异。after RSS快照为12048..12096KiB→11040..11136KiB，不是峰值或容量结论。上述Python/socket单流短测不覆盖加密节点、并发或路由器，样本不足以证明统计显著性，也不能以ELF减少40.49%声称运行内存同比减少。

debug完整门禁沿用规则DNS批次 **2425项/63 suites**；此次只有Release profile改变，Rust源码逐字相同。选定profile下app/core/transport三包Release单元 **1044项/3 suites/0失败忽略**通过，包括两项handler panic隔离与新prepared路由/所有权用例；成本探针N32/C8和N64/C8共 **70场景**账本、错误分类与关闭回收通过。固定Go的基础TCP **176严格/1一致观察**、普通DNS **190严格**、DoT **9共同/18逐端**、DoH **10共同/20逐端**、DNS重载 **6共同组/3 Rust策略**全部通过；不同单位不混加，非全部协议互通或完整Go reload等价。本节同时补齐规则驱动DNS批次在同一Rust源码下的Release和所选Go验收，未重跑未改的Python全量。证据为`target/elf-size-experiment-20261114/result.json`及`runtime-result.json`；不运行或重建sanitizer，不部署，不作OpenWrt设备运行或长稳结论，历史失败保持。


最终输入审计：矩阵冻结727份源码/manifest/tool，最终仅Cargo.toml的Release profile不同，全部Rust源码、lockfile、依赖及features逐字一致；普通路径musl重建与实验winner SHA一致，未以复制实验ELF替代正式构建。`target/elf-size-experiment-20261114/audit.json`保存原始矩阵、Release日志/退出、70场景账本、runtime普通中位与原生结果的核对。五组独立ELF和host基线保留，完成验证后仅清理本任务隔离的build缓存，回收约2.7GiB，清单见同目录cache-cleanup.json；正常target产物和证据日志保持。无sanitizer、SSH、部署、真实订阅/节点或设备长稳验收。


## DoH HTTP/1、HTTP/2 有界连接复用（2026-11-14）

沿用原Hyper/h2/rustls与TCP/DoT空闲池，增加独占HTTP Session，不增加依赖、配置或每连接任务。直连及prepare返回Some的规则驱动路径可以复用；None保留逐问拨号，Err不回退。每次实际上游attempt先确定当前需要的路由和引导，再按本次实际IP、完整HTTPS端点及最终leaf借池；不能用暖连接绕过新REJECT、引导错误或节点变化。HTTP/1和HTTP/2与TCP/DoT共享每key1 idle、同DnsBudget合计8 idle、30秒主动过期，活动network/routed/bootstrap仍16/8/4；H2不做同连接并发多路复用。

Session独占sender及owned driver，活动查询内部轮询，空闲时由池原有惰性维护任务处理控制帧、EOF及过期。每轮在TLS下限制原始读/写各16KiB、TLS上明文读8KiB，各方向最多4次调用；idle双driver poll共用一次reset，耗尽yield+wake，避免持池短锁无限处理控制流。握手不启用该局部预算，仍受完整attempt原五秒deadline约束。原HTTP头/trailers 8KiB/32字段、DNS body65535B、H2窗口及1 stream限制保持。完整HTTP及DNS header/ID/question/非TC验证后才归池；完整SERVFAIL可复用但group仍返回Other。取消会话交换future不会回池；公共调用者取消仍保留owned工作，合法完成可归池，shutdown封池排空及迟归合同保持。

借出旧Session后，仅固定typed传输断连且本次HTTP明文读取计数未增长时，允许沿本次同一prepared connector恢复一次，不重新选路/引导或延长deadline。HTTP协议、状态、正文、证书、部分应答、H2 RST/GOAWAY不按此重放；控制字节也计入读取，使H2恢复更保守。HTTP错误Kind保持InvalidData，原始连接及TLS错误保留原Kind，不保留远端错误文案/source。未知发送状态可能令原端已收到Query，这一次恢复不保证exactly-once。

首批12项公共API测试的真实RED为 **3通过/9失败**，原log、exit、测试与patch保留。custom mock prepare拒绝未被旧DoH legacy入口调用，不能据此说旧真实core会绕过REJECT。另补第13项确定性H1租借后断流用例：旧流已收到第二问后才切换当前route并放行断流；账本warm/second/second、prepare2/connect2/legacy0，重建仍使用原leaf一次，关闭后工作额度16、连接0。内层另有9项Session及2项IO预算回归，覆盖双问/流控释放、完整应答与EOF同时就绪、idle PING/GOAWAY/EOF、错误与取消；高层还覆盖路径和路由隔离、主动TTL、legacy不复用、坏DNS/HTTP不回池、SERVFAIL及计划所有权。

首次focused因测试cfg可见性编译失败，并出现fetch_update弃用警告，记录保留，不计作行为RED。修正后core **323**、transport **231**，共 **554项定向通过**；最终 `./build.sh check` **2449通过/63 suites/0失败忽略**，fmt和严格Clippy通过。源码冻结后host Release、ARM64 musl正式cross、app/core/transport三包Release **1068通过/3 suites/0失败忽略**均通过；未放宽断言或重跑取绿。Release profile仍为z/fat/unwind，Cargo依赖、lock及features未改。正式Release清除外部编译覆盖变量后复核通过。

Release成本探针N32/C8与N64/C8各35场景、合计 **70场景**通过，五种传输均核对请求数、错误类别及关闭后active/open=0、网络额度16。DoH1/2的对照账本如下；TCP/DoT保持上一批1条顺序连接，SERVFAIL只记录N个Other且不混入成功延迟。

| DoH1与DoH2各自场景 | 复用前连接/TLS（N32/N64） | 当前连接/TLS（N32/N64） | 当前DNS请求数（N32/N64） |
| --- | ---: | ---: | ---: |
| 未缓存顺序 | 32/64 | 1/1 | 32/64 |
| 缓存命中 | 1/1 | 1/1 | 1/1 |
| stale刷新 | 2/2 | 1/1 | 2/2 |
| 同键冷并发 | 1/1 | 1/1 | 1/1 |
| C8异键并发 | 32/64 | 29/57 | 32/64 |
| SERVFAIL | 32/64 | 1/1 | 32/64 |
| 容量满载/取消 | 16/16 | 16/16 | 16/16 |

顺序连接收益不能外推并发吞吐、RSS或路由器延迟。真实新Release主程序另做 **4项进程验收**：H1/H2分别走直连与respect-rules准备型DIRECT叶，每项两个不同问题、不同ID，恰好2 GET、1 ClientHello；验证TLS身份、ALPN、HTTP及DNS身份/结果、ID回填，核心与fixture均TERM退出0，退出后收齐ledger。该记录不是代理叶或Go核心差分；bootstrap缓存使物理引导请求可能只有1次，不能据此单独证明每问lookup执行次数。验收脚本不重试功能请求，二进制SHA前后保持。

相同新Release与固定Go的所选原生对照：基础TCP **176严格/1一致观察**、普通DNS **190严格**、DoT **9共同/18逐端**、DoH **10共同/20逐端**、DNS重载 **6共同组/3 Rust策略**均通过，全部实际标签完整、失败0；不同单位不混加，不称全部协议互通或完整Go reload等价。Go基线ac017cdd，SHA `a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e`；fixture SHA `f1c8389d416c93d2596f5d44efb5d187861b84a25a78091389deaa329ae4c76e`核对不变。没有重跑未修改的Python全量。

新host主程序 **7,688,000B**，SHA `c16af82b0513962d9d37621661d25bc0638b85a7f50890f0c5a7d04ec18c9450`；ARM64 musl静态ELF **8,439,880B（约8.05MiB）**，SHA `6aa81bcfb33ffb4b426a76a02f163c677e9483d5043fa743c21ef52ece97d424`，machine183、无INTERP/DYNAMIC、无symtab、有eh_frame。相对上一版8,420,072B增加19,808B；上一版40.49%的减少仍仅为其同源码profile对比，不将旧产物SHA/体积当本批身份。

证据前缀 `target/doh-pool-*`：730份冻结输入、原RED及首次编译失败、focused-v2/gate/Release/cross、70场景原JSON、process及所选native的log/JSON/exit、最终audit。汇总脚本首版误读一个未产生的focused-v2 exit文件，FileNotFound记录及原脚本保留；修正汇总器后按实际日志/已有exit审计，没有重跑功能请求或改变原结果。独立只读审查核对源码合同、全部计数、730份SHA及新主程序身份，无剩余阻断。无sanitizer重建、SSH、部署、真实订阅/节点、设备运行或长稳验收，不关闭历史失败，也不将本地成本改进当作家庭网络变慢的已证根因。


## DIRECT、SOCKS5 UDP 大包透传修复（2026-11-14）

资源审查发现五处UDP socket未接入既有 `configure_udp_buffers`：SOCKS关联普通DIRECT家族socket、统一UdpChannel DIRECT、SOCKS5出站、Linux透明监听及未connect的回复socket。macOS ARM64自有loopback原始socket的默认SO_SNDBUF为9216B，60000B单发在IPv4/IPv6均返回EMSGSIZE；仅修改自有socket队列后，60000B及原始IPv4 65507B、IPv6 65527B都完整收到。此记录证明本机默认队列限制，不能据此推断OpenWrt默认值相同或家庭网络变慢同因。

修复仅在socket返回owner前调用已有函数，收/发队列不足131072B才请求增大，保留较大值、不改sysctl。失败向原owner传播并按RAII关闭socket，SOCKS握手控制连接同样释放；透明回复保持unconnected和原地址绑定。没有新依赖、配置、线程、任务、用户态队列或缓冲。64KiB数据缓冲、TCP256/UDP64/测速8及每listener 64个packet buffer保持；请求队列值不等于实际分配、RSS或进程容量上限。README修正此前残留的UDP32表述，双透明listener按64流估算为12.125MiB、四listener为20.25MiB；这是数据载荷预算，不是RSS，不包含SOCKS/TUN/协议/内核等资源。

先成组新增 **10项**测试：4项SOCKS DIRECT控制/目标地址族组合、2项共享FlowTable DIRECT、2项SOCKS5上游（各含两种目标家族），另2项超限回复负向回归。原始定向RED **18通过/8失败**：4个关联大包、2个FlowTable大包超时，2个SOCKS上游直接报告OS errno40 Message too long；两个超限回复负向在旧实现已通过，没有宣称十项都曾失败。夹具自己的发送/接收socket先配置队列，只留生产socket受测；修复后测试文件与RED冻结SHA完全一致。

无IPv6扩展头或jumbogram时，本批验证的最大应用载荷：

| 数据路径 | IPv4目标 | IPv6目标 |
| --- | ---: | ---: |
| 原始DIRECT通道 | 65507B | 65527B |
| SOCKS外层IPv4 | 65497B | 65485B |
| SOCKS外层IPv6 | 65507B | 65505B |

SOCKS数值IPv4/IPv6头分别10/22B，上限取实际目标UDP能力与外层扣头后的较小值；域名头另按真实长度计算。测试还检查双向来源、完整字节、后续小包及空包、同通道继续可用、计数、TCP控制EOF、UDP端口释放、全局/packet许可与任务/跟踪回收。合法上游回复若加SOCKS头后超过外层wire能力，整包丢弃、下一个小包仍正常，不截短、不重放；原FRAG/RSV与来源授权合同保持。

同一组真实进程脚本先针对旧Release（SHA `c16af82b0513962d9d37621661d25bc0638b85a7f50890f0c5a7d04ec18c9450`）验收：IPv4 SOCKS外层到IPv4/IPv6目标、DIRECT及双Rust SOCKS5链，共 **0通过/4失败**。每项先发空包成功，60000B单发后超时；origin与客户端只收到先前空包，全部核心正常退出0，原日志/JSON保留。新Release同脚本 **4组/16次数据报通过**，每组空包、60000B、最大65497/65485B及后续小包，逐字节、来源和精确ledger一致；核心退出后再排空夹具，防遗漏迟到重复包。全部功能发送一次，不因EMSGSIZE跳过或重试；Rust二进制SHA前后保持。该进程验收使用IPv4外层，IPv6外层另由Rust库测试验证，不混称进程验证范围。

修后app **522**、core **325**、transport **231**，共 **1078项定向通过**；完整 `./build.sh check` **2459通过/63 suites/0失败忽略**，fmt与严格Clippy通过。源码冻结后普通host Release、ARM64 musl正式cross以及三包Release **1078通过/3 suites/0失败忽略**通过。固定Go `ac017cdd`（SHA `a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e`）的既有UDP原生对照 **61项严格检查通过/0失败**，包括认证、普通数据报、规则、代理链和失败行为；不同单位不混加，未重跑未改的Python全量或全部加密协议矩阵。

该Go工具另有 **7项策略观察、6项差异**：无关联接收、TCP关闭后、来源端口变化、陌生回包、关联预算及逐包规则，Rust继续保持此前独立策略，观察不计共同严格通过。剩余大包观察中Go/Rust均为 `oversize_exercised=false`，工具客户端在24000B发送前被自身默认队列以EMSGSIZE拒绝，仅8192B基线成功；不能据这份原生结果说最大包已通过。最大包结论只采用上述专门配置夹具的真实Rust进程/库测试。Go固定源码普通接收缓冲16KiB、低内存8KiB且未报告截断，cpp此前对60000B的差异另有记录；本批没有把Rust完整大包能力伪称Go共同等价，也不仿照截断。

新host主程序 **7,688,000B**，SHA `2009a9ee7c89d68faebe540adf0a2bc6cd1033ef747da45216b0693059ea0443`；ARM64 musl静态ELF **8,440,072B（约8.05MiB）**，SHA `85e5644ce53161bbe3a4cdca12f2e005f8bc3c7c41475716fccb9b107ce4f9fc`，AArch64 machine183、无INTERP/DYNAMIC、无symtab且保留eh_frame。相对DoH批次增加192B，profile仍z/fat/unwind，依赖/lock/features未变。

证据前缀 `target/udp-size-*`：原始socket默认值、RED输入/patch及unit/process失败、最终730份冻结输入、focused/gate/Release/cross、process-green、native原log/exit与audit。独立只读审查确认五处调用、资源所有权、测试断言与验证范围；所有失败证据保留。Linux透明两处本机仅静态审查和cross构建，FlowTable内存回复夹具不证明透明内核收发；无SSH、部署、真实订阅/节点、sanitizer重建、设备RSS/吞吐或长稳验收，不关闭历史失败。


## TCP 握手前缀释放与空读取边界（2026-11-14）

`TunnelStream`旧实现消费HTTP CONNECT越读前缀时只推进offset，原Vec会常驻到连接关闭。HTTP读取块4096B，因此最后一次越读最多4095B；只有收到前缀且已消费完的此类流受益，256条此类连接理论上可少保留接近1MiB已消费载荷。这是有限资源浪费，不是无界泄漏，也不是实测RSS或进程内存上界；普通空前缀的DIRECT/加密代理不据此推算相同收益。

修复仅在原owner内调整Vec生命周期：构造空但有容量的前缀时释放，部分读取仍保留原Vec，最后字节交付的同次poll释放并重置偏移，然后直接返回成功，不在同次poll继续读取底层。`prefix()`部分重放时仍返回完整原前缀，耗尽后返回空slice；公开观察行为已有Rustdoc与架构说明，未改成剩余slice。零容量ReadBuf直接成功，不消费前缀、不poll底层或触发错误回调；下次实际IO错误仍保留原Kind并只报告一次。写入/vectored write/flush/shutdown、EOF、半关闭后的继续下行和连接所有权保持。没有新增依赖、配置、复制、队列或任务，TCP256/UDP64/测速8与现有缓冲上限不变。

先新增 **4项**确定性回归，并加强既有HTTP CONNECT early payload用例的耗尽断言。真实RED为outbound **61通过/5失败**：4项新用例及该HTTP入口断言均失败，无编译失败。覆盖4096B容量承载5字节、部分/最后读取、空Vec有容量的构造、手工零容量ReadBuf（无前缀/有前缀/耗尽后）、FailedIo与一次回调，以及duplex上传、写半关闭、前缀和后续tail读取；不依赖RSS或TCP合包来判定底层Vec释放。公开HTTP入口用例保持原握手与early payload行为检查。

修后app **522**、core **325**、outbound **66**，合计 **913项定向通过**。首次完整门禁只因构造器if字段的rustfmt排版退出1，未到Clippy或单元；原日志保留。随后仅格式化，格式前源文件与原focused输入保留，两个完整测试模块与RED逐字一致，focused源码到最终格式化源码之间仅布局变化。最终 `./build.sh check` **2463通过/63 suites/0失败忽略**，fmt与严格Clippy通过，验证最终格式化源码。最终730份输入冻结后workspace Release、正式ARM64 musl cross及outbound Release **66通过/1 suite/0失败忽略**通过；没有将913项debug定向说成三包Release验证。

同一新Release与固定Go `ac017cdd`（SHA `a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e`）的原生TCP **176严格检查/1一致观察**、HTTP **30严格检查/3差异观察**通过。HTTP差异仍为Upgrade写半关闭能力、请求头资源政策和Connection提名hop字段处理，观察不计共同严格通过；工具功能请求单次，不因失败重试。所选对照覆盖入口、认证、规则、代理链、半关闭和HTTP行为，不扩成全加密协议、设备或完整重载等价，也未重跑未改的Python全量。Vec释放的直接证明来自容量/时序回归，不把Go wire对照或RSS采样替代该证明。

新host主程序 **7,688,000B**，SHA `953d3c4ad651562fc5fcc82529f315779afdeeae9a2aaa1f8cd9235c15f8e04f`；ARM64 musl静态ELF **8,438,472B（约8.05MiB）**，SHA `adcbb8b3366399818ffcad2ee0352084e736acfe78185e3f223cec9270914c6a`，machine183、无INTERP/DYNAMIC、无symtab且保留eh_frame。相对UDP批次少1600B，是当前源码下的实际构建结果，不据此概括优化倍率。profile仍z/fat/unwind，依赖、lock和features未改；构建环境清除外部编译覆盖变量。

证据前缀 `target/tunnel-prefix-*`：RED输入/patch与按原HEAD加patch重建且SHA匹配的两份源文件、格式前源码与focused输入、首次格式失败及最终门禁、Release/cross/outbound Release、TCP/HTTP原生log/exit、最终audit。最终源码与冻结清单一致，完整测试模块从RED到最终未降低断言；独立只读审查核对合同、生命周期、计数及产物身份。分配器可缓存已释放内存页，本批不声称已测得RSS下降、吞吐或长稳改善；无SSH、部署、真实订阅/节点、sanitizer重建或OpenWrt运行验收，不关闭历史失败。


## 默认容量与控制面测速预算（2026-11-14）

本批新增本地容量/RSS开发探针，并修复其发现的单节点测速输出预算争用。不改变TCP256、UDP64、测速8、总输出8MiB或任何依赖/profile。所有配置合成，只访问owned loopback，无SSH、部署、真实订阅或代理节点，无sanitizer重建。

初次旧a71核心探针前三数据场景双轮通过，health8首轮在连接观察处失败；首次没有保存实际HTTP status/body，不把后来源码推导文案冒充现场捕获。随后4项真实router回归得到 **1通过/3失败** 的RED，其中实际捕获第9测速的旧Controller output capacity exceeded；不是编译失败。group大响应保护用例原已通过。修复按MatchedPath将单节点delay构造/预留/收集统一限4096B，组仍1MiB、连接快照预留2MiB，Bytes许可随最后owner释放。覆盖8个pending期间查询200、第9个精确Health check capacity exhausted及无第9个HEAD、取消后预算归还、400/404/timeout0响应和clone所有权、48个长名称成员的组响应超过4KiB且完整返回。

最终732份源码/设施冻结清单SHA256 `b65f0d1de991b09bdc2c78dede9b87de821f468e8cababfa41538e4eecdebffc`；原730份中仅3个API Rust文件改变，新增2个Python设施文件。定向API/app **680项**通过；最终Python **681项**、fmt/严格Clippy及Rust全量 **2467项/63 suites**（0失败/忽略）、API Release **158项**、workspace Release和ARM64 musl构建均通过。一次编排并行freeze/read遇旧manifest，在启动测试前被拒绝，随后按序执行；保留拒绝记录，不称全部尝试一次全绿。

新Release四个独立进程，各同进程两轮填满/超额拒绝/释放后再填满全部通过。真实 `/configs` 确认默认整数256/64/8，没有runtime覆盖。TCP256、UDP64（另持64条TCP控制连接）、混合192 TCP+64 UDP（控制连接计入TCP256）逐owner双向8192B，超额后存量再传相同载荷；精确校验网络、源/目标端口、应用字节、同轮身份和跨轮不复用，关闭实际两端/control/socket后活跃null且累计量保留。健康8强制hold2.2秒，9th精确健康容量503，关闭后fixture清空；两轮查询控制面均可用。全部核心TERM exit0，二进制SHA前后不变，无功能请求重试。

主机Darwin arm64、Python3.13.3；ps只采样自有核心PID，单位KiB转bytes，约100ms，最多2048样本，失败传播。继承FD soft1048575，预检至少2048，不修改ulimit。基线/after窗口各至少0.5秒、full至少2.2秒，每窗口至少2份完整样本；跨phase的观测另标transition。下表为新核心结果，MiB=1048576B；“场景最高”含窗口外的采样，最后一列为整个场景采样结束时间最大间隔（含窗口边界核对）。

| 场景 | 基线采样最高MiB | 场景采样最高MiB | 两轮full采样最高MiB | 两轮after末值MiB | 总样本数 | 最大采样间隔ms |
| --- | ---: | ---: | --- | --- | ---: | ---: |
| TCP256 | 17.328 | 26.375 | 26.078 / 26.375 | 26.312 / 26.312 | 56 | 126.844 |
| UDP64 | 17.047 | 21.391 | 20.547 / 21.297 | 21.031 / 21.391 | 54 | 137.036 |
| 192 TCP+64 UDP | 16.891 | 28.688 | 27.047 / 28.328 | 27.812 / 28.688 | 56 | 141.149 |
| health8 | 17.062 | 18.031 | 17.844 / 18.031 | 17.922 / 18.016 | 56 | 120.150 |

这里只是sampled_peak RSS，不是HWM/真实峰值或最坏内存；每owner8KiB传输不证明64KiB缓冲全驻留。释放后RSS未立即下降，不能由此判定泄漏；第二轮容量再用证明许可可回收。强制hold健康延迟不当作性能数据。短测没有持续高吞吐、加密节点、透明入口、TUN、家庭多设备或路由器运行，暂保持默认额度，不能据此宣称生产容量或长稳足够。首次旧核心三个场景的RSS不与本表混用。

同一新Release与固定Go `ac017cdd`（SHA `a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e`）控制面对照 **176严格检查/13策略检查**通过，分别计数、0失败；不扩为完整协议或设备等价。

主机主程序 **7,688,000B**，SHA `566e4aaf86d21bcf16e6950eb4e1214e855d906eed38a2882ed4133f4f88b1c6`；ARM64 musl静态ELF **8,438,728B（约8.05MiB）**，SHA `c1eb70cdcca93a1794ccbbf49e954436e233bcfbc2fdeea5315faa5ba81efbba`，machine183、无INTERP/DYNAMIC。相对前批增加256B，保持z/fat/unwind，不拿二进制体积推导RSS。

证据前缀 `target/runtime-capacity-*`：首次失败及原设施输入、API真实RED/patch、编排拒绝、最终冻结清单、focused/Python/gate/Release/cross/API Release、final四场景原始ledger与RSS采样、controller原生log/exit、audit与stage-result。首次失败证据保留，不复制多份二进制归档，不关闭历史设备或sanitizer未解决项；整体迁移目标继续active。


## HTTP CONNECT 响应序列与完整头限制（2026-11-14）

本批补齐常见HTTP出站的响应序列语义：任意2xx立即建立隧道；100..199除101外严格验证状态行/字段行后继续等待最终头，最多8个信息响应、所有头累计8192B；101与最终非2xx仍拒绝。成功后Content-Length/Transfer-Encoding不作为body framing，重复/无效长度值也不驱动读正文或分配；最终头后的原始载荷交回既有TunnelStream重放，半关闭保持。固定Go/cpp只认200且只读首个响应，增强能力作为Rust独立合同，不强求复刻旧代码。

纯 `parse_connect_response` 原先在已找到terminator时漏检完整头长度，现在也检查header_end<=8192，且状态reason拒绝除HTAB外的控制字符/DEL。实际outbound旧已有自己的头上限，不能把纯codec缺陷称为生产路径原可绕过8KiB。成功/可继续信息头严格字段语法，最终拒绝保留原提前返回数值状态；ConnectResponse枚举无新增variant，非2xx仍携带status，由握手循环识别可继续1xx。没有引入通用HTTP正文解析器、依赖、配置、任务或线程；临时Vec与4096B读块仍有界，8KiB累计不包含早payload，建立期限仍由原调用方统一控制，不随信息响应续期。

先新增 **14项**回归（protocol5、outbound9），实际RED分别为outbound **1通过/8失败**、protocol **1通过/4失败**，无编译失败。测试模块由原HEAD加RED patch重建后逐字核对最终源码，断言未降低。确定性分片IO与duplex覆盖200/201/204/299、100/102/103合并及1/7字节分片、CL/TE忽略、早到数据与双向半关闭、8/9信息响应、累计8192/8193B（另有超过8KiB载荷）、坏信息头/状态reason、101、EOF和取消owner回收。最终定向及两包Release均 **219项/2 suites**，fmt/严格Clippy与Rust完整门禁 **2481项/63 suites**，0失败/忽略；workspace Release和ARM64 musl构建通过。

新增进程探针运行前的只读审查发现固定模拟目标未占用，在首次功能请求前以preflight hold停止编排，改为每case另持有未listen的临时loopback目标socket，端口传入client与后端目标核验；不让错误DIRECT触及其他服务。设施初版SO_ACCEPTCONN在macOS返回errno42，改用连接拒绝观察又遇实际timeout；两次失败保留，最终以非阻塞accept的EINVAL、独占绑定及退出后可重绑验证，无需向该目标拨号。最终设施 **13项**、全Python **694项**通过，未放宽业务字节或正常关闭断言。

Rust生产及构建输入自首版冻结v1起完全不变，之后只调整两份新Python工具；v1、v2、v3、v4及最终734份清单、差异投影和复用链均保留。Rust门禁/Release/cross/Release两库沿用其原始v1日志，常规TCP/HTTP原生沿用v4，最终Python按最终清单重验，不将旧输入SHA写成最终清单SHA。最终清单SHA256 `e7479f9409f7d70fc155a49526442ed80971dcb42942c50df21bb0c23fdacb7c`。

首轮新进程工具30场景×两端共60次请求：Rust **30/30**、Go **10/30**（含200共同基线）完成，Go其余20项为4秒客户端观察超时，首后端连接已EOF且无应用载荷；所有60个核心均正常TERM exit0，SHA不变。固定Go源码 `ac017cdd` 的 `tunnel.retry` 在单一5秒ctx内最多重试10次，4秒设施先于该窗口结束，不能据此认定Rust失败或把超时当正常拒绝。仅将Go客户端观测上限调整为8秒，Rust保持4秒；不修改Go核心/产品deadline或放宽字节、fixture错误与EOF/reset断言，只补验原20项Go超时场景，保留首轮60项结果，原Rust30和Go10不重跑。

20项Go补观察最终全部在约5.03–5.09秒以EOF结束，核心均exit0、SHA不变；按case+candidate明确保留来源后，Rust30项严格断言、Go200共同基线和29项Go扩展观察均完成。首次60项整体exit1与20个超时不被覆盖或改称通过。首次200共同基线不注入早payload，仍验证上传、半关闭及尾回复；另有独立coalesced/fragmented early场景，不因Go原实现丢失越读载荷而放宽Rust完整性要求。实际Go观察含：合并early返回53B而Rust81B，分片early返回76B而Rust81B；完整8193B头Rust拒绝而Go仍有65B载荷。这些是本地实际差异，不计共同成功，也不由一次观察认定全部底层根因。

该工具backend每case只服务一条连接，connections=1不证明Go只dial一次，listener backlog可承接其内部重拨；观测是完整Go CLI重试后的终态，不能当单HTTP adapter拒绝耗时或性能数据。Go扩展结果只记录真实载荷/关闭行为，观察完成不计共同功能通过。所有端点与目标guard均自有loopback，不读真实订阅、不连接真实代理节点。

常规固定Go原生TCP **176严格检查/1一致观察**、HTTP **30严格检查/3差异观察**通过；HTTP差异仍为Upgrade写半关闭、请求头资源政策、Connection提名hop字段。观察不并入共同严格数，不扩为完整协议、TLS标准增强、透明路径或设备等价。

host主程序 **7,688,000B**，SHA `452537c7c5fa804c4623dffb6009bbc1d19925b2acc7fbd5ccb69b45b0a838bf`；ARM64 musl静态ELF **8,439,008B（约8.05MiB）**，SHA `190d919518d46e22486f00b447291c75f31df06965623d7295fdb1164a718664`，machine183、无INTERP/DYNAMIC。相对前批增加280B，仍z/fat/unwind，依赖、lock、features未改，不据此推导运行RSS或吞吐。

证据前缀 `target/connect-response-*`：真实RED/patch及原HEAD重建源码、test-chain、各版冻结输入、设施初版/两次平台失败与诊断、preflight hold、focused/gate/Release/cross/Release库、Python各版、首次60项原始字节ledger和20项Go补观察、原生TCP/HTTP、audit与stage-result。所有失败保留，不复制二进制归档；无SSH、部署、sanitizer重建或OpenWrt运行验收，整体迁移目标继续active。


## REJECT-DROP 的 RST 回收与合法 FIN（2026-11-14）

旧raw SOCKS4/5、HTTP CONNECT和内核透明TCP的DROP分支只等待guard取消或60秒计时器，不观察下游传输错误。真实RST之后，连接记录和TCP额度在3秒验收窗口内仍未释放；这是最多原期限的资源保留，不是已证明的无界泄漏，也未据此认定历史设备变慢的根因。

新增私有app `reject_drop` owner，复用Tokio1.54.1 ERROR就绪与SO_ERROR，不增加依赖、队列、后台任务或持续payload读取。先查pending错误，再等ERROR；明确错误即退出并由原owner释放socket/guard/运行代及TCP许可。普通FIN不能推断full-close，原60秒绝对期限、零应用流量及接收背压保持；数据/FIN不续期。ERROR已缓存但SO_ERROR为None时只每250ms复查，不再次轮询sticky ready，不伪造WouldBlock；这个异常分支仍受原取消/期限约束。

raw SOCKS、解包Hyper且释放pre-read后的CONNECT和raw透明TCP共用helper。透明内部私有泛型on_drop callback区分内核socket与generic嵌入流；后者继续保留stream到原取消/期限结束。TUN原外层aborted select不变，普通HTTP保留Hyper原断开管理，不新增并发reader。没有改变配置、认证、路由、默认TCP256/UDP64/测速8或全局输出额度。

先增加7项runtime集成，真实RED为app过滤目标 **9通过/4失败**，失败独立包含SOCKS4、SOCKS5、CONNECT RST及未读data后RST，没有编译失败。目标地址由bound未listen的本地socket持有，测试使用set_zero_linger并回读选项；RST阶段使用实时时钟，不靠虚拟时钟自动跳过60秒。直接保留实际TCP Budget Arc，验证tracker0、permit1和新协议握手，不以仅看空tracker代替额度归还。两个RED涉及的测试源文件从RED到最终逐字一致，SHA链保留。

新增6项helper unit与2项raw透明handler回归，共15项新测试；最终过滤定向 **21项**、fmt/严格Clippy及Rust全量 **2496项/63 suites**、app Release **537项**通过，0失败/忽略。覆盖RST/未读data/FIN后RST组合，正常data和FIN不结束error等待且实际字节仍可读取、FIN后能回写tail，缓存ERROR已消费后的Pending/取消，固定60秒、future drop关闭socket、控制取消与停机。runtime在第30秒发送数据并FIN，第59秒仍持有，原第60秒结束且计数0；有持续写入时取消的检查只证明实际有写入后仍能回收，不宣称内核收窗已饱和或已量测最坏背压容量。

新host Release真实CLI按SOCKS4/SOCKS5/CONNECT三个独立进程各执行普通RST、4096B未读data+RST、data+FIN后RST三轮，共 **9轮RST**；每轮API观察active null、累计应用字节0，同进程随后握手重新准入，末轮后再完成一次新握手及FIN→API取消。真实GET配置确认TCP上限1，controller用于readiness，不预占数据额度；共12个不同tracker哈希身份，3个核心均TERM exit0，binary SHA前后一致。观察仅受3秒完成期限约束，不把poll耗时当RST传播延迟/吞吐或RSS收益。补充脚本第一次因换行转义SyntaxError在执行前退出，未发功能请求；原脚本/失败日志保留，修正并通过py_compile后才执行以上9轮，无功能请求重试。

同一新Release与固定Go `ac017cdd`（SHA `a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e`）常规TCP **176严格检查/1一致观察**、HTTP **30严格检查/3差异观察**通过，观察不计共同严格。固定Go dropConn.ReadBuffer显式sleep60秒、Close/deadline不直接打断，源码显示owner可能继续等待；本批没有单独运行Go真实RST生命周期差分，不把Rust早回收说成共同Go能力。

最终737份源码/设施清单SHA256 `f98ff6fed948b57ef5b9e4cc6e296e3acf36baddc5a3651cfc30d97dcb636baf`，原734份仅6个app Rust文件改变，新增helper及两测试文件；所有阶段与最终源码一致。既有Python工具和测试未修改，本批未重跑Python全量，也不沿用旧694项冒充本批重验。独立只读交叉审查核对fallback与各入口socket/guard/permit作用域；TUN aborted保留。

host主程序 **7,688,016B**，SHA `a887ce3b43f03df3878229295953ffac182e5b420190c2bbbfc9a268548f8793`；ARM64 musl静态ELF **8,441,544B（约8.05MiB）**，SHA `1842589d4b7b214c33ffd0fd4c5eb189ec7d3c24742b5a90ee63d413e06a23b1`，machine183、无INTERP/DYNAMIC；比前批增加2536B，仍z/fat/unwind，lock/features/依赖未变。体积不是运行RSS或容量保证，没有重测设备RSS、吞吐或长稳。

证据前缀 `target/reject-drop-*` 包括已完成macOS kqueue诊断的原脚本/输出/来源说明（含此前contextmanager设施失败）、真实RED/patch及测试SHA链、737冻结清单、focused/gate/Release/cross/Release app、脚本首个语法失败与修后输入SHA、真实CLI JSON、原生TCP/HTTP log/exit、audit与stage-result。kqueue诊断未重新运行以改写首次证据；不复制二进制归档。ERROR在Linux映射EPOLLERR仅源码核实及musl编译，raw透明handler用普通本地TCP调用的测试不等于真实REDIR/TPROXY内核接管；TUN、OpenWrt、LAN及设备负载未重新验收。无SSH、部署、sanitizer重建，不关闭历史未解决项，整体迁移目标继续active。


## 普通 HTTP keepalive 的请求运行代与认证引用（2026-11-14）

旧runtime在HTTP handler整个生命周期持初始RuntimeGeneration，ForwardState和relay_upgrade又保初始snapshot；普通keepalive后续请求因此继续旧规则，并使旧路由/DNS资源长期被空闲会话保留。core退休容量同时计snapshot和authenticator引用，只改snapshot字段而留下旧认证Arc也不能释放该退代身份。

生产HTTP现复用既有SnapshotSource，在完整请求认证/语法校验后、首次业务await前pin一次当前snapshot，不重建runtime、路由表、TLS材料或资源。普通请求把pin转入Exchange，由driver/body/101及普通DROP持到实际完成/取消；CONNECT把pin随Upgrade命令移动，覆盖sniff、拨号、raw relay及DROP，接管时不重新选代。失败/send失败/driver abort沿现有owner与JoinSet回收，Watch不反向保Exchange。已开始的旧响应body/trailer与CONNECT/101隧道不迁移，规则/节点更新影响后续新HTTP请求。

认证仍在HTTP handler入口捕获初始配置，保留已有连接级trusted与Rust首用户名OnceLock。匿名入口显式drop初始auth参数；受保护入口仅在未认证时保留Arc，首次成功同步设置用户/trusted后take掉凭据表。共享短Mutex不跨await，Acquire快路径+锁内二次检查处理service clone，不深clone认证表，也不修改core四代计费边界。未认证旧会话仍可占旧认证身份到认证/关闭/头期限；不宣称任意空闲连接都不保旧资源。新连接用新认证，旧匿名/已认证会话信任不因reload撤销，Go同样在HandleConn入口捕获auth对象；Go逐请求用户metadata与Rust固定首用户名仍是既有策略差异，本批不改。

先成组补8项真实Supervisor用例，RED实际 **3通过/5失败**，无编译失败。失败为新请求继续旧路由、partial第二请求头跨发布仍旧路由、慢body结束后的下一请求、匿名/多代可信idle会话不释放旧snapshot/auth。CONNECT/101旧隧道及失败reload保持配置原已通过。随后仅在测试文件尾追加2项认证边界，原8项/imports字节前缀保持不变并保存SHA链：首个partial请求以Weak strong_count确认初始auth已捕获，再reload并补旧凭据，必须走新REJECT得到502而非403/旧200；匿名旧连接跨保护auth更新仍信任，但新无凭据连接407、新凭据连接走新REJECT502。

10项新Rust测试通过真实ProxyServer::bind_in_dir和reload_handle.reload(Config)执行，目标都是owned loopback。慢chunked body及trailer跨reload完整、body未完成时旧Weak仍活，完成后旧引用可释放；6条分别在不同代认证的idle keepalive跨6次reload，旧snapshot/auth逐代释放，未绕过四代上限；已建立CONNECT/101保持旧lease并完成半关闭尾回复。原点在错误旧DIRECT路由时返回明确200 marker，拒绝断言不靠单纯accept timeout。最后app定向与Release各 **547项**、fmt/严格Clippy和Rust全量 **2506项/63 suites**通过，0失败/忽略；Python定向 **32项**、全量 **700项**通过。workspace Release及ARM64 musl构建通过，无新依赖/配置/队列/运行时或默认容量变化。

扩展已有reload_http_interop工具2个共同完整组：①旧38B响应体发前缀后PUT改REJECT及认证，再补全旧body；相同client无第二份凭据的下一GET为502、未到origin，新TCP旧凭据403/新凭据502；②坏YAML PUT400后同keepalive下一GET仍200且保last-good。正常200严格定长读，不半关闭client；错误响应有界解析三种framing、限4096B并要求实际EOF，未强加Go空body（本次两端实际三份错误body均0B）。每次响应Connection:close且实际shutdown/close旧upstream，确保Go下一请求新dial，不是重发失败功能请求。设施新增6项覆盖真实owned origin、定长读取、错误framing/截断/超额和timeout不通过。

同一新Release与固定Go `ac017cdd`（SHA `a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e`）最终HTTP重载 **11组共同合同/两端合计22项严格检查**、**6项Rust策略**通过；共有4份KEEPALIVE_EVIDENCE，两新增组各两端，功能请求0重试。原有监听迁移、controller保持、文件路径/大小/日志事务等组也保留。Go的HTTP Transport可复用旧连接，其新拨号才读当前全局规则，不能据此推导Go对所有keepalive请求必重选路、完整reload等价或用户名metadata等价。此次没有新增Rust HTTP上游池。

常规原生TCP **176严格检查/1一致观察**、HTTP **30严格检查/3差异观察**通过，观察不计共同严格；HTTP差异仍是Upgrade写半关闭、头资源政策与Connection提名hop字段。所有进程仅访问合成loopback并正常停止，未用生产订阅、外部节点或网络。首次RED证据保留，不把之后绿色称为所有尝试首次全绿；没有修改失败断言或放宽业务期限取绿。

最终738份源码/设施清单SHA256 `0c621fa837e2c041dc3f3252b4335f660797b8ac18dc7ee17c446e2548c4d6d7`；原737份仅3个app Rust文件及两份已有Python工具/设施改变，新增一个Rust测试文件。原RED测试源、原8项前缀/两追加case、所有phase exit/输入SHA与当前源码一致。host主程序 **7,688,032B**，SHA `8dbf1f01f240c4f37447a8ed1c9cb2280cb8bb7f570f56cb37eb5cb8eb1e346f`；ARM64 musl静态ELF **8,442,816B（约8.05MiB）**，SHA `6c737de1d7cebdf64ebf86af5eec72b67381f32ce05f66df07f6557c1bd41383`，machine183、无INTERP/DYNAMIC，较前批增加1272B。仍z/fat/unwind、lock/features/依赖未变；Weak/owner释放不等于已量测RSS下降、吞吐或设备长稳改善。

证据前缀 `target/http-generation-*`：原RED/patch及测试源、前缀SHA链、738冻结输入、focused/Python/gate/Release/cross/Release app、原生reload KEEPALIVE/SCOPE/SUMMARY及TCP/HTTP log/exit、构建前后产物SHA、audit与stage-result。两Agent交叉只读核对IO lease、认证引用/内存锁与原生fixture资源关闭，未新增验证请求；不复制二进制归档。无SSH、部署、sanitizer重建或当前产物OpenWrt/透明路径运行验收，整体迁移目标继续active。

## TCP 上游建立期间的客户端 RST 取消（2026-11-14）

旧SOCKS4/5、已接管HTTP CONNECT及内核透明TCP在等待上游拨号/代理握手时不观察下游错误，客户端真实RST后仍可能保留未完成上游、TCP许可与运行代到原10秒建立期限。现将原DROP的ERROR/SO_ERROR观察复用到transport liveness模块，在原owner中与一次 `connect_tcp_tracked` future竞争；明确下游错误先到就取消未完成建立并释放，不把客户端RST伪报为节点失败。合法FIN、未读业务数据、空闲流和原10秒绝对期限保持；不加后台任务、重复FD或持续读/丢弃payload，250ms复查仍只限已缓存ERROR却无SO_ERROR的原异常路径。

CONNECT在OnUpgrade完成后提前downcast，复用泛型PrefixedStream及Bytes，按Hyper预读→compat缓存→原socket顺序无拷贝重放；sniff/relay继续读组合流，DROP释放各层前缀。普通HTTP与101的监督合同保持。透明helper只用一对静态回调区分raw socket与generic stream；generic/TUN无SO_ERROR，仍由原外层aborted/全局取消处理，不以EOF假充RST。没有增加依赖、修改profile、扩大额度或添加连接池。

先补13项Rust用例（SOCKS5项、HTTP3项、透明4项、前缀空读取1项），真实RED为 **556通过/4失败**，不是编译失败；四失败分别是SOCKS4、SOCKS5、HTTP CONNECT、raw透明入口RST后未及时释放。所有原RED测试全文SHA保持不变。修后app **560项**通过；随后只将透明helper两个私有生命周期回调配成tuple参数，测试不变，最终完整fmt/严格Clippy及Rust门禁 **2519项/63 suites/0失败忽略**、app Release **560项**、workspace Release与ARM64 musl构建通过。中间focused输入与最终输入分列保存，不把早期focused说成最终源码再次定向运行。

SOCKS测试通过真实Supervisor在挂起setup中完整reload，并在RST后同一个3秒实时时钟窗口内验证backend关闭、单TCP许可回收、旧snapshot/auth Weak释放，再用真实协议握手及第二次backend CONNECT证明可再次准入。HTTP覆盖空/合并early字节的RST与替代隧道、FIN-only/queued/queued+FIN、停机；透明raw helper用普通本地TCP调用，覆盖Redir/TProxy类型、8193B排队字节/计数、FIN后tail及owner abort。原10秒期限包含第9秒部分代理应答但不续期的对照；generic peer drop仍等原期限。raw helper测试不等于真实REDIR/TPROXY内核接管或TUN运行验收。

独立进程设施首次对上一版host核心（SHA `8dbf1f01f240c4f37447a8ed1c9cb2280cb8bb7f570f56cb37eb5cb8eb1e346f`）实际为 **5通过/7失败**：6个RST场景均等backend关闭超时，另1个HTTP空CONNECT在前端ACK之前FIN，读取初始应答时EOF。源码表明原脚本在request_tunnel中先SHUT_WR再读ACK，而本批合同要求前端ACK和backend完整CONNECT后才FIN；源码时序偏离已确认，具体失败调度未做诊断，不将其称为新核心回归或已修产品问题。原脚本SHA `f5895e8b3170230b7661b45a0d61be0783e5fef5912b00a893e5628942e3746c`及原报告/日志保留。最终设施将初始FIN与RST后替代流的FIN时点都校正到已挂起setup，保留全部实际EOF、字节、tail及3秒断言；原ACK前FIN观察继续未关闭。

新Release在最终设施（SHA `0777fb1c24bf50ebb51d4eb72c00a3e4e6e67d5db0d6e2786bb2fe5af3dc402d`）下 **12项通过**：SOCKS4/5/HTTP三入口各RST空/early与FIN空/early，功能请求0重试，所有核心TERM退出0。每个RST后的单一3秒窗口包含backend实际关闭、唯一TCP槽再次准入、第二次backend完整CONNECT及完整双向载荷/FIN tail；允许旧backend终态EOF/reset，本次实际6项均EOF。方法协商readiness屏障只做050100→0500→FIN→实际EOF，不发CONNECT，重试与功能分列；本次12项各1次readiness。readiness设施在首次执行前已修正，不能当作已发生的功能故障或新增严格检查。未测吞吐或RSS，不从这个短窗口推导设备性能。

同一新Release与固定Go `ac017cdd`（SHA `a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e`）常规TCP **176严格检查/1一致观察**、HTTP **30严格检查/3差异观察**、HTTP重载 **11共同组/两端22严格检查及6 Rust策略**通过。观察不混入严格数，RST提前取消属于Rust资源合同，未宣称Go同能力或完整reload等价；Go池复用及用户名等既有差异保持。Python工具/设施源未改，本批未另跑700项Python全量或全部加密协议矩阵，历史已记录失败不因所选回归通过而关闭。

最终741份源码/设施输入SHA256 `ff98b6565d12d61fd3ea0d6f9e7e3a8b2e85a35ad070c7090f62ae91539fc97c`，相对前批738输入仅9个既有Rust文件变化，新增3个Rust测试文件。host主程序 **7,688,048B**，SHA `8b6662c0ce345703242eda5b1b6b47b023e632c71088859c035b31cbceb87d34`；ARM64 musl静态ELF **8,446,136B（约8.05MiB）**，SHA `dcc11503203fd9a0ab3312d65a6a8696e600b1e7c863dc2d0921e0d00b1ed969`，machine183、无INTERP/DYNAMIC，较前批增加3320B。仍z/fat/unwind、lock/features/依赖与默认TCP256/UDP64/health8保持；取消及Weak释放不等于已量测RSS下降。

证据前缀 `target/tcp-setup-*`：阶段计划、RED原patch/测试全文与SHA、741输入及focused/final源链、首次与最终进程设施源码身份/JSON/log/exit、gate/Release/cross/app Release、三项Go原生回归、产物前后SHA、audit与stage-result。三Agent分工测试及生产/设施只读交叉审查；没有SSH、部署、真实订阅/节点、sanitizer重建或二进制多份归档。当前产物未做OpenWrt、LAN/透明内核、加密设备负载或长稳验收，整体迁移目标继续active。

## CONNECT 在应答前收到 FIN（2026-11-14）

本批处理上节保留的空CONNECT提前FIN现象。Hyper1.12 dispatch先读后写，half_close(false)的mid-message检查在read_buf为空时探测EOF，并在200尚未写出时返回Incomplete；early字节令缓存非空而暂避此路径。保留全局half_close(false)，避免普通HTTP挂起上游的客户端断开失去取消。HttpCompatIo仅完整合法CONNECT头后暂缓空EOF，data及read错误不变，复用原eof缓存、不轮询已关闭socket；OnUpgrade downcast后、sniff前显式resume，再按Hyper预读→compat缓存→缓存EOF中继。坏framing/partial head/普通Upgrade均不进入此状态，无新依赖、FD、任务、定时器或缓冲队列。

先成组补11项Rust回归，真实RED **7通过/4失败**、原560项被筛出，无编译失败。四失败为HTTP1.0/1.1空CONNECT、认证应答和REJECT的200在预排队FIN下丢失；early字节、partial head、RST、普通GET EOF取消、未满CL/chunked及错误auth/authority配缺body等对照包含在用例中。夹具在构造serve future之前确认内核READ_CLOSED、SO_ERROR为空、完整wire可peek且未消费，成功必须真实200、target accept、全部early仅一次、真实EOF后完整tail及owner/tracker回收。新增11项全文SHA一直保持；修后app **571项**通过。原adapter opaque字节测试增加完整重写头后的显式handoff，整段payload预期及精确比较保持，不以删除断言处理临时EOF状态。

首次门禁在app套件 **570过/1失败** 后停止：既有tcp_setup部分代理应答期限测试在backend_eof读到ConnectionReset54。第9秒try_write成功仅说明发送方接收12B `HTTP/1.1 200`，一次yield不保证核心已读取，原10秒drop可正常复位含未读数据的TCP socket。独立Darwin默认linger对照固定3个未读/3个已读样本，无SO_LINGER设置：未读先MSG_PEEK确认同样12B、SO_ERROR0，正常close后3项均RST54；已读3项均真实EOF，6项资源全关闭。该对照证明平台行为，不证明原失败瞬间的接收队列。仅该期限case的backend终态改为0字节EOF或ConnectionReset，Timeout/其他错误/非零字节仍失败，第9秒pending、原第10秒截止、许可归还及客户端EOF均保留；不全局修改backend_eof。定向1项通过后，最终fmt/严格Clippy及门禁 **2530项/63 suites/0失败忽略**、app Release **571项**、workspace Release及ARM64 musl构建通过。原失败、初始focused输入及最终输入分列保留。

同一个进程设施源码SHA `7c865e68ad8051d7465da4a849fba83bd255a923e29249e990ff891b6f31eeaa` 对旧host核心（SHA `8b6662c0ce345703242eda5b1b6b47b023e632c71088859c035b31cbceb87d34`）实际 **11过/1失败**，唯一失败为http/fin/empty读取初始应答EOF；对本批新Release **12过**。三入口各RST空/early及FIN空/early，初始FIN与RST替代流都在客户端读取ACK前发送，backend可能尚未收到头。源码未换FIN时点、功能请求0重试、RST仍同一3秒窗口内完成真实再准入及全部载荷/EOF/tail，核心全部TERM退出0。原上批f589首次失败继续保留原文，本批固定复现与新验收覆盖同类提前FIN合同，不倒推首次具体调度。

固定Go源码的Peek(1)忽略EOF，之后仍可DialContext，不能解释为Go空FIN必不拨号。独立DIRECT Go/Rust共同工具（SHA `411ae4c90f6a861f5778f4824f24f03a6ed655f262c41d7f2bcb5220d3b5ac76`）实际 **4共同组/两端8严格检查通过**：HTTP1.0/1.1各空/opaque payload，客户端立即FIN再读ACK、200版本正确、真实target accept、精确上传至EOF、完整tail至EOF，Go等待原生post-up marker，全部正常TERM。共同3秒窗口、0功能重试及首尾二进制/脚本/依赖SHA保持；客户端未读ACK不证明服务端调度顺序，真正冷态预排FIN由Rust用例另证。只覆盖DIRECT，不扩大为所有CloseWrite包装、特殊CONNECT正文或生产透明路径保证。

同一新Release及固定Go `ac017cdd`（SHA `a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e`）常规TCP **176严格/1一致观察**、HTTP **30严格/3差异观察**、HTTP重载 **11共同组/两端22严格及6 Rust策略**通过；观察不混入严格数。Python设施源码未改，本批未另跑Python700项全量或全部加密协议矩阵，没有抹去首次失败或扩大验证范围。

最终742份源码/设施清单SHA256 `ef2cf27ebb6ede165300550038fbb577ba063d1c4da2a9bd8b1ac507e90b78a3`，前741输入仅http_forward/http_compat_io及旧tcp_setup测试3个文件变化，新增http_early_fin_tests。host主程序 **7,688,048B**、SHA `f2b0b4f0efa75e0b4986ad0b651555f93d17f1456efa35fda05217b063ff3d3f`；ARM64 musl静态ELF **8,446,392B（约8.05MiB）**、SHA `d7e438f01ad45852c1472c587fd56a1d827a028c19c13bdf98ae908804479ffa`，machine183、无INTERP/DYNAMIC，较前批增加256B。仍z/fat/unwind、lock/features/依赖及默认容量保持，不由此推导RSS、吞吐或设备收益。

证据前缀 `target/early-fin-*` 保存原RED测试/patch、初始与最终输入、首次门禁失败、独立close对照、定向/最终门禁/Release/cross/app Release、相同设施的旧/新进程结果、Go共同与常规回归、产物SHA、audit及stage-result；不复制二进制归档，不重建sanitizer。上述验收仅合成loopback。另按用户当轮测速反馈查询既有miwifi核心版本/日志并做4次既有节点延时对照，未切换/重启服务或改配置，这些真实节点诊断不计本批验收；观察到部署版本仍在b39单节点输出预算修复之前、面板批量2秒期限及自动组测速404，后续测速修复仍待实现。当前新产物未做OpenWrt、透明内核、LAN或长稳验收，整体迁移目标继续active。

## 控制面测速准入、自动组接口与 RST 取消（2026-11-14）

本批修复上节已确认的核心侧测速缺口：原单节点在共享8个网络槽满时立即503；组成员等待过期会把尚未发包的节点写成失败；组接口仅接受Selector，URLTest/Fallback/LoadBalance返回404。现保留原健康网络Budget，增加同一控制器跨代共享的16个等待位，单节点与组成员共用FIFO。单节点最多等待min(10秒,30秒减clamp后的网络timeout)，准入后才开始网络deadline和delay计量；30秒请求不排队但空闲快路径仍可立即使用。本地队满/排队过期/预算关闭503，不写alive/history；组沿用单一总deadline，全部未入网503、实际失败无成功504、部分成功只返回成功成员。显式非正timeout的原504合同保留，原每代两组门/每组8个成员future、单节点4KiB/组1MiB/输出总8MiB及控制连接32保持。

GroupDelay现接受四种已实现组，仍测试去重后的直接成员；URLTest沿固定Go源码使用同snapshot计划中的配置URL，其他组使用请求URL，query仍严格校验。仅叶节点/未知名称继续404。手动API历史和自动路由健康继续独立，不发布自动组选路结果，也不增加Go ForceSet/选择缓存重置副作用，不称完整Go组测速重选等价。面板本身的批量2秒clamp未改，服务端尊重传入网络timeout；本地成功不代表已解除真实线路延时或客户端误判。

先成组更新原容量合同并补跨代/时钟/组类型用例。首次编译因generation_tests父模块为server而缺crate::health限定失败，原日志保留；只修一处限定后，真实API RED **154过/17失败**。另补真实ApiServer边界，原half_close(true)在等待服务时不主动读RST，入网测速未在3秒内回收；该组RED **1过/1失败**，合法FIN对照原已通过。控制器继续保留half_close(true)，连接owner改为同任务等待原ERROR/SO_ERROR，错误先到直接return并丢弃Hyper/service，不落入升级job；正常FIN、WebSocket接管及原30/35秒绝对期限保持。

transport新增薄SharedTcpStream，让IO driver和错误future共持同一Arc<TcpStream>，没有重复FD/reactor、独立任务、线程或新依赖。读路径直接复用Tokio try_read_buf及ReadBuf的BufMut实现，无本地unsafe或逐读清零；写/vectored处理实际WouldBlock、TCP flush和socket2写半关闭保持。新增两项真实socket用例校验零容量read不等待/不消费SO_ERROR、65537B全量收发、vectored尾回复及独立半关闭。

首个修后API定向 **171过/2失败**，两项均在精确Instant截止后立即now_or_never，强于Tokio计时合同。独立最小探针仅复用现成rlib，5秒/10秒各3个样本，6项均在精确截止Pending、同deadline sleep_until轮盘fence后Ready，clock差恰1ms；Tokio1.54.1源码明确向上取整至毫秒，advance也不保证计时器首poll已处理。首个rlib误选未含test-util的编译失败保留，修正特性指纹选择后诊断成功，无新增依赖构建，临时诊断binary已删除。仅两用例增加同一nominal deadline的轮盘fence并要求差≤1ms，原deadline前1ms Pending与全部业务断言保持；再追加精确截止归还真实许可仍当场503/noHEAD/history不变的用例，无fence证明生产拒绝late grant。生产未因此增宽任何deadline。最终API **174项**、薄IO **2项**、fmt/严格Clippy及完整门禁 **2548项/63 suites/0失败忽略**，workspace Release、API Release **174项**、薄IO Release **2项**与ARM64 musl构建通过。

跨代用例通过既有ApiSource每次恢复请求状态，旧8/新8合计16等待、第17拒绝，取消后真实HEAD可再准入且旧Weak释放；连续8次发布保持一个最早旧waiter和15个当前waiter，额度不随新代扩大，最早请求先真实到达origin，未绕过四代退休上限。单节点/组共享16等待、预算关闭、队列复用、网络deadline从准入后计、delay排除9秒等待、实际网络超时504及本地无history污染均覆盖。组配置/请求URL使用两个owned origin严格区分；API缓存仍弱持snapshot，不把旧Weak释放当作RSS收益。

原生设施首次9fb版本对旧Release **2过/6失败**，其中自动组提前404因设施先等origin被表现为超时；a5cf版本同时观察API与origin，实际捕获三个404。7a版本再移除API请求顺序等同origin accept顺序的假设：先答完对应origin，再统一收各控制请求，保留HEAD/字节/状态/期限/RST/零功能重试断言。三版源码和原日志分别保存，旧核均2/6；最终同一源码SHA `7a0289bbb02569111abd6dd026ba87ef614c70b0b42e1fd012242cbb3bed3f0d` 对旧host SHA `f2b0b4f0efa75e0b4986ad0b651555f93d17f1456efa35fda05217b063ff3d3f` **2过/6失败**，对新Release **8项全过**。覆盖第9请求实际排队后到HEAD、8活跃+16等待/第17拒绝且configs/connections仍200、24控制请求RST回收后再填满、组全本地503且历史原样、四种组准确配置/查询origin及叶/未知404，8个核心均TERM退出0。取消整批时已知RST处理前仍可能唤醒排队工作，所有实际origin均逐一关闭回收，不宣称客户端发RST后绝无入网竞态；独立取消未入网future的无拨号合同另由Rust用例覆盖。自动组先完成两次初始HEAD并观察last-probe-age-ms后才记录manual offset，不将readiness算功能通过。

固定Go `ac017cdd`（SHA `a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e`）所选控制面 **176严格/13 Rust策略**、TCP **176严格/1一致观察**、HTTP **30严格/3差异观察**、HTTP重载 **11共同组/两端22严格及6 Rust策略**通过。新8项设施为Rust独立资源/接口合同，未称Go也采用16等待位或同取消策略；四组配置URL的Go侧行为本批查源码，未新增完整Go四组进程矩阵。Python设施源未改，未另跑其全量或全部加密协议矩阵，不混加观察或关闭无关历史失败。

最终744份源码/设施清单SHA256 `a28561ded2ea9f5f1690420ab074afa568c64746d54cae86bdbd8941adb0a4dd`；前742输入中仅API的health/lib/server及三测试文件、transport lib共7个既有Rust文件变化，新增server_error_tests和shared_tcp两个Rust文件。初版与最终源码只差health_lifecycle_tests计时oracle/late-grant测试，生产逐字一致。host主程序 **7,688,080B**、SHA `56380027bd0483d0c52085366fb1c99f57d3cc7a3ab350f0480687ff53884f17`；ARM64 musl静态ELF **8,450,456B（约8.06MiB）**、SHA `7fdc5ff49d424098dbe6a910c1e923ab38b9d70ea00a2c7d80aa7f24a8663ed3`，machine183、无INTERP/DYNAMIC，较前批增加4064B。仍z/fat/unwind、lock/features/依赖及TCP256/UDP64/health8保持；未测新RSS、吞吐或真实节点时延。

证据前缀 `target/ui-delay-*`：原测试patch/全文和编译失败、RED v2及server RED、旧核三版设施/JSON/log、首个修后171/2、独立计时探针/原失败、最终focused/gate/Release/cross、三版source链及RED重建输入、原生8项与所选Go回归、产物SHA、audit/stage-result。三Agent测试分工及生产/设施只读交叉审查；本批没有SSH、部署、路由器重启/配置或UI资产修改、真实节点请求、sanitizer重建或核心二进制多份归档。设备仍是上轮诊断的旧核心，未将主机验收当作当前路由器已恢复或OpenWrt/透明路径/长稳通过，整体迁移目标继续active。

## 顶层 hosts、别名与完整拨号接线（2026-11-14）

此前非空 `hosts` 在配置解析阶段拒绝。现独立叶包 mihomo-hosts 仅复用既有 serde，保留不可变 Arc 表，接入配置、运行代、纯 DNS 计划、服务及各解析角色。支持 IP 字符串、单项IP/alias列表、多IP列表、IPv4-mapped归一化、精确/整标签`*`/前导`.`和`+.`，默认IPv4 localhost可覆盖。固定限额为1024用户项、每项64/总4096 IP、253字节域名、32 alias跳、16384 trie节点；新增节点前检查，别名下一索引仅查树一次，编译时拒绝exact/wildcard循环并预存终点。错误和Debug不回显用户映射，未新增第三方运行依赖或改现有版本、features、Release profile。

DOMAIN规则使用第一跳别名，IP/no-resolve规则提前得到终点IP；redir-host已有真实IP也先应用hosts覆盖，保留域名匹配身份。所有TCP codec共用最终目标改写，避免只在DIRECT解析而仍把hosts域名交给远端；UDP同用该表。sniff-only身份不得改拨未授权的字面目标。Fake-IP目的保护不因自定义地址绕过。新代新流采用新表，旧流保持既有目标；计划绑定不能替换hosts定义，多运行时的pool/epoch/关闭状态独立。

`dns.use-hosts`仅控制对外A/AAAA/CNAME，不关闭内部hosts。静态应答TTL10、缺族本地空答，早于Fake-IP和AAAA抑制；IP终点不额外补CNAME，dangling alias查询最终名并恢复原Question/ID、补原名CNAME，回答最多64条，显式CNAME查询返回第一跳。route/proxy/direct和命名DNS上游bootstrap共用表；系统hosts由use-system-hosts单独控制。根DNS仍只向显式字面UDP/TCP地址发包，不继承主policy/rule dialer/Fake-IP，IP文本hosts键也不能改根socket目的地；新增真线包与零包测试验证隔离。

不宣称完整Go等价：内部选址保留首地址策略，未复刻Go随机地址分布；显式apex/suffix优先于`+.`合成项，修正Go map顺序歧义；内部dangling alias沿原角色查询最终canonical名，修正Go LookupIP忽略该终点的遗漏。`lan`动态展开、scope IPv6、单标签alias、非法key和资源超限严格拒绝，未把这些功能当inert放过。共同场景不以随机分布、NSS或mDNS为验收范围。

先编写13项hosts、2项配置、11项core、5项DNS及3项transport新测试，合计新增34项。最初两次定向均编译失败（Hickory Message.metadata.id/Record.name字段及旧子模块所需cfg(test) Ipv4Addr导入），原记录保留；修正API使用后带`hosts`过滤的五包定向35项通过，其中新hosts包13项因测试名称过滤未运行，不能把35当成全部新用例。首次全门禁在严格Clippy collapsible-if停止，合并系统hosts条件后，最终fmt/严格Clippy/完整workspace **2582项、65 suites、0失败忽略**通过，含hosts13项。相关五库Release **980项/5 suites/0失败忽略**、workspace Release及ARM64 musl构建通过，没有放宽功能断言或复建sanitizer。

新增原生设施 `tools/hosts_interop.py` 复用既有DNS/TCP/UDP/控制面/重载helpers，只使用合成配置及全程owned双栈loopback端点。首版设施9项pure selftest通过，旧Rust9项均因启动拒hosts失败，Go6组通过/2组在末尾quiet失败；当时未记录具体FD，不能声称捕获了某条落败连接。核对Go双栈并发拨号后发现夹具允许A/AAAA竞争却假定单请求仅建一TCP，修正为普通上游固定A、AAAA空答；自定义IPv6应答、实际IPv6重载流、业务字节、quiet、期限和零功能重试断言保留，新增第10项纯测试通过，原脚本与失败JSON/log留存。最终同一设施SHA `5e02b87aebe9c90bfc97d0adfddb90b077f3275e8c8e743b98f9095854a33c07` 对旧Rust **0/9**、固定Go **8/8**，对新Rust **8/8共同组+1策略**、Go **8/8**通过；17个逐端case、19个进程全部TERM退出0、零功能请求重试。

八共同组覆盖exact/localhost覆盖、多IP/IPv6关闭下AAAA、CNAME/本地链/最终上游别名、通配符优先级、DNS开关与真实SOCKS/HTTP入口及UDP、首跳域名和IP规则、HTTP出站实际IP线包、hosts热重载/旧TCP尾回复/坏配置保旧/移除后走上游，以及独立Fake-IP路径；SOCKS与HTTP出站的hosts IP线包另由Rust core单测覆盖，不混入新Go共同组。额外Rust策略验证内部dangling canonical查询，未冒充Go共同通过。所选固定Go `ac017cdd`（二进制SHA `a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e`）回归：TCP **176严格/1一致观察**、DNS **190严格**、HTTP **30严格/3差异观察**、UDP **61严格/7观察（6差异）**、HTTP重载 **11共同组/两端22严格及6 Rust策略**、DNS重载 **6共同组/两端12严格及3 Rust策略**通过；观察不混加，未另跑全部加密协议矩阵或整套Python设施，仅新增10项工具单测。

最终755份源码/构建/工具清单SHA256 `bf3f6aadfeac8d4097c7bdef1b7679d0214ebd54c4b44bfcec4e57ae02b9d440`，最终门禁/Release/cross/原生/所选回归/Release库各阶段输入逐字一致。host主程序 **7,738,032B**、SHA `3b483ad4f5e8937b45b107abe4f6eee9e2a16e8f7392ed4fb3775c51aeeb7661`；ARM64 musl静态ELF **8,496,184B（约8.10MiB）**、SHA `046f1f735aa14f99b1aede71b355dfa4a8022f4773987a7972cc5c24bd823d29`，machine183、无INTERP/DYNAMIC，较前批增加45728B。仍z/fat/unwind，TCP256/UDP64/health8保持，未测本批RSS/吞吐或设备收益。

证据前缀 `target/hosts-*` 保留两次编译失败、首次Clippy失败、原生首版源码/原始失败及修后旧/新对照、工具10项、最终门禁/Release/交叉构建/所选Go回归/Release库、每阶段源码清单、产物身份及阶段审计。三Agent分工并完成生产/文档和原始证据独立只读审查。本批无SSH、真实节点请求、部署、Nikki重启、路由器配置/UI修改；没有OpenWrt当前产物运行、透明路径或长稳验收，测速面板批量2秒clamp仍未改，迁移目标保持active。

## Nikki 自动组手动选择与解除固定（2026-11-14）

修复 `PUT /proxies/自动选择` 返回 `Must be a Selector` 的核心兼容缺口。原core仅接受Select；自动组走独立AutomaticState，单独放开API类型检查仍不会实际切换。现Select/URLTest/Fallback接受合法直接成员，LoadBalance及叶节点继续400，空/未知成员400且不改变原选择。URLTest/Fallback输出独立fixed字符串，now仍是实际可用成员；PUT当前now也必须创建pin，不能按当前路径相等跳过。DELETE仅解除这两类自动组的固定；整组delay按Go在query校验前解除，即使query错误也清除desired，single delay和Selector不变。

manual_override与URLTest容差的selected、RR/sticky状态分开，置于原freshness排序之后优先；保留能力过滤、嵌套和纯peek，未把不支持的固定节点直连。URLTest dead保留fixed并回退，恢复后重新优先；Fallback在权威探测失败发布时清fixed，Go则在选取查找（包含GET view调用Now）时清。已知dead的Fallback PUT请求既有有界调度器异步刷新，未复制Go Set内独立同步5秒probe；普通连接失败仍只请求测量。上述时序/资源策略差异明确保留，不宣称全Go选路和UDP能力行为等价。API测速历史与后台自动健康仍独立，本批未合并它们。

持久化枚举手动Selector成员及自动fixed，不保存动态now；运行态空tombstone在最终handoff继承时阻止旧pin复活，写盘前过滤后复用原v1格式，磁盘decode空名仍malformed。257条/512KiB/512B、单writer/dirty代号、epoch停写、失败回滚和退休代409保护保持。Fallback健康失败仅清运行态，旧desired仍可重载恢复；用户DELETE/整组测速才清desired。store-selected:false不读写原缓存，缺失成员的desired保留及显式清除均有测试。

成组新增routing8、core13、API8项，共29项。首次定向API **182过**、core **347过/2失败**，routing因Cargo失败尚未运行：一处Select夹具误带自动组选项tolerance，另一处Fallback夹具仅为第二成员测量，却忽略既有fresh Alive优于Unknown的策略；保存失败源码后，Select移除不适用选项、Fallback先为两成员发布有效测量，保留原功能断言，生产策略未放宽。最终三库定向 **581项/3 suites**通过。首次全门禁仅因新增嵌套if触发严格Clippy停止，合并条件后fmt/严格Clippy及完整workspace **2611项/65 suites/0失败忽略**通过；三库Release **581项/3 suites**、workspace Release与ARM64 musl构建通过。

新增原生工具仅用owned loopback HEAD与带node-a/node-b标记的CONNECT代理，中文组名使用percent编码；10项纯工具测试通过。测试不将单节点API delay当作Rust组健康发布：合成组interval1秒，Go初始依per-URL真实历史，Rust依本代last-probe/health-stale和owned HEAD，健康变化用有界15秒且逐次记录的publication观察同步，随后严格断fixed/now并执行一次实际TCP。Go10秒选择缓存不被盲目改预期或整组测速清pin绕过，readiness轮询不计功能PASS或功能重试。

首次实际设施运行Go四功能组通过，Rust被夹具的lazy:false挡在启动；两份合成配置的`-t`精确对照确认仅去lazy即可启动，未为测试放开生产schema。后将lazy:false仅用于Go的eager-health夹具，Rust沿原生eager调度，配置差异写入FIXTURE_POLICY；保存旧脚本/原始JSONL/log和诊断。最终同一设施对旧Rust **四功能组失败**（固定字段缺失及手动请求400）、Go **四组通过**；对新Rust及Go各 **四功能组全部通过**。四组为PUT/错误/同now固定、健康及实际TCP故障恢复、group/single delay解除语义、固定重启重载及clear不复活；每端另有一个candidate-lifecycle包装，不能把包装当新功能组。新进程两端各两次restart及最终TERM，共6个TERM退出0，功能请求0重试；Go Fallback解除可由publication GET view触发，未误称一定由首次TCP触发。

固定Go `ac017cdd`、二进制SHA `a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e`，所选回归控制面 **176严格/13策略**、TCP **176严格/1一致观察**、HTTP **30严格/3差异观察**、HTTP重载 **11共同组/两端22结果及6 Rust策略**通过，观察/策略不混加；未另跑完整Python、加密协议矩阵或ASan/TSan。生产与原始证据分别独立只读审查，无新增阻断。

最终760份源码/构建/Python输入SHA256 `b0d3af7fbcc07532667619720527d1fdb8e23b83a6893d1432a3347bdd6a3929`，最终门禁/工具测试/Release/cross/新原生/Release库/所选回归逐字相同；focused阶段只冻结663份Rust/build输入，避免与正在编写的Python设施混称同一范围。host **7,738,048B**、SHA `30691fc02b7ba188548b4f96d30643d21c4e65a7eb88b0758da7733d91e6afdb`；ARM64 musl静态ELF **8,499,328B（约8.11MiB）**、SHA `2bced1e8b68355604d0d0f1a8a96b09a03849dc61c6754e7ffad878aea34b2c2`，machine183、无INTERP/DYNAMIC，较前批增加3144B。z/fat/unwind、依赖/lock/features及TCP256/UDP64/health8均保持，未测本批RSS或吞吐。

证据前缀 `target/automatic-selection-*` 保留失败测试原文、各版设施源码、首次及最终日志/JSONL/exit、源码清单、产物身份与阶段审计。此次为用户单独提出的Nikki缺陷修复；整体自动迁移目标仍paused。本批无SSH、真实节点请求、部署、Nikki重启或真实配置/UI改动，未做当前产物的OpenWrt运行、透明路径或长稳验收，设备效果待另行部署验收。
