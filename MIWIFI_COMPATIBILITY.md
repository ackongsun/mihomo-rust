# miwifi 已下载订阅与 Rust 迁移缺口

核对时间：2026-11-08。原始逐文件审计基线：`ab54ebf`；下面的逐文件表保留当时结果，“剩余优先级”和末节按当前工作区更新。只读检查路由器已有文件、Nikki 设置和进程配置目录；没有更新订阅、修改路由器配置或连接真实代理节点。本文只保留数量、协议枚举和固定诊断，不保存节点地址、名称、UUID、密码、公钥或订阅链接。

本批Linux `tproxy-port` TCP＋UDP已接线；Mac **875项Rust门禁**及fmt/clippy、Linuxcross/clippy、设备平台11项＋启动专项6项、Python57项、普通Go1512严格/47策略通过。设备私有namespace loopback-uid/NAT矩阵 **80项通过**（76共同严格/2Rust策略/2Go观察）并清理，非LAN/veth/Nikki或设备加密透明验收。Release已重建；最终六包ASan/TSan各 **388项通过**，无新增豁免/环境调整；中间两项process原3秒偶发失败根因仍未明，仅增强测试失败诊断，不称产品已修复。UDP TUN、设备UDP DNS/完整IPv6接管、控制接口、DNS策略和部分Reality等缺口仍在，5份配置不能原样替换。

前一DNS/Fake-IP批次的850项Rust、34项Python、Go DNS190/190、Release/musl、ASan/TSan各352项和miwifi TCP DNS/70001B/重启等6项隔离验收仍保留，均不覆盖本批透明路径。该DNS批普通10工具992严格/15策略通过，VMess仅诊断条件通过；本批普通VMess520/32通过，但不解释或关闭历史失败。

## 实际使用与订阅范围

- 路由器为 aarch64。正在运行的 mihomo 进程使用 `/etc/nikki/run`；该目录的运行配置节点与 `subscriptions/cfg070caa.yaml` 一致：**1 个 SS AES-256-GCM，显式启用 UDP**。
- Nikki 设置为 **TCP TPROXY、UDP TUN**，启用 DNS、Fake-IP、IPv6 代理及 IPv4/IPv6 DNS 劫持。这里核对的是设置与生成配置，没有据此声称抓包验证了所有防火墙路径。
- `/etc/nikki/subscriptions` 有 5 份 YAML，共 **37 条节点记录（跨文件未去重）**。未发现 gRPC/H2、Trojan、SS2022、Hysteria2 或 TUIC 节点。
- 批次结束时只读复查这5份文件，大小与mtime均未变化，原始订阅审计基线未因文件更新失效；这不是节点可达性或整份配置可加载的验证。
- 现用 SS 节点的协议与配置字段在 Rust 支持范围内，但**5 份订阅及生成的运行配置均不能原样交给当前 Rust 使用**。缺口同时存在于全局配置、规则、路由器入口和部分节点选项。

## 原始逐文件核对（`ab54ebf`，不是当前完整能力表）

| 已下载文件 | 节点与结构 | 原审计时的具体缺口 |
|---|---|---|
| `cfg070caa.yaml` | 1 SS AES-256-GCM，UDP 开启；1 select；60 条规则 | 节点单独编译通过。整份配置仍有控制接口、DNS 服务和 GEOIP 规则阻塞；它是现用节点的来源 |
| `cfg1d0caa.yaml` | 21 VMess WSS + 13 Reality Vision；29 组；18129 条规则 | 21 个 VMess 单独编译通过，alterId 均为整数 0；13 个 Reality 均因顶层 `alpn` 被隔离。另缺 `mode: Rule` 大小写兼容、7 个 url-test、1 个 load-balance、92 条 PROCESS-NAME 和 1 条 GEOIP 的支持 |
| `cfg060caa.yaml` | 1 Reality Vision；1 select；61 条规则 | `support-x25519mlkem768: true` 被隔离；还有 DNS、控制接口、GEOIP、RULE-SET 与 domain/MRS 规则提供器 |
| `cfg1a0caa.yaml` | 1 Reality Vision；1 select；61 条规则 | 原文有重复 YAML 映射键，当前 Rust 严格拒绝；经 Ruby 内存规范化得到的字段分析视图中，节点仍被 ML-KEM 选项隔离。还有 Fake-IP、DoH、DNS 策略、2 条 RULE-SET 和 domain/ipcidr 两类 MRS 提供器 |
| `subscription.yaml` | 0 节点；11 select；1353 条规则 | 组中有 22 处成员引用在本文件内无定义，且没有 proxy-provider；单靠本文件不能构造完整节点图。另缺 DNS、控制接口和 GEOIP |

34 节点文件没有显式 `udp: true`；当前 Rust 不会为其中节点开放 UDP。这是配置默认行为需要单独评估的边界，不能把 TCP 编译通过称为其 UDP 也已可用。

逐节点结论来自当前 Release 依赖构建的只读配置编译工具：直接调用现有 `RuntimeSnapshot::from_config`，不初始化 DNS、TLS 信任或监听器，不建立连接。将 13 个 Reality 节点**仅在内存中去掉 `alpn` 后**再次编译，13 个均可接受；这证明当前隔离原因，不证明改配置后真实节点一定可连。原始订阅未改动。

## 当前剩余优先级

| 优先级 | 需要补齐 | 具体依据与验收边界 |
|---|---|---|
| P0 | 设备UDP DNS与DNS劫持验收 | 主机850项Rust/34项设施、Go DNS190/190、Release/musl及ASan/TSan各352项通过；miwifi已验TCP DNS/Fake-IP/重启恢复。设备UDP DNS和实际IPv4/IPv6劫持仍未验，不能以主机或TCP短测代替 |
| P0 | TPROXY实际验收与UDP TUN | Linux TCP＋UDP TPROXY已接线并过最新Mac875项门禁；Linux cross/clippy与设备平台11项通过；loopback-uid/NAT的IPv4/IPv6连续包、双客户端/延迟回复80项已通过；veth setup失败且无对应模块文件，LAN/Nikki仍待验。Nikki当前UDP用TUN，TPROXY UDP不能代替尚未实现的TUN；不能只放开字段或据单次成功宣称可切换 |
| P0 | 生产服务集成与 IPv6/DNS 劫持 | cross入口和前批隔离短测已完成；还没有安装/切换现用服务。需Nikki服务生命周期、IPv4/IPv6透明入口/劫持与资源验收，随后才评估生产替换 |
| P0/P1 | 控制 API 与 Nikki 对接 | 所有订阅设置 external-controller；现运行配置还有 secret、external-ui、profile。当前控制监听明确拒绝。需认证、节点/组查询切换、配置/连接/流量及重载所需接口；本批store-fake-ip不等于选择持久化/UI服务 |
| P1 | 剩余 DNS 策略与普通缓存 | 原审计中现运行配置5个普通上游；cfg070caa/cfg060caa各4个普通上游，cfg1a0caa有4个HTTPS+2个普通上游，subscription有8个普通上游（均为字段统计，非可达性测试）。当前仅普通literal-IP UDP/TCP，非空fallback、DoH、bootstrap、nameserver-policy、respect-rules等仍阻塞对应原配置；cache固定0、IPv6 Fake-IP未实现 |
| P1 | 真实 GeoIP/GeoSite 数据与提供器 | MMDB GEOIP/LAN的TCP/UDP及合成数据验收已完成，不再列为“无规则接线”。现用真实数据库、GeoIP.dat/GeoSite/MRS、下载/更新与设备内存仍需分别验收；不得删除真实规则绕过 |
| P1 | Reality 配置兼容 | 顶层 `alpn` 拦住 13 个节点；ML-KEM 允许标记拦住另外两条记录。先按固定 Go 行为和合成服务端补测试，区分配置选项兼容、固定 Chrome120 指纹与真正新增 PQ 密钥交换能力 |
| P1 | 自动组与规则提供器 | 实际有 url-test/load-balance 和 domain/ipcidr MRS、RULE-SET。需有界下载、更新、缓存、解析与路由接线；不能只开放字段或改成静态 select |
| P1 | `mode` 大小写、进程规则 | 大订阅使用 `Rule`；PROCESS-NAME 有 92 条。需核对 Go 的大小写及 OpenWrt 进程元数据行为，不能静默丢弃规则 |
| P2 | gRPC/H2 与其他新协议 | 本次文件中没有这些节点；降低优先级。嗅探也未在现运行配置启用，本次不以它替代上述真实阻塞 |

## 容易误判的边界

- 当前 Go Reality 路径调用 `GetRealityConn` 时不传普通 TLS 的 ALPN 覆盖。13 条记录的 ALPN 实际是**单个字符串 `h2,http/1.1`**，不是两个独立协议名；不能未经验证就在 Rust 中拆分或照普通 TLS 发送。
- Go 的 `support-x25519mlkem768: true` 表示不移除指纹中的该组，并不单独证明服务端只接受 PQ。Rust 目前只允许 false，且 chrome 对应固定 Chrome120；应分别验证允许标记与新浏览器指纹/PQ 需求。
- 原审计中部分 provider、DNS/profile/IPv6 字段曾被接受后丢弃。本批已显式建模 DNS 上游/角色/IPv6解析与store-fake-ip，并拒绝非空未实现DNS策略、store-selected等；其他未建模顶层字段仍有容忍范围。不能用“YAML能解析”证明功能生效，更不能把IPv6真实DNS解析误当作TUN/劫持已实现。
- 重复键和缺失节点引用属于文件本身也需要处理的问题。不能通过放宽解析、凭空补节点或静默直连来换取加载成功。
- 运行配置同时生成 redir/tproxy/TUN 字段，不代表三种入口都经过真实流量验收；本次按 UCI 的 TCP TPROXY、UDP TUN 排序。顶层tproxy-port现绑定TCP/UDP，不关闭Go配置语义的一半；redir/TUN仍拒绝，Nikki当前UDP TUN路径仍缺。

## 源码依据与本次材料

- `crates/mihomo-config/src/model.rs`、`dns.rs`：全局功能拒绝、mode校验、select限制，以及DNS/profile显式支持与拒绝范围。
- `crates/mihomo-core/src/vless.rs`、`vmess.rs`、`ss.rs`：实际节点选项白名单和 TCP/UDP 接线。
- `crates/mihomo-rules/src/rule.rs`、`crates/mihomo-geodata/`：基础/GEOIP/LAN规则和本地MMDB；RULE-SET、PROCESS-NAME仍未实现。
- `crates/mihomo-dns/`、`crates/mihomo-transport/src/dns_exchange.rs`、`crates/mihomo-core/src/dns.rs`：DNS服务、普通上游、同一Fake-IP池及TCP/UDP恢复接线；实现不等于已完成本批验收。
- `crates/mihomo/src/runtime.rs`、`transparent_tcp.rs`、`transparent_udp.rs`、`udp_channel.rs`及transport `transparent.rs`：TPROXY TCP/UDP成对监听、原始目标、共享通道与取消/资源边界；`main.rs`/`build.sh`为CLI/目标构建入口。
- 固定 Go 源码 `transport/vmess/tls.go`、`component/tls/reality.go`：Reality ALPN 与 ML-KEM 标记语义。
- 仅含脱敏统计的本地材料：`target/miwifi-subscription-features.json`、`target/miwifi-subscription-details.json`；原始配置只经内存读取，没有写入本地或版本库。

原始实际配置审计为静态/编译检查，没有测试真实节点可达性、吞吐或长稳，也没有修改生产源码/路由器状态。随后隔离设备验证和迁移代码进展按下节分别记录。


## 前批GEOIP与DNS/Fake-IP迁移记录（2026-11-08）

- 已接通本地 MMDB GEOIP 的 TCP/UDP 规则匹配及启动资源加载，并完成合成数据库的 Go/Rust 122 项验证；GeoIP2/sing/Meta、LAN/no-resolve、错误 fail-closed 均已接线。GeoIP.dat、GeoSite、MRS 仍未完成。原审计表中 GEOIP 阻塞已取得这一范围的进展，不能据此称整份 Nikki 配置已可用。
- `./build.sh cross` 已可构建 aarch64 musl 静态 ELF，miwifi 隔离实例完成合成 GEOIP/认证及 HTTP/SOCKS/CONNECT 70001B 基础验证和退出；原表中的“cross 占位”属于审计时点，现已关闭。当前没有生产服务安装/切换、真实透明接管或负载/长稳验收。
- DNS/Fake-IP 已实现普通 UDP/TCP、显式主/代理端点/DIRECT角色、Hickory全消息与cache0、共享IPv4池/filter。池≤1000条、快照≤512KiB、单writer每5秒合并并原子保存，正常停机最终保存；DNS和实际TCP/UDP出站共池，未知地址拒绝，UDP四槽先验证真实来源再恢复别名。数字Domain尾点/mapped与双fake同real延迟回复已有主机实测。
- Go DNS 初轮188/190发现Rust512B大答截断尾部残留，经完整wire回归先失败后调用Hickory公开`trim()`修复；修后850项Rust门禁（DNS24）、34项Python设施及Go DNS **190/190**通过。主机Release **7,166,416B**，aarch64 musl **7,101,440B**、静态ELF无INTERP/NEEDED；普通cache观察仍是Go上游1次/Rust2次，明确保留差异。初轮失败与修后日志分别保留，详见兼容记录。
- DNS/Fake-IP版本 miwifi 隔离实例完成6项：TCP DNS、Fake `.4/.5`、fake→domain规则/合成上游→设备uhttpd70001B、退出restart保留映射且cursor `.6`并再次传payload、最终关闭、核对身份后清理。单样本VmRSS **4364KiB/4 threads/13 fds**，不代表峰值。设备最初两轮因BusyBox sleep不支持0.05在夹具停止环节失败，诊断后改整秒等待，未改业务断言；失败/诊断/最终记录均在`target/dns-device*`。没有替换Nikki现用实例；设备缺socat/显式端口nslookup路径，**UDP DNS未验**，透明/IPv6/负载长稳也未验。
- 该DNS批ASan/TSan各 **352项通过**，覆盖config/dns/transport/core/mihomo五包、nightly重建std与一致RUSTFLAGS/RUSTDOCFLAGS，复用独立target、不加豁免；详见兼容记录和`target/dns-asan-final.log` / `target/dns-tsan-final.log`。这不是设备负载或第三方C/汇编全量插桩证据。
- 上述DNS批未补DoH/DoT/DoQ、域名bootstrap、复杂DNS策略、普通DNS缓存、IPv6 Fake-IP或透明入口，不能据此称5份订阅已能原样加载。其SAN已完成；下一TPROXY批的独立验收见下节。5份订阅大小/mtime复查未变的结论仅属于当次审计，不自动延伸到后续设备检查。
- 普通10个工具（含DNS）合计 **992项共同严格/15项Rust策略通过**。VMess初轮3项严格/1项策略失败根因未解；16组Go-only诊断208项不能关闭原失败。一次完整原run_suite的诊断包装另有 **520严格/32策略通过**、54个candidate正常退出，256个UDP包的有界source/length/hash采样首尾未观察到自echo/跨case增长。但Go/Rust从silent改debug并增日志线程/采样会改变调度，不能视为普通同等时序条件，**不能合并宣称1512/47普通整轮全通过**。证据与完整限制见 `COMPATIBILITY.md`，诊断文件位于 `target/vmess-dns-full-diagnostic-1794079856489623000/evidence.jsonl` 和 `target/vmess-dns-full-diagnose.log`。


## 本批TPROXY接线及待验边界（2026-11-08）

- `tproxy-port`在Linux原子绑定同端口TCP/UDP；allow-lan false固定127.0.0.1，允许LAN且wildcard时分开IPv4/IPv6-v6only，只有地址族不可用允许省略一族。权限/地址冲突/必需资源失败阻止启动；非Linux真实bind为固定Unsupported。应用不自动安装生产防火墙、策略路由或切换Nikki。
- TCP从accepted local_addr/getsockname、UDP从有效originaldst cmsg取得原始目标；不将缺失元数据猜成本地监听，不消费认证或协议前缀。来源IP/port进入FlowMetadata，复用Fake-IP/规则；未知fake/拒绝不回退DIRECT。透明UDP在协议来源授权后使用原始目标（含Fake-IP）源地址回复，不以其他socket替代绑定失败。
- ordinary/透明TCP共256额度，SOCKS/透明UDP共32flow/关联；透明flow按source+originaldest隔离、单任务串行、mpsc1和60秒idle，成功收发续期，满额/满队列立即drop。双family最多162个65536B数据缓冲，约10.125MiB，不含协议/TLS/内核或其他服务，非设备RSS。平台复用Linux-only socket2/nix safe API，无新增业务unsafe。
- 回复socket未connect、仅send_to，与Go connected回复socket＋后续读循环不同；已在设备loopback-uid/NAT实际内核路径验证连续包、双client、延迟reply及IPv4/IPv6，不将该拓扑外推LAN/Nikki；Go首alias差异单列。
- 新增UDP12/TCP5/runtime2/common1/config1/平台nonLinux1项，Mac全量 **875项**及fmt/clippy通过，包含后加3项设施example；Linuxcross/严格clippy、设备私有namespace的11项Linux平台unit通过。主机Release **7,199,840B**、aarch64 musl **7,206,880B**，不是RSS；平台已用Tokio UdpSocket::from_std＋async_io接safe nix recvmsg，没有新增业务unsafe。首次AsyncFd弃用warning已修，initiallog保留。
- 最后3项设施example加入前，本批六包ASan/TSan各 **385项**通过，nightly重建std、编译/doc同flags且无新增豁免，日志`target/tproxy-asan-final.log`/`target/tproxy-tsan-final.log`。11个普通Go工具 **1512严格/47策略**回归通过（含普通VMess520/32），记录`target/tproxy-stage-interop-matrix.json`；历史VMess失败根因未解，不能用本次通过关闭。这些主机结果与本批设备80项分别报告，不能代替LAN/Nikki验收。
- 设备unit runner初轮缺stat退出127，改readlink identity后11/11通过；矩阵首preflight缺nohup，改POSIX HUP supervisor后上传成功，但veth创建不支持且无对应模块文件，setup失败并清理。修后最终80项已在明确loopback-uid/NAT私有namespace通过、退出0并清理（`target/tproxy-kernel-device-pair-verified.log`），不记LAN/veth验收。76共同严格/2Rust alias策略/2Go观察；Go/Rust×DIRECT/SOCKS四lane各10nftcounter增量、每candidate9FIB，lane内v4/v6 origin精确请求/实际source证明真实路径。Rust分别回复`.4/.5`、Go两payload均首alias`.4`，不复刻该差异。固定61111/61112 UID、优选源FIB、OUTPUTmark/PREROUTING TPROXY和真实UDP上游端口DNAT，wire源端口/目标保留且counter受检；9项FIB包含root专表和backend返向源已验。
- 两次IPv6source失败由kernel local metric0优先导致，夹具增加root UID专表；Go代理Fake TCP补上backend normal DNS。Rust代理空包另有精确nft因果诊断：Go SOCKS返向prefsrc错误时wrong+1/correct0、客户端5000ms失败；仅修两条reverse route后correct+1/wrong0且client通过。Rust来源过滤/产品实现/功能断言均未改，证据`target/tproxy-socks-return-diagnostic-1794083574954769000`，不写成产品修复。
- 中间`target/tproxy-kernel-device-final.log`失败另因origin假定HELD必须早于跨flow RELEASE，证据`1794083794627851000`仅有20B RELEASE先达；改固定两槽按任意顺序收齐后各peer回复，无sleep/额外request/ACK/retry、原5秒/业务断言不变。3项Rust设施测试已进workspace，修后875及Linuxclippy通过，产品源码未变。Rust启动单样本4020KiB/DIRECT、4028KiB/SOCKS，各4threads，非负载峰值；整个80项清理完成、netns列表空、avail94216KiB为单次观察，未动生产。
- 设备 **6项专项通过**：v4 TCP/v4 UDP/v6 UDP占用启动回滚、无mixed/paired残留；TCP自身守卫ActiveOpens+1和UDP自身入/出+1、无反射；2条半关闭DROP在TERM后2.483秒退出0，2个probe退出0/无data，<5秒。首轮DROP fixture误等ESTABLISHED而实际CLOSE_WAIT08，仅修观察并将诊断probe窗口5→10秒，产品deadline不改；失败/最终证据分别在`target/tproxy-startup-device-1794082293354764000`与`target/tproxy-startup-device-1794082476772872000`。
- Mac后续完整check曾有2个process用例超过原3秒被夹具结束（`target/tproxy-check-complete.log`），未改断言/超时；process6定向及完整872/严格Linuxclippy随后通过（`target/tproxy-check-verified.log`/`target/tproxy-linux-clippy-verified.log`），根因未定位，保留观察。Python设施最终57项-Werror通过（`target/tproxy-python-verified.log`）。
- 含3设施的中间ASan在同两个process原3秒断言再次失败（`target/tproxy-asan-pair-final.log`）。两批6进程/三输出策略诊断均预期exit1、约4–113ms，TLS stderr143B/MMDB127B；原ASan harness另次6/6在0.30s通过，未捕hungstack，不能归因pipe/线程或称根因已修复。只给process失败分支加kill+wait后的状态和前4096B stderr escape_debug，原3秒predicate/断言全部不改，无产品变化。
- 最终相同命令完整门禁 **875**、六包ASan/TSan各 **388全部通过**（含3fixture），无新增豁免/环境调整；日志`target/tproxy-check-diagnostics-final.log`、`target/tproxy-asan-diagnostics-final.log`、`target/tproxy-tsan-diagnostics-final.log`，helper后Linux严格clippy（`target/tproxy-linux-clippy-diagnostics-final.log`）与Python57亦最终通过。Release/cross最后重建退出0、字节/hash与已验artifact相同（musl与设备80已验版本一致，静态ELF无INTERP/NEEDED）；完整SHA见COMPATIBILITY。最终通过不覆盖历史偶发失败；当前拥有的全部进程/namespace已清理。
- 此实现不完成Nikki当前UDP TUN、redir、控制API、DNS劫持/完整策略、IPv6 Fake-IP、自动组/provider/规则缺口；不能称Nikki可直接替换或原配置已可使用。已验设备连续包/隔离流只限上述loopback-uid/NAT，LAN/veth、Nikki、设备加密透明协议及负载长稳仍待。
