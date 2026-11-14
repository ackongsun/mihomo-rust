# mihomo-rust

本轮接入 `dns.fake-ip-filter-mode: rule`：支持八类有序域名规则，首命中决定 fake-ip/real-ip，未命中默认 fake-ip。复用现有 GeoSite、domain/classical provider 和运行代资源；正则通过独立有界叶包复用 fancy-regex，支持常用 lookaround/后向引用，明确拒绝未对齐语法。动态资源更新重新匹配，兼容重载保留活跃 Fake-IP 池、游标及旧地址反查。

最终门禁 **2298项 Rust（62 suites，0失败/忽略）**、新功能 **74组Go/Rust共同场景、12组启动拒绝对照和10项Rust策略**通过，连同九个相关原生回归工具和CLI3项通过。首次发现的正则前向引用校验缺口已修复并重新对照，原始失败保留；本轮没有部署或设备运行验收，历史未解决项不关闭。相关六库 **ASan/TSan各1349项（无报告）**、Release和ARM64 musl构建通过，musl主程序 **14,020,920B（约13.37MiB）**；Python设施652项沿用本批工具源码未变的通过结果。范围详见[兼容记录](COMPATIBILITY.md)。

前一批让同一运行代的代理与加密 DNS 复用 TLS 客户端配置：按启用功能合并验证需求，DNS 始终验证证书，代理 skip-verify 独立；失败缓存、候选隔离和取消均有边界验收。先完成信任初始化再进入 DNS 缓存 IO，普通节点/禁用 DNS/Reality 本身不触发原生信任。复用现有 rustls Arc 配置，没有新增依赖。

`./build.sh check` **2217项 Rust（61 suites，0失败/忽略）**、相关四库 **ASan/TSan各1090项（无诊断）**、Release、十个本地互通工具及 CLI **3项**通过。ARM64 musl 静态主程序 **13,880,496B（约13.24MiB）**。本轮仅验证了共享行为与兼容边界，尚未量测启动耗时/峰值RSS；测速/API/资源下载的TLS owner仍独立。未部署或访问路由器，历史失败未关闭，迁移继续进行；证据见[兼容记录](COMPATIBILITY.md)。

前一批完成实现质量 review 的五项修复：WebSocket 握手双向唤醒、安全配置/重载诊断、出站能力查询集中、DNS 端点共用语法和 DNS 服务循环可读性。新增纯叶包复用既有 URL 与 PKI 类型；重载接口及正常配置接受范围保留。后续架构收敛建议见 [架构记录](ARCHITECTURE.md)。

最终 `./build.sh check` **2205项 Rust（61 suites，0失败/忽略）**、Release、相关六库 **ASan/TSan各1259项（无诊断）**、八组本地互通工具和 CLI **3项**通过；ARM64 musl 静态主程序 **13,880,688B（约13.24MiB）**。仅本轮所选检查全绿，历史 TSan、SS2022 夹具及 TUN helper.pid 失败未关闭；Python设施本轮未重跑。按要求未访问或部署路由器，未进行本轮 OpenWrt 运行验收，迁移仍在进行。详见[兼容记录](COMPATIBILITY.md)。

前一批接入 `dns.fake-ip-filter` 的本地 GeoSite selector：复用运行代 catalog，普通域名与 GeoSite OR 后统一应用黑白名单；重载保留 Fake-IP reverse 映射，过滤器、catalog 与 DNS 应答缓存按代隔离。仅 active Fake-IP 要求资源，`-t` 保持纯配置校验。该批时 rule 模式和 rule-set 过滤未接线，已由后续批次实现；IPv6 Fake-IP 与自动下载仍未实现。

`./build.sh check` **2169项 Rust（58 suites，0失败/忽略）**、Python **619项**、Release、相关四库 **ASan1060项**及 ARM64 musl 静态构建通过；新功能原生 Go/Rust **88组共同对照**与本地 CLI **5项检查**通过。musl 主程序 **13,717,240B（约13.08MiB）**。**整体验证仍未全绿**：TSan1058通过/2失败并报告2处errno竞争；扩展SS2022回归116严格通过/1项Go库夹具就绪前退出，原因未证实。原始失败保留，没有盲目重跑；未部署或进行本批设备功能验收。范围见[兼容记录](COMPATIBILITY.md)。

前一本地 `GeoSite.dat` 批次：顶层 `GEOSITE` 规则、两种 DNS nameserver-policy（含 direct-follow）与活动 fallback GeoSite 过滤共享运行代内的只读 catalog，仅编译实际引用的 selector。支持 Go 默认 succinct 的四种域名类型及属性存在筛选；正则采用明确受限的 Go 公共语法子集。未引用时不读文件，`-t` 只做纯配置校验；下载/更新未实现；classical provider GEOSITE、fake-IP GeoSite filter 和 `mph` 仍明确拒绝。

该批 `./build.sh check` **2143项 Rust（58 suites、0失败/忽略）**及 Release 通过。新增 GeoSite 原生 Go/Rust **146组共同对照、2项 Rust 策略**通过，覆盖 TCP45/HTTP45/UDP45/DNS11；单位为成对场景，不与旧工具逐端断言混加。Python **603项中602通过、1失败**：既有 TUN supervisor 用例在等待 helper.pid 阶段失败，原因未证实；单项诊断通过不能关闭原失败。相关八库 **ASan/TSan各1324项（无诊断）**及ARM64 musl静态构建通过，主程序 **13,716,456B（约13.08MiB）**；本批未做设备操作或运行验收。Python失败仍使本批验证并非全绿；当前证据和原始失败见[兼容记录](COMPATIBILITY.md)。

前一批接入 SS2022 TCP/UDP 出站：支持三种 `2022-blake3-*` method，AES 支持最多 7 个 EIH，复用固定生态版本的公共 v2 crypto，并以薄 framing 限制连接缓冲和关联状态。

Rust 门禁 **2097项**、Python **583项**、相关四包 **ASan/TSan各945项**及 Release 通过；SS2022 互通 **117项严格检查、6项Rust策略**通过，另有19项观察。原生 Go CLI 与独立 Go 库 fixture 分开验收，后者覆盖 EIH 和 Rust 完整 UDP 边界；12工具原生回归共794项严格、33项策略，另有fallback64组共同对照。ARM64 musl静态主程序 **13,220,888B（约12.61MiB）**，较上一Trojan批次增加143,416B。该SS2022轮TSan无诊断，但不关闭前批errno报告的未归因问题；该批没有Rust SS入站或设备运行验收，范围见[兼容记录](COMPATIBILITY.md)。

前一Trojan批次接入TCP/UDP出站及TLS/WSS，复用现有rustls、WebSocket和SOCKS地址编解码，使用RustCrypto SHA224。支持原域名SNI、证书验证、自定义ALPN、多目标UDP和early-data；`udp:false`保持失败关闭，不复制Go跳过规则后DIRECT回退的行为。

该Trojan批次`./build.sh check` **2066项Rust**、**562项Python设施**及相关四库 **ASan920项**通过。Trojan Go/Rust **52项共同严格检查、2项Rust策略、2项Go观察**通过；十工具合计 **593项严格、21项策略**，另有fallback **64组共同对照**。**TSan920项断言全部通过，但报告1处errno竞争并退出101，仍未通过**。Release与ARM64 musl构建通过，静态主程序 **13,077,472B（约12.47MiB）**。本批未访问或部署路由器，验收与产物见[兼容记录](COMPATIBILITY.md)。

前一DoT批次接入 DNS-over-TLS：`tls://`上游默认端口853，复用现有rustls与DNS TCP消息边界，支持域名独立引导、各解析角色、policy/fallback及`respect-rules`。强制证书校验，不新增依赖或后台连接池。功能与分层验收见[兼容记录](COMPATIBILITY.md)。

该DoT批次`./build.sh check` **2040项Rust**、**546项Python设施**及相关五库 **ASan1167项**通过。DoT Go/Rust **9组共同场景、18项严格检查**通过；本轮九工具覆盖 **541项严格、19项策略**，另有fallback **64组共同对照**（不同统计单位，不重复合并）。Release与ARM64 musl通过，静态主程序 **13,007,256B（约12.40MiB）**。**TSan1166通过、1失败、1处errno报告，仍未通过**；未访问或部署路由器。

前一 HTTP/2 嗅探批次为 `sniffer.sniff.HTTP` 接入明文 HTTP/2 prior-knowledge 的 `:authority`/`host` 嗅探，复用有界 HPACK 解码、原有入口/策略、1+1秒截止和精确字节重放。支持 CONTINUATION、padding/priority、Huffman及动态表；这不表示提供HTTP/2代理传输、gRPC、h2c Upgrade或TLS解密。

该HTTP/2批次 **2023项Rust**、**538项Python设施**、相关两库 **ASan 517项**通过。新增H2 Go/Rust **6组共同场景、12项严格检查**；最终原生矩阵共 **781项严格、31项策略**，另有Rust容量4项和文件日志4项。Release/ARM64 musl构建通过，静态主程序 **12,985,552B（约12.38MiB）**。**TSan 516通过/1失败并报1处errno竞争，仍未通过**；未做本批设备运行或生产部署，范围见[兼容记录](COMPATIBILITY.md)。

前一 TCP 嗅探批次接通可选 TCP 嗅探：SOCKS4/5、HTTP CONNECT 与透明/TUN TCP 的共用连接路径可从 HTTP/1 authority 或 TLS SNI 选路。TLS 复用 rustls Acceptor，HTTP 复用 httparse；默认关闭，预读有界且完整重放，支持配置重载。HTTP/2、QUIC及真实设备运行不在本批已验证范围；分层验收结果见[兼容记录](COMPATIBILITY.md)。

该TCP嗅探批次 `./build.sh check` **2005项Rust**、**513项Python设施**、相关九库 **ASan 1294项**通过；新增嗅探Go/Rust **6组共同场景、12项严格检查**及Rust Fake-IP策略通过，连同既有原生工具合计 **769项严格、31项策略**，另有Rust容量4组与文件日志4组。Release与ARM64 musl构建通过，静态主程序 **12,958,056B（约12.36MiB）**。**TSan虽1294项断言全部通过，但有1份errno竞争报告并非零退出，仍未通过**；未宣称修复此前Darwin问题。本批未访问设备或切换Nikki，范围见[兼容记录](COMPATIBILITY.md)。

前一容量批次接通运行时容量调整：完整 HTTP `PUT /configs`、SIGHUP 和库重载入口可修改 TCP 连接、UDP association/flow 及健康探测并发限额。缩容只限制新准入，不撤销已准入连接或探测；健康预算跨新旧运行代共享。旧自动组退休先停止新探测，已入网探测按原 deadline 排空，全局停机仍取消并回收。`runtime` 是 Rust 扩展，原默认值及硬上限保持；实际预算与配置视图按顺序安装，成功回执确认安装完成，不承诺跨组件瞬时原子切换。行为范围见下文及[兼容记录](COMPATIBILITY.md)，本说明不作为设备验收或 Go 原生等价结论。

该容量批次 `./build.sh check` **1968项Rust**、**495项Python设施**、相关八库 **ASan 1317项**通过；实际二进制新增容量4组通过，既有Go/Rust回归 **757项严格检查、30项策略**及Rust文件日志4组通过。Release与ARM64 musl构建通过，静态主程序 **12,848,504B（约12.25MiB）**。**TSan 1315通过、2失败并报告2处errno竞争，未通过**；相同工具链纯std复现缺失文件错误分类污染，原因与证据边界见[兼容记录](COMPATIBILITY.md)。该容量批次未访问设备或切换Nikki。

前一 PATCH 批次接通 `PATCH /configs` 的 `mode` 与 `log-level` 联合更新：复用现有日志过滤器和重载准入，失败保留两项旧值，GET及后续PUT/文件重载保持一致；不新建运行代或重读provider/DNS。**1936项Rust**、**475项Python**、相关五库 **ASan/TSan各1089项**通过；新增Go/Rust PATCH **8组共同场景、16项严格检查**通过，连同既有工具合计 **757项严格、30项策略**，另有Rust文件日志4项。ARM64静态主程序 **12,827,256B（约12.23MiB）**。本批没有PATCH设备功能验收或生产部署；macOS原生信任库曾间歇报错，失败与诊断保留，尚未精确归因。完整范围见[兼容记录](COMPATIBILITY.md)。

前一文件日志批次接通路径与轮转热更新：完整 HTTP `PUT /configs`、SIGHUP 和已附加文件日志 control 的库入口可更新 `log.log-file`、`log.log-max-size`、`log.log-max-backups` 及级别。复用单个 tracing-appender worker，日志提交失败回滚候选缓存，保护配置、provider 和 GeoIP 文件。**1909项Rust**、**464项Python**、相关三包 **ASan/TSan各669项**通过；12个原生Go/Rust工具 **741项严格检查、29项策略**通过，另有Rust实际文件轮转4项及SIGHUP验收。miwifi私有环境 **58项库测试**通过，未切换生产Nikki；没有设备CLI或LAN接管验收。ARM64静态主程序 **12,821,920B（约12.23MiB）**。当时的 PATCH 日志级别缺口由后续 PATCH 批次补齐；容量现由本批接线，TUN及透明入口完整重绑仍待推进；证据与边界见[兼容记录](COMPATIBILITY.md)。

前一独立 DNS 批次支持 UDP/TCP 监听动态启用、迁移和关闭，HTTP无需 `force`，SIGHUP与库入口也已接线。同址更新保留TCP会话；迁移完成旧查询并释放旧端口后才确认成功，绑定冲突保留旧配置。**1847项Rust**、**446项Python**、相关三包 **ASan/TSan各599项**通过；Go/Rust含新增DNS对照合计 **739项严格检查、27项策略**通过。miwifi私有环境完成 **23项新增库测试、1项既有Linux回归及7条CLI记录**，现役Nikki与宿主网络未变。ARM64静态主程序 **12,745,216B（约12.15MiB）**；验收范围及原始失败见[兼容记录](COMPATIBILITY.md)。该DNS批次之后的日志与容量更新见上文；TUN及透明入口完整重绑仍待推进。

前一 HTTP 批次将 `PUT /configs` 接入受监督重载：支持内存 YAML、运行目录内的配置文件和固定默认文件；非空 `payload` 优先。缺省 `force=false` 更新认证、规则等配置并保留实际传统监听，`force=true` 支持 HTTP/SOCKS/mixed 端口迁移、关闭、再启用及原端口协议交换，旧连接继续传输。新增端口预绑定失败时保留旧运行代；成功响应等待监听安装确认。controller 保留原地址、认证和 CORS。该批次的 DNS/TUN、容量、日志及透明入口完整动态切换尚未实现；独立 DNS 监听现由本批继续接线，仍不能称完整 Go 重载。

本批 **1824项Rust**、**431项Python设施**、相关app/API **ASan/TSan各471项**通过；新HTTP重载Go/Rust **16项严格检查、4项策略**及既有回归通过，合计 **727项严格检查、24项策略**。ARM64静态主程序 **12,718,112B（约12.13MiB）**；首轮夹具失败及仍未归因的TUN设施事件保留在[兼容记录](COMPATIBILITY.md)。本批未部署路由器。

前一 SIGHUP 批次接入了受监督的固定监听资源重载：Unix `SIGHUP` 重读启动运行目录的 `config.yaml`，规则、认证、节点、组和兼容 DNS 策略准备成功后发布，新请求使用新代，旧连接保留原代。失败保留现役服务，停机等待已准入提交并先排空连接再关闭 resolver。**1790项Rust**、**415项Python设施**、本批 app library **ASan/TSan各311项**通过；新SIGHUP Go/Rust对照 **8项共同严格检查、1项Rust策略**通过，另有既有功能 **703项严格检查、19项策略**回归通过。该批次`PUT /configs`仍返回501；端口、controller、TUN、容量及日志切换尚未实现，本批未做OpenWrt设备验收或切换Nikki。完整证据及历史失败见[兼容记录](COMPATIBILITY.md)。

DNS、透明UDP、TUN与controller已绑定入口改为按请求/新流取得当前运行代，旧流保持原代，活动统计流不再阻止旧snapshot释放。**1756项Rust**、相关三包**ASan511项**、既有Go/Rust**703项严格检查及19项策略**通过；TSan为510通过/1失败并报告1项既有特征的Darwin errno告警，完整记录见[兼容记录](COMPATIBILITY.md)。主机Release及ARM64静态构建通过，musl主程序**12,486,984B（约11.91MiB）**。受监督重载协调器及重绑/日志切换仍待接线，`PUT /configs`继续501，本批未做OpenWrt设备验收或切换Nikki。

运行代缓存事务与活跃选择继承已接到内部 owner：provider 缓存与最终手动选择一起激活，失败回滚，恢复失败阻断后续写入；准备期间的选择变更会在提交时再次同步。**1735 项 Rust**、相关三包 **ASan/TSan 各540 项**和本地 Go/Rust **444 项严格检查、19 项策略检查**通过；主机 Release 与 ARM64 musl 构建通过，静态路由器主程序 **12,494,816B（约11.92MiB）**。公开重载协调器仍待接线，`PUT /configs`继续501；本批未做 OpenWrt 设备验收或切换生产 Nikki，验收边界见[兼容记录](COMPATIBILITY.md)。

用 Rust 重构 [mihomo](https://github.com/MetaCubeX/mihomo) 的代理内核，目标是在资源受限设备（OpenWrt）上逐步兼容 Go mihomo 的配置、数据面与控制 API，并对齐既有 `../mihomo-cpp` 实现的外部行为。验证流程参照 mihomo-cpp 标准。

启动准备已支持SIGINT/SIGTERM合作取消：停止订阅下载，等待已开始的资源IO及清理，取消时正常退出且不初始化日志。1706项Rust、404项Python、十一包ASan1186项、现有Go/Rust513项严格检查及19项Rust策略通过；miwifi分阶段完成108项库测试与11项CLI检查。TSan为1185通过/1失败并有2项errno告警，已用无依赖标准库程序复现错误码污染；首轮设备端口冲突等原始记录另行保留，详见[兼容记录](COMPATIBILITY.md)。ARM64静态主程序 **11,886,624B（约11.34MiB）**。完整重载协调器仍待接线，`PUT /configs`继续501，未切换生产Nikki。

运行代后台已与监听/连接任务分离，兼容候选直接共享活跃Fake-IP映射及游标，退休后台不关闭旧流所需resolver。1687项Rust、十一包ASan1168项、既有Go/Rust513项严格检查及19项Rust策略、miwifi私有环境90项库测试与9项CLI检查通过；TSan因已独立复现的Darwin errno/TLS告警非零退出，未记为全绿。ARM64静态主程序 **11,824,904B（约11.28MiB）**。完整提交/取消协调器及公开重载仍待接线，`PUT /configs`继续501；证据与限制见[兼容记录](COMPATIBILITY.md)，未切换生产Nikki。

重载候选的缓存写入隔离已落地：选择、Fake-IP及规则资源在候选准备时不覆盖现役缓存，发布后拒绝旧代迟到写入；规则下载使用私有暂存目录。1664项Rust通过，十一包ASan及最终TSan各1145项通过；首轮TSan的errno告警已独立复现并保留，详见[兼容记录](COMPATIBILITY.md)。现有功能Go/Rust回归513项严格检查及19项Rust策略、miwifi私有环境67项库测试与9项CLI检查通过。ARM64静态主程序 **11,806,680B（约11.26MiB）**。多文件激活事务、活跃Fake-IP继承及完整资源协调器仍待接线，`PUT /configs`继续501；未切换生产Nikki。

配置热重载的运行代基础已落地：共享进程级连接记录/累计量，原子发布认证与路由快照，旧隧道继续传输；退休代有界，并拒绝过期候选与旧对象重新发布。1636项Rust、十包ASan/TSan各1104项通过，现有功能Go/Rust回归513项严格检查通过；另有5组Go-only重载合同观察，不能当作Rust公开重载互通。miwifi私有环境43项库测试与9项CLI检查通过，ARM64静态主程序 **11,775,840B（约11.23MiB）**。完整资源协调器尚未接线，`PUT /configs`仍返回501；范围及证据见[兼容记录](COMPATIBILITY.md)，未切换生产Nikki。

日志事件流批次已接线：`GET /logs`支持HTTP逐行JSON和WebSocket、级别过滤及普通/结构化格式；tracing仅投影已审计模板，文件`silent`仍可订阅DEBUG，不读取或回放日志文件。补齐OpenWrt仅有`/etc/TZ`时的本地时间。1619项Rust、396项Python、十包ASan/TSan各1087项通过；Go/Rust及回归513项严格检查通过，miwifi私有环境68项库测试和8项CLI检查通过。ARM64静态主程序 **11,794,616B（约11.25MiB）**，原始失败与验收边界见[兼容记录](COMPATIBILITY.md)；未切换生产Nikki。配置重载及内部DNS/资源连接展示仍待迁移。

前一控制面周期流批次已接线：`/connections` WebSocket立即推送快照并按`interval`更新，`/traffic`与`/memory`支持HTTP逐行JSON及WebSocket。流量采用共享一秒采样窗口与实时累计，内存来自真实进程RSS；连接升级后仍由原owner持有并受预算和关闭监督。1588项Rust、387项Python、九包ASan/TSan各1056项通过；Go/Rust对照与相关回归495项严格检查通过，miwifi私有namespace52项库测试及7项CLI检查通过。ARM64静态主程序 **11,690,448B（约11.15MiB）**，边界与历史失败见[兼容记录](COMPATIBILITY.md)；未切换生产Nikki；该批时日志事件流尚未接入，本批另列。

前一UDP连接跟踪批次已接入SOCKS、透明UDP与TUN：按实际客户端源IP/端口聚合，跨目标累计应用字节，保留首包的元数据、规则和路由链；API删除后保留SOCKS控制连接与UDP端点，后续报文建立新UUID。1562项Rust、377项Python通过，九包ASan/TSan各1030项通过；Go/Rust连接对照与相关回归合计479项严格检查通过，miwifi私有namespace101项库测试及4项CLI检查通过。ARM64静态主程序 **11,500,136B（约10.97MiB）**，边界与历史失败见[兼容记录](COMPATIBILITY.md)；该批未切换生产Nikki；其时WebSocket及traffic/memory流尚未接线，本批周期流合同与验收另列。

前一TCP连接批次支持REST快照、实际路由链、应用字节计数与主动关闭，覆盖SOCKS、HTTP/CONNECT/101及透明TCP/TUN共用路径。1536项Rust、371项Python通过；主机Go/Rust连接10组共同严格对照通过，miwifi私有namespace90项库测试及4项CLI检查通过。该批ARM64静态主程序 **11,445,944B（约10.92MiB）**，验收边界与历史失败见[兼容记录](COMPATIBILITY.md)；该批未切换现用Nikki。

前一普通 DNS 缓存批次支持有界LRU、正负TTL、stale刷新及并发miss合并，并修复规则发布后新查询加入旧解析的问题。1508项Rust、351项Python、七包ASan/TSan各874项通过；主机缓存Go/Rust16组共同严格及基础TCP176项回归通过，miwifi私有namespace168项库测试、11项CLI功能检查通过。ARM64静态主程序 **11,311,416B（约10.79MiB）**。ARC当前回退LRU，差异与旧失败保留于[兼容记录](COMPATIBILITY.md)；该批未切换现用Nikki，生产接管与负载长稳继续单列。

前一 DNS 批次接入 HTTPS DoH（HTTP/1、HTTP/2）、显式独立引导、域名/RULE-SET 上游策略及 proxy/direct 角色策略。1482项Rust、338项Python、七包ASan/TSan各848项通过；主机Go/Rust DoH 10组、策略16组共同严格对照通过，miwifi私有namespace 133项库测试及11项CLI功能检查通过。ARM64静态主程序 **11,205,496B（约10.69MiB）**。普通DNS缓存/stale、GeoSite、DoT/DoQ、完整Nikki/LAN接管与长稳仍待迁移；本批未切换现用核心。差异、原始失败及验收边界见[兼容记录](COMPATIBILITY.md)。

前一规则资源批次接入 `rule-providers`／`RULE-SET`：支持 inline/file/http、YAML/text/MRS、初载与手动/定时更新，失败保留旧规则、缓存和更新时间。1435项Rust、312项Python、六包ASan/TSan各669项通过；主机Go/Rust规则集TCP 34组、UDP 12组共同严格对照及miwifi私有namespace 79项通过。ARM64 musl主程序 **10,215,904B（约9.74MiB）**。proxy-provider、GeoSite、完整Nikki/LAN接管与负载长稳仍待后续验收，范围及历史失败见[兼容记录](COMPATIBILITY.md)。

前一普通 DNS fallback 批次已完成限定验收：GeoIP/CIDR/domain、lazy-query、完整主备应答选择及内部角色隔离已接线。1189项Rust、300项Python、十二包ASan/TSan各795项、主机Go/Rust64组严格对照通过；miwifi私有CLI五条路径及Linux库497项通过，清理与宿主网络检查通过。该批ARM64 musl主程序 **9,097,088B（约8.68MiB）**；高级DNS与完整Nikki接管仍有缺口。

前一本地 UI 批次提供已安装资源、分离公开 UI 与认证 REST，并保留连接/文件操作上限。1113项Rust、246项Python、ASan/TSan各660项通过；主机Go对照51组共同严格，miwifi私有实例53组共同严格及Linux单元156项通过。其ARM64 musl主程序9,058,064B；自动下载/升级仍未实现。

> 当前为 **0.1 TCP/UDP 代理运行时切片**：mixed/HTTP/SOCKS4/5 入站、认证、基础/GEOIP 规则和 select 组已接入 DIRECT、SOCKS5/HTTP、经典 Shadowsocks AEAD/SS2022、VMess AEAD 与 VLESS/Reality 出站；HTTP 支持 CONNECT、流式转发、keep-alive 与 101 Upgrade；SOCKS5 UDP ASSOCIATE 已接入规则/select → DIRECT/REJECT/SOCKS5/经典 Shadowsocks AEAD/SS2022/VMess/XUDP 出站。尚不能替换生产环境中的完整 mihomo；Go 行为差异和未验收范围见 [COMPATIBILITY.md](COMPATIBILITY.md)。

Linux REDIR 本批已完成 TCP REDIRECT 原始目标恢复与同端口 UDP TPROXY：私有 namespace 双栈 DIRECT/SOCKS 矩阵88次功能尝试、76共同严格/13Rust策略/6Go观察（Rust项含另5项启动及2项TERM），另2项地址族回归通过，三轮身份清理及宿主网络不变检查通过。1057项Rust门禁、207项Python设施、十包ASan/TSan各604项、Linux库493项及独立probe12项通过；普通12工具Go回归1752严格/59Rust策略/4Go观察通过。ARM64 musl主程序 **8,701,592B（约8.70MB）**。UDP NAT REDIRECT仍不支持，LAN/veth、生产Nikki接管、实际加密节点和负载长稳仍待验，详见[兼容记录](COMPATIBILITY.md)。

controller 批次支持认证/CORS、HTTP REST 查询、手动选择、rule/direct/global、选择持久化及真实 HTTP/HTTPS HEAD 延迟探测。该批940项Rust门禁、68项Python设施、八包ASan/TSan各476项通过；miwifi私有实例8组短测/精确3次HEAD/重启恢复通过并清理。本地UI和周期流由后续批次接入；该批时遥测/WebSocket尚未实现，配置重载和完整Nikki对接仍缺，未切换现用服务。

Linux TUN 的已验提交 `dd7f932` 已通过私有 namespace 的完整矩阵与MTU1280边界：完整矩阵224次功能尝试、168项共同严格，边界48次尝试、16项共同严格；Rust过MTU回包已验，两轮身份清理及宿主网络指纹不变通过。范围限loopback UID拓扑下DIRECT/SOCKS出站、`stack: mixed`用户态基本TUN，不能据此称LAN/veth、Nikki接管、生产加密真实节点或负载长稳已验。历史失败和旧54项平台/3项启动证据继续分开保留，见[兼容记录](COMPATIBILITY.md)。

随后 Reality 惰性选项阶段接纳固定Chrome120/Firefox120的ALPN列表与PQ布尔兼容字段，仍使用profile原有ALPN与经典密钥组，不增加Auto/133/PQ能力。合并后**1036项Rust门禁、172项Python设施、ASan/TSan各583项**通过，主机/musl Release与Linux严格clippy通过；15个Reality节点静态编译可接受，但5份订阅原文仍全部失败，未连接实际节点。固定新Release的12工具分项回归1752共同严格/59Rust策略/4Go控制面观察通过；初轮Go Reality一项UDP超时仍未归因，原失败与补充验证分别保留。上述TUN验收归于已封存的 `dd7f932`/`2af694…` 产物，不覆盖后续REDIR改动；本批REDIR验收另记。

前一 TPROXY 批次新增 Linux `tproxy-port` TCP/UDP入口，共享规则、Fake-IP和出站。该批主机fmt/clippy与 **875项Rust测试**、Linux cross/clippy、设备11项平台测试＋6项启动专项、57项Python设施及普通Go回归1512严格/47策略通过；设备私有namespace **loopback-uid矩阵80项通过**（76共同严格、2项Rust别名策略、2项Go观察），已清理且未改生产服务。范围不含LAN/veth、Nikki接管或设备加密透明协议。该批主机/musl Release已重建；最终六包ASan/TSan各 **388项通过**；中途两项进程3秒断言偶发失败的历史及未明根因保留，未调整阈值或以重跑解释为已修复。这些结果不覆盖当前 controller 改动。

更早的 DNS/Fake-IP 批次已通过 850 项 Rust 门禁、34 项 Python 设施、Release/musl、Go DNS190/190、ASan/TSan 各352项，以及 miwifi 隔离 TCP DNS、Fake-IP→域名选路/70001B 传输和重启持久化短测；这些证据不覆盖新增透明入口或 controller。该DNS批普通10工具992项严格/15项策略通过，VMess仅诊断条件通过；后续 TPROXY 批普通VMess520/32通过，但不解释或关闭历史失败。详细进展见 [COMPATIBILITY.md](COMPATIBILITY.md)，实际订阅缺口与优先级见 [MIWIFI_COMPATIBILITY.md](MIWIFI_COMPATIBILITY.md)。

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

完整 PUT/SIGHUP 还可调整以下 `runtime` 选项，不受 HTTP force 限制；PATCH 不接收这些字段。这些是 Rust 扩展，不能直接视作 Go 原生配置等价：

| 选项 | 默认值与硬上限 | 有效范围 |
|---|---:|---:|
| `tcp-max-connections` | 256 | 1..256 |
| `udp-max-connections` | 64 | 1..64 |
| `health-check-concurrency` | 8 | 1..8 |

TCP 额度覆盖普通、透明及 TUN 入口；UDP 额度覆盖 SOCKS association、透明及 TUN flow。已有许可继续持有，缩容到低于当前占用时只拒绝或等待新工作，不主动断开存量连接。内部包队列、DNS、每监听器缓冲等独立限制保持。控制面和自动组测速在所有运行代间共用一个健康预算：单节点 delay 满载返回503，组 delay 在原请求 deadline 内排队；自动组先获许可再开始网络 deadline，容量等待不将节点判死。旧代退休确认停止新探测后允许原在途探测按原期限排空，全局停止才取消并 join。预算、日志与配置元数据是有序安装，成功回执后均已生效，但不要求 ACK 时存量占用已低于新限额。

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

### Controller 支持范围与限制

`external-controller` 使用独立的 IP/端口监听；`secret` 非空时要求精确的 `Authorization: Bearer <secret>`，空 secret 关闭认证。`external-controller-cors` 配置来源和私有网络预检，默认来源 `*`、允许私有网络，预检不要求认证。必需控制监听或资源初始化失败使整个启动失败并释放已绑定监听；`-v`/`--version` 输出真实 Rust 版本，不读取配置。

接入 `GET /`、`/version`、`/proxies`、`/proxies/:name`、`/group`、`/group/:name`、`/rules`、`/configs`，以及两个 provider 列表。`GET /providers/rules` 返回真实规则资源库存，`PUT /providers/rules/:name` 手动刷新，成功204、未知404、更新失败503；不返回URL、请求头或inline原文。等待超时或客户端断开不撤销已排队/提交中的更新，资源可能随后成功；可再次GET确认更新时间。proxy-provider列表仍为空，非空 `proxy-providers` 配置继续拒绝。`PUT /proxies/:group` 实时切换直接成员；组的 `now` 保留直接成员名，UDP 能力沿嵌套选择链计算。`PATCH /configs` 仅修改 `mode`；rule/direct/global 大小写规范化，global 使用 `GLOBAL` 组，隐式组按 DIRECT、REJECT、配置节点、配置组的顺序合成。未知有效修改返回 501 且不部分生效，非法输入返回 400。

`profile.store-selected` 默认 true，但仅启用 controller 时初始化运行目录的独立 `selected-cache`；false 不读写选择缓存。文件最多 512 KiB、257 条记录、名称最多 512B；单 writer 每 5 秒合并 dirty 状态，正常停机最终保存。手动选择不等待写盘，保存失败保留 live 选择与 dirty 状态。临时移除的组/成员记录保留；满额时优先保留活动组，显式重新选择会覆盖旧记录。该格式与 Go bbolt 不互读；`store-fake-ip` 仍使用独立的 `fake-ip-cache`。

节点和组的 `/delay` 接入真实 HTTP HEAD，强制经过指定节点或组当前链，绕过普通规则和 mode，不改变手动选择；HTTPS 验证证书，不跟随重定向。探测最多 8 个并发、组请求 admission 最多 2 个、总期限最多 30 秒；历史每项最多 10 条，每节点最多 4 个 URL、全局最多 256 个 URL。控制监听最多 32 个 HTTP 连接，头限 8 KiB/64 字段、body 限 64 KiB；普通响应 1 MiB、规则响应 4 MiB，全局输出预算 8 MiB。完整截止和资源所有权见 [ARCHITECTURE.md](ARCHITECTURE.md)。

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

DNS 服务可设置 `dns.enable: true`、`listen` 以及至少一个显式 `nameserver`，支持 `normal`、`fake-ip` 和 `redir-host`。上游支持 UDP/TCP 的 IP 字面量、HTTPS DoH及TLS DoT，可写 `udp://127.0.0.1:1053`、`tcp://[::1]:1053`、`https://dns.example.org/dns-query`、`tls://dns.example.org:853`。DoH 使用 GET，支持验证证书的 HTTP/1 与 HTTP/2；DoT默认端口853，使用TLS1.2/1.3和DNS TCP消息边界，强制证书校验。两者每次查询独占连接，不提供公共 DNS 回退。

HTTPS/TLS 域名必须配置独立的 `default-nameserver`（仅字面 IP UDP/TCP），不沿用主策略、hosts 或 Fake-IP；同一次端点尝试共享引导成功/失败结果，新查询仍可重试。DoT适用于各解析角色、fallback和nameserver-policy，main/fallback沿用`respect-rules`；IP地址不触发引导，域名SNI与证书身份不因代理转发而改变。`tls://`仅允许空路径或`/`，不支持证书跳过、名称覆盖、代理fragment或其他URL选项。普通应答保留 CNAME、负答和各记录段，截断 UDP 上游应答转 TCP；普通应答默认启用有界 LRU 缓存，支持正答、带普通 RR 的负答和 stale 刷新；容量与行为见下文。DoQ、HTTP/3 和 URL 原 query/userinfo 仍拒绝；本地 GeoSite policy 见下文。空监听或端口 0 只关闭对外监听，内部解析仍可启用。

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

SOCKS5 UDP 随认证 TCP 会话建立独立临时端口，与 TPROXY/REDIR/TUN UDP 共用全局 32 个关联/流额度，空闲 60 秒回收。客户端 IP 必须与 TCP 对端相同，首个合法数据报固定来源端口；只接收已发送目标的回包，目标记录最多 64 条。每关联的 DIRECT 路径最多三个 64 KiB 堆缓冲，逐数据报重评规则和 select，坏包、拒绝和未支持的代理目标静默丢弃。支持 IPv4/IPv6、域名及空载荷；不支持 SOCKS UDP 分片或 HTTP CONNECT-UDP。TCP 关闭、服务关闭和取消都会释放 UDP 端口与额度。SOCKS5、SS、VMess、VLESS、Trojan 每关联共用最多 4 条 UDP 通道，每槽有 64 KiB 接收缓冲及最多 64 个授权目标；SOCKS5/SS 使用 connected UDP socket；SOCKS5 另持有 TCP 控制连接，SS 不需要控制连接；按活跃时间淘汰、空闲 60 秒回收。代理握手上限 10 秒，失败静默丢弃而不直连。合法下行也更新来源有效期，连续回包不再被最后一次上行后的 60 秒期限切断。

Fake-IP UDP 的回复别名也纳入上述四槽：DIRECT 按真实目标与 Fake-IP 别名隔离 connected socket，代理通道缓存键包含别名，避免两个域名落到同一真实端点时互相覆盖。先按真实来源授权，再恢复客户端看到的 Fake-IP；四槽满时按活跃时间淘汰，不能视为无上限 NAT。

透明 UDP 按来源与原始目标的完整地址对隔离流，每流一个串行任务和容量 1 的入站队列；满额/满队列立即丢弃，不逐包建任务。成功上行或经授权下行刷新 60 秒空闲期限；未知 Fake-IP、拒绝和失败不会回退 DIRECT 或改用其他回复源。每 listener 最多复用 64 个 64 KiB 入站载荷缓冲；单入口双栈两个 listener 加共享32流接收缓冲为 **162×65536B=10.125MiB**；TPROXY与REDIR同时双栈最多4个listener，为 **292×65536B=18.25MiB**。这是按需分配的载荷容量，不含协议/TLS、内核、TUN或其他服务，不是RSS或全进程内存上限。回复 socket 当前采用未 connect 的 `send_to`，与 Go 的 connected socket＋接收入包循环不同；同流连续包、双客户端及延迟回复已在设备loopback-uid/NAT隔离拓扑验证；Rust保持两个Fake-IP别名，Go基线返回首别名的差异单列。LAN/veth和其他部署路径仍需验收。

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
