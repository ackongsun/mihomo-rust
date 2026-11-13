# miwifi 已下载订阅与 Rust 迁移缺口

原文审计核对时间：2026-11-08。最新启动合作取消见2026-11-13首节，运行代后台所有权、活跃Fake-IP继承、候选缓存隔离及日志事件流另节保留；已验TCP连接REST、DNS HTTPS/策略及规则资源记录分别保留；本地UI、REDIR及TUN/Reality功能基线单列保留；原始逐文件审计基线：`ab54ebf`。以下首节记录当前结果，后续各批表保留历史时点。只读检查路由器已有文件、Nikki 设置和进程配置目录；没有更新订阅、修改路由器配置或连接真实代理节点。本文只保留数量、协议枚举和固定诊断，不保存节点地址、名称、UUID、密码、公钥或订阅链接。



## 2026-11-13：启动准备的合作取消

真实进程在初始化前安装并复用同一个INT/TERM future。显式停止不丢弃binding，provider初始下载可取消，已开始的资源/缓存blocking IO等待完成再清理，正常取消退出0且不初始化日志；真实IO错误保持失败。未发布候选取消保留现役cache、pool及写权限。任意drop future、UI内部既有timeout及完整reload监督/提交事务仍不属于已完成范围，PUT /configs仍501。

1706项Rust、404项Python、十一包ASan1186项通过；Go/Rust现有功能最终513项严格检查及19项Rust策略通过。流量工具纠正独立发送timer却按ordinal比较的错误同窗假设，原始失败及三版本单次诊断保留，不以新绿色反推原失败样本。TSan完整十一包为1185通过、1失败、2项errno/TLS报告，退出101；独立纯std程序实际将一次缺失文件错误读成errno25，支持工具链污染分类，但项目原始errno已被包装丢失，不能当成项目实测25或TSan全绿。

miwifi私有namespace分阶段完成 **108项库测试、11项CLI检查**：含全部18项新增library用例，CLI新增两项在观测GET后发送TERM/INT，均验证退出0、socket EOF、stdout/stderr空及无日志/下载cache。首轮旧日志测试的端口重绑AddrInUse仍未精确归因；补验同一API harness/并发后13项通过。其后PID发现设施的/proc children查询失败，改为namespace/exe/argv身份核对再完成CLI，不改产品。各轮私有资源均清理，生产PID13785及宿主网络前后不变；未切换Nikki、修改UCI/宿主防火墙路由、读取真实订阅或连接真实节点。

ARM64静态主程序 **11,886,624B（约11.34MiB）**，SHA256 `a48d47e5e15f3311caa852d999ed5dc970a4381eb87eb2ecd421b8d25955296e`。证据、原始失败及分阶段边界见COMPATIBILITY.md和`target/accepted-reload-cancel-a48d47e5e15f/`。

## 2026-11-13：运行代后台所有权与活跃 Fake-IP 继承

真实启动已使用独立的运行代资源owner，后台stop/join与入口/连接分开；停止旧后台保留旧流resolver，最终关闭在入口/流排空后进行。候选同CIDR共享活跃Fake-IP池，包含未落盘及准备后的新映射；各代resolver、过滤及TTL仍独立，关闭旧代不关闭新代。异栅栏、非当前前驱、已有独立池及不兼容mode/CIDR明确拒绝。候选provider在周期任务开始前激活暂存，失败不启动后台。

最终1687项Rust、十一包ASan1168项、现有Go/Rust回归513项严格检查及19项Rust策略通过。TSan完整十一包1168项断言通过，但app因1项已独立复现的Darwin ARM64 errno/TLS告警退出、命令exit101；未记为TSan全绿，未新增豁免/降低并发/盲重跑。Python396项沿用既有未变工具记录，本批未重跑。miwifi私有namespace **90项库测试（含全部23项新增）、9项CLI检查通过**，公开重载仍501，日志流/设备本地时间正常。ARM64静态主程序 **11,824,904B（约11.28MiB）**，SHA256 `620ee177474d66f0a260d0b902103c637c078e4086c847e80125a356b66046fd`。私有资源清理完成，生产PID13785与宿主网络前后不变；未切换Nikki、读取真实订阅或连接真实节点。

完整监督取消/提交/文件回滚、活跃选择继承及所有监听/HTTP/UDP/DNS/TUN/API/日志切换仍待接线，不把内部owner验收当成公开热重载支持。详细失败及证据见COMPATIBILITY.md和`target/accepted-reload-owner-620ee177474d/`。

## 2026-11-13：重载候选的缓存写入隔离

选择缓存、Fake-IP缓存及规则资源复用同一运行代写权限：候选准备只读现役缓存，下载另写私有暂存；发布等待已开始的写入，退休代后续写入明确拒绝。阻塞文件IO不占用pin的短发布锁。该基础尚未接入公开重载，`PUT /configs`仍501；provider逐文件激活不是事务，Fake-IP目前只恢复已保存映射，完整协调器仍需继承活跃状态、预检可写性及排空旧owner。

最终1664项Rust、十一包ASan和最终TSan各1145项通过；首轮TSan的errno告警在无项目代码的安全std/nix小程序中独立复现，原始失败和工具链限制另行保留，未增加豁免或降低并发。既有Python396项未重跑；现有功能Go/Rust回归513项严格检查及19项Rust策略通过。miwifi私有namespace67项库测试（覆盖全部28项新增）及9项CLI检查通过，确认公开重载501、日志流与设备本地时钟不回归。ARM64静态主程序11,806,680B（约11.26MiB），SHA256 `8b3b664d25d27c51defcf5a1049b3d118805d11e80481dd213d26e0a1dd1ad10`。私有资源清理完成，生产PID13785及宿主网络前后不变，未切换Nikki、读取真实订阅或连接真实节点。证据与限制见COMPATIBILITY.md及`target/accepted-reload-epoch-8b3b664d25d2/`。

## 2026-11-13：配置重载运行代基础

本批只落地完整热重载的前提：进程级连接注册表不随快照重建而重置；单次发布成组替换编译后的认证、路由及小型配置视图。新TCP在协议开始时捕获认证，SOCKS握手后捕获选路代，旧已拨通隧道保持双向/半关闭及可观察的UUID、累计量。最多四个仍持有快照或认证器的退休代，独立Arc克隆也计入；stale、超容量及已发布对象重用均明确拒绝，不取消旧连接。

最终1636项Rust、十包ASan/TSan各1104项通过；原有Python396项工具源码未变、沿用其记录。现有功能Go/Rust回归513项严格检查及19项Rust策略检查通过，另5组Go-only重载合同观察通过，不混入Rust公开重载验收。miwifi私有namespace43项库测试（含17项新增）及9项CLI检查通过，明确验证`PUT /configs`仍501；日志普通/structured及设备本地时钟仍通过。ARM64静态主程序11,775,840B（约11.23MiB），SHA256 `b42c8b1566d35dcbb20f319936635ca2e924101ef42e6b46fcc0d2f736ddaef6`。清理完成，生产PID13785及宿主网络不变，未切换Nikki、读取真实订阅或连接真实节点。

HTTP、UDP、DNS/TUN/provider/API及持久化owner还未接入完整代际切换；测试对候选resolver的显式清理不等于生产重载/退休生命周期完成。下一批需完成有界协调器、资源预检/提交/回滚、force监听语义、DNS/Fake-IP继承和持久化隔离后再开放接口；完整Nikki/LAN接管及负载长稳仍待验。具体失败记录和证据见COMPATIBILITY.md。

## 2026-11-13：日志事件HTTP/WS接线

`GET /logs`已接HTTP逐行JSON及WS text后续事件；精确level查询、structured发送时本地HH:mm:ss和空fields数组与Go对齐，缺省info，文件silent不关闭debug订阅。新mihomo-log只暴露九个已审计模板及最多八个安全标量/枚举字段，未知message、敏感字段和第三方wire诊断不出流；不转发任意tracing文本，也不读取或回放日志文件。

总线256槽、payload最多1024B，生产者不await，无receiver不保留；每日志流64KiB、含换行JSON最多8KiB，仍受原32连接/8MiB共享输出和5秒阻塞写期限约束。HTTP合法SHUT_WR保持接收，60秒无可交付事件后Connection:close；过滤与lag不续命。WS无该quiet强制期限，关闭和取消回收receiver/预算，socket/编码buffer先销毁。Go无订阅ack，工具100ms quiet窗口只作一次有界观察，不重连、不重放触发。

最终1619项Rust、396项Python通过；十包ASan/TSan各1087项通过，时间测试改用独立系统date后API各119项补跑通过。Go/Rust日志9组共同对照（两端18项）及相关回归合计513项严格检查通过，另19项Rust策略检查单列。ARM64静态主程序11,794,616B（约11.25MiB），SHA256 `6da9e5aa86d086f390828a0208793fb16653cd43831771f47670207b37f6fb02`。miwifi私有环境合计68项库测试、8项CLI检查通过：两种日志各单次触发debug/debug/info，文件silent仍为0B，structured时间与独立设备date一致。补齐OpenWrt缺少TZif时的`/etc/TZ` POSIX/DST回退，复用alloc-only tz-rs，不修改环境或设备时区。首轮采集期限、临时变量覆盖、UTC差异与旧时间oracle失败均保留，详见COMPATIBILITY.md；最终续验仅重跑受影响API和CLI。各轮私有资源已清理，最终两轮核对生产PID13785及宿主网络不变；没有读取真实订阅、修改UCI、切换生产服务或连接真实节点。配置重载、内部DNS/资源连接展示、完整Nikki/LAN接管及负载长稳仍待迁移或验收。

## 2026-11-13：控制面周期流接线

`/connections`新增WebSocket即时首快照及毫秒周期；`/traffic`和`/memory`提供HTTP逐行JSON与WS text帧，一秒后首发。客户端TCP/UDP应用字节采用全局共享速率与实时累计，内存由memory-stats从Linux/OpenWrt statm或Darwin Mach取得真实RSS字节；memory订阅首条为0，connections.memory按全局采样缓存更新。Rust比Go按memory请求惰性更新缓存更及时，RSS数值不作跨进程逐字相等对照。

升级后仍持有原controller owner/permit，最多32连接；原8MiB输出预算不变，snapshot WS保留4MiB并原子借5MiB准入后释放1MiB余量，最多一条snapshot WS。其他响应组合仍可能耗尽共享预算而返回503，不能声称DELETE永不被限额。traffic/memory每条16KiB，WS输入frame/message各4KiB，阻塞写和WS发送5秒限期；普通30秒和health/provider-update35秒期限保留，有效流可持续超过30秒。

最终1588项Rust、387项Python、九包ASan/TSan各1056项通过；新周期流两端16项严格/2项Rust策略及相关回归合计495项严格检查通过。ARM64静态产物11,690,448B（约11.15MiB），SHA256 `3782ab016cf51fd0cc6347d8501c164ce437e3779ca60f8bc479050532b39814`。miwifi私有namespace52项库测试、CLI另7项检查通过，含HTTP traffic真实32.7秒/32份样本及memory首0后真实RSS；缓存8,159,232B与独立内核VmRSS8,126,464B单位一致，非负载峰值。首次临时脚本在库测试后有本地变量覆盖错误，保留失败、只续验CLI；两轮均清理，生产PID13785及宿主网络不变。未切换Nikki、读取真实订阅、修改UCI或连接真实节点；日志事件、配置重载、内部DNS/资源连接展示、完整Nikki/LAN接管仍待后续迁移或验收。详细范围与历史失败见COMPATIBILITY.md。

## 2026-11-13：UDP连接跟踪接线

SOCKS、透明UDP/REDIR与TUN已接入同一客户端连接注册表，按规范化源IP/端口聚合；跨目标保留首包元数据、匹配规则及真实链，数据报仍按当前规则重新选路。计数只包含成功发送和成功交回客户端的应用payload，TCP/UDP累计量在关闭后保留。API单条/全部删除会取消同来源上游通道；SOCKS控制连接、认证来源锁和UDP端点保留，随后有效报文建立新UUID，不能以关闭association代替删除UDP流。

本批主机门禁1562项Rust、377项Python、九包ASan/TSan各1030项通过；Go/Rust UDP连接8组共同对照（两端16项）及2项Rust策略通过，相关回归合计479项严格检查通过。ARM64静态主程序11,500,136B（约10.97MiB），SHA256 `7db19b7acd1335b6594ea5c528bfff4de6cc9adbef8bf2e668fb921c84342ac5`。miwifi私有namespace101项库测试、4项CLI检查通过且精确清理完成；生产PID13785及宿主网络保持不变，未切换Nikki。详细范围与历史失败见COMPATIBILITY.md。SOCKS控制连接的真实认证用户名和关闭后的租约释放作为Rust策略单列，不混入与Go相同的字段断言。内部DNS/资源连接、WebSocket、traffic/memory流仍未接线，memory保持未采样0；不据此声明完整Nikki/LAN接管、真实节点或负载长稳已验收。

## 2026-11-13：TCP连接REST与实际关闭私有验收

已接入TCP连接快照、真实选路链及应用字节计数、单条/全部关闭。HTTP keepalive逐请求追踪，关闭覆盖等待响应头、响应体背压、CONNECT/101与虚拟DROP；同次选路捕获链及规则，不为展示再次推进自动组。另修复DIRECT独立DNS覆盖后的实际目标IP，以及内置localhost的hosts标记。

1536项Rust、371项Python门禁通过；主机Go/Rust10组共同严格、2项Rust策略及普通TCP176/HTTP30/controller176回归通过。最终musl主程序11,445,944B（约10.92MiB），私有namespace90项库测试、CLI配置检查及查询/删除3项检查通过；临时文件、进程和namespace已清理，生产核心身份与宿主路由不变。具体hash、sanitizer及失败记录见COMPATIBILITY.md末节。

仅完成TCP REST范围：UDP/内部DNS连接、WebSocket、traffic/memory流与日志事件仍未接线，未采集的GeoIP/ASN/进程路径保持空值，memory为未采样0。未重新读取或修改订阅、UCI、生产配置或防火墙，未切换Nikki、探测真实节点；不替代LAN/IPv6生产接管和负载长稳验收。

## 2026-11-13：普通DNS缓存与代际刷新私有验收

默认启用现有Rust LRU生态的正负缓存、TTL老化、过期TTL1应答与owned刷新，以及有界并发miss合并。`cache-max-size: 0`与省略均为每role4096条、最大65536；跨roles8MiB保留预算不是RSS上限，`cache-algorithm: arc`当前按LRU降级。显式role缓存独立；query flags/EDNS及资源代号隔离，规则发布后的同名新请求不再加入旧Hickory future或使用旧代缓存。此行为与Go新鲜缓存先于policy且不随provider更新失效的差异明确分列。

门禁1508项Rust、351项Python、七包ASan/TSan各874项通过；主机缓存16组共同严格、10项独立策略与6项差异通过记录；普通TCP176项、DNS190项及其他相关回归通过，历史Go-only失败不因本轮通过而删除。miwifi私有namespace168项库测试通过；H1/H2各两次HTTP/SOCKS内部访问仅一次DoH GET，错误CA无GET/源站请求，11项CLI检查与精确清理通过。设备CLI没有向DNS service listener发包；service/address共享和stale/取消由目标机库测试及主机端到端分别证明。

新ARM64静态产物 **11,311,416B（约10.79MiB）**、SHA `b4a94674c3cb53692ae4007d774097bf60d6646d3a2190e0dbbe022288a2760c`；生产核心、配置及宿主网络未改，未重新审计5份订阅或探测真实节点。普通缓存/stale不再是当前实现缺口；真正ARC、GeoSite、DoT/DoQ、proxy-provider、配置重载、Nikki/LAN/IPv6接管及负载长稳仍待迁移/验收，历史各批表保持原时点含义。

## 2026-11-13：DNS HTTPS、独立引导与上游策略私有验收

已接入 HTTPS DoH（HTTP/1、HTTP/2）、显式 `default-nameserver` 字面 UDP/TCP 独立根、`nameserver-policy` 的域名和 domain/classical `rule-set:` 选择、代理域名独立策略及 direct 跟随开关。域名 HTTPS 上游必须有显式根，证书验证失败不降为明文/DIRECT；main policy 命中后失败不转回 main/fallback。上个规则资源批次也已接通 RULE-SET、inline/file/http、YAML/text/MRS，历史表中的这两类实现缺口不再代表当前状态。

当前 ARM64 静态产物 **11,205,496B（约10.69MiB）**，SHA256 `5656b9248fe05f98fa0f1d52792e66273b03d96d5e4a151e797c8c36bae8ad2e`。miwifi 私有 namespace **133项DNS相关库测试通过**；另有H1/H2各HTTP与SOCKS内部域名解析、错误CA拒绝、纯校验不读CA及正常TERM的独立CLI验证，精确DoH/源站ledger和清理检查通过。生产PID13785、执行链接、配置SHA及宿主网络保持不变，未切换Nikki；主机、sanitizer与Go对照完整结果见 COMPATIBILITY.md 本批记录。

本批没有重新读取或启动5份真实订阅，不能据此声称原文全部可用。历史重复YAML键、缺失节点/成员引用属于数据问题，继续严格拒绝；GeoSite、普通DNS缓存/stale、DoT/DoQ、未列URL选项、proxy-provider动态成员、配置重载及完整Nikki/LAN/DNS/IPv6接管仍需后续迁移。设备CLI只覆盖literal-IP DoH与内部解析，hostname-bootstrap及客户端DNS服务wire的端到端对照属于主机证据，不能冒充该设备CLI已验。

## 2026-11-13：网络/端口规则私有验收

新增NETWORK、SRC-PORT、DST-PORT、IN-PORT，端口支持最多28段的单值/范围/`/`联合；显式HTTP/SOCKS与透明入口提供真实逻辑入站端口，SOCKS UDP补齐实际客户端UDP源端口。TUN IN-PORT稳定为0，与Go部分TUN TCP栈有已记录差异，不伪造内部动态端口。

主机门禁1313、Python300、五包ASan/TSan各451通过；最终TCP176/UDP61共同严格对照通过，但首轮三项Go SOCKS4空回复失败仍未归因。miwifi私有rules/core/app共76项本地测试通过、身份清理完成、生产PID不变；此批未切换现用核心。新ARM64产物9,721,560B、SHA256 `2cfaa5bb85b6d64ac50e9360d53b81674617521e3aba4bd744d63b58f2738bc2`，完整范围与历史失败见COMPATIBILITY.md。

## 2026-11-11：恢复优化已部署

实际运行核心为 `mihomo-rust-8d6cb156f312`（9,716,200 B）；软链接、进程 executable、完整 SHA 独立一致，旧核心保留。Nikki/TUN/代理监听已确认。持久 mixin 使用原生 `runtime` 段：TCP 256、UDP 流/关联 64、测速全局并发 8、自动组统一 300 秒；订阅更新不会恢复原来的 86400/7200 秒周期。两个 39 成员自动组首轮完成且有可用选择。

本批补齐故障触发复测、健康过期、重复测速合并、UDP 无响应通道重建及 TUN/TCP 失联回收。日志改为 info 并保留停机日志，路径仍 `/var/log/nikki/core.log`，每文件最多 1 MiB、两个备份。主机门禁 1292、设备本地合成回归 86 项通过；不据此宣称此前慢速唯一根因已复现或已完成长时间现网验收。完整边界、SHA 与证据见 COMPATIBILITY.md 对应日期节。

## 普通DNS fallback验收（2026-11-08）

普通literal-IP UDP/TCP fallback、GeoIP/CIDR/domain过滤、lazy-query以及服务/内部角色已接线。1189项Rust、300项Python、十二包ASan/TSan各795项、主机Go/Rust64组严格对照通过；原DNS190/GeoIP122/TCP80严格回归通过。miwifi私有loopback环境五条CLI路径各一次UDP、TCP、DIRECT健康请求，两项缺库启动策略以及Linux库497项通过，清理与宿主网络检查通过。主程序9,097,088B（约8.68MiB）；完整范围见COMPATIBILITY.md末节。

这补齐既有审计在`cfg070caa.yaml`所列的普通fallback实现缺口；本批没有重读或启动该真实订阅，也未切换Nikki，不能据此宣称原文件或生产替换已验收。其他文件的bootstrap、DoH、nameserver-policy、respect-rules、自动组、RULE-SET/MRS、PROCESS-NAME和重复键/缺失成员问题继续保留。gRPC仍低优先级。设备旧探针只证明受控地址范围，非精确IP或完整目标机Go差分；GeoIP设备路径只证资源初始化，国家分类由主机合成库对照覆盖。

## 已安装 UI 资源服务验收（2026-11-08）

开发前只读核对现用 Nikki 实例的目录参数、有效 UI 三字段与资源目录谓词，仅保留脱敏布尔结果。UI 与 URL 已配置、name 为空，没有 UI CLI/env 覆盖或额外安全路径覆盖；serving/updater 是同一目录，均在运行目录内、可读、非空且存在首页。按固定 Go 的非空目录谓词，当前不会触发自动下载。这一已安装资源分支现已接入；自动下载、解包替换仍未支持，不能把0请求当成下载功能通过。

材料为 `target/external-ui-runtime-predicate.json`。原始运行配置只在内存中读取，没有保存路径、URL、认证信息或节点内容。后续验收仅用合成资源：1113项Rust、246项Python、ASan/TSan各660项、主机Go51共同严格，以及设备Go53共同严格/12Rust策略/15Go观察和Linux单元156项通过；两轮私有目录/进程清理及宿主网络不变检查通过。最终musl主程序9,058,064B（约8.64MiB），完整记录见COMPATIBILITY.md及`target/external-ui-final-acceptance.json`。

这消除了符合上述资源谓词时的UI字段整体拒绝，不表示实际Nikki界面/服务已经替换，5份订阅原文也未在本批重新审计。重载、Nikki生命周期、LAN/DNS/IPv6生产接管、高级DNS、自动组、RULE-SET/MRS与进程规则仍有缺口。下一批优先普通DNS fallback：按既有审计，`cfg070caa.yaml`仅剩这一类功能阻塞；其他文件的独立缺口继续保留。gRPC/H2未出现在既有样本中，继续后排。

## 最新 REDIR 验收（2026-11-08）

本批已接入Linux `redir-port` TCP REDIRECT原始目标与同端口UDP TPROXY，完成最终私有loopback UID矩阵：88次功能尝试、76共同严格/13Rust策略/6Go观察（Rust项含另5项启动及2项TERM），另2项地址族回归；三轮身份清理及宿主网络不变检查通过。1057项Rust、207项Python、ASan/TSan各604项、Linux库493项及独立probe12项通过，普通12工具Go回归1752严格/59Rust策略/4Go观察通过。最终musl主程序8,701,592B、SHA256 `bfa2052618c0a5617958036e9028c8dad94e7b458ae5af51b5302486f5dd85ba`，完整证据见COMPATIBILITY.md末节及`target/redir-final-acceptance.json`。

UDP NAT-only的4项观察仍为supported=false；本批未切换Nikki实际的TCP TPROXY/UDP TUN模式，未验证LAN/veth或真实加密节点。REDIR不再是配置字段实现缺口，但外部UI、重载、Nikki生命周期及生产DNS/IPv6接管仍缺。本批没有重新读取、刷新订阅或探测真实节点，下面37条节点/5份原文的审计仍归原TUN/Reality基线，不能将其静态结果当成新生产可替换结论。

## 最新 Reality 选项复核与 TUN 验收（2026-11-08，`dd7f932`）

使用合并后 Release 的 config/core 库重新链接脱敏审计辅助程序，再只读读取已有订阅。37 条节点记录仍为 1 SS、21 VMess WSS、15 Reality Vision；现在这 15 条 Reality 的两类选项均可独立通过配置编译。`cfg1a0caa.yaml` 中那一条仅来自重复键文件的内存规范化分析视图，原文仍严格拒绝。没有刷新、修改订阅或连接真实节点。

| 文件 | 当前剩余阻塞 |
|---|---|
| `cfg070caa.yaml` | 2 个 DNS fallback 上游；现用 SS 节点本身没有新增协议缺口 |
| `cfg1d0caa.yaml` | 7 个 url-test、1 个 load-balance、92 条 PROCESS-NAME；13 条 Reality 的顶层 ALPN 不再造成节点隔离 |
| `cfg060caa.yaml` | DNS fallback、1 条 RULE-SET、domain/MRS HTTP rule-provider；ML-KEM 布尔标记不再隔离节点 |
| `cfg1a0caa.yaml` | 原文重复 YAML 键；另缺 4 个 HTTPS DNS 上游、2 个 bootstrap、1 项 nameserver-policy、2 条 RULE-SET 与 domain/ipcidr MRS provider |
| `subscription.yaml` | 没有节点且有 22 处未定义成员引用；另缺 fallback、bootstrap 和 respect-rules |

Reality 顶层 ALPN 仅接受字符串列表并按 Go Reality 路径忽略，不拆分实际的单项 `h2,http/1.1`，不覆盖指纹自带的 ALPN。ML-KEM false/true 都只保留已有固定 Chrome120/Firefox120 的 classical 能力，不新增 PQ；Rust 的 chrome 别名仍是 Chrome120，固定 Go 的 Chrome_Auto 为 Chrome133，不能宣称其 wire 等价或真实节点已互通。普通 VLESS TLS 的 ALPN 覆盖仍拒绝。新增成组测试覆盖配置类型、真实 ClientHello、双 profile 认证反例及有效 AEAD 中的错误 Finished。

**5 份订阅和现运行配置仍不能原样加载。** 当前现用 SS、普通 DNS/Fake-IP、controller/手选持久化已有实现；剩余主要是 LAN/Nikki 的实际 DNS/IPv6 接管、external-ui、重载与 Nikki 生命周期；REDIR本批已完成上述私有范围验收。当前运行 DNS 的 5 个普通上游没有使用上述高级策略，auto-route/auto-redirect/auto-detect-interface 仍关闭；gRPC/H2 等未出现在这些订阅中。

TUN 基本路径现已完成 miwifi 私有 namespace 验收：MTU9000 共224次功能尝试、168项共同严格检查；MTU1280边界共48次尝试、16项共同严格检查，另分别记录Rust策略与Go观察。Rust过MTU回复真实覆盖通过，Go的IPv6 raw分片routing-bypass不算用户态覆盖。两轮均核身份清理且宿主网络指纹不变；这不是现网Nikki/LAN或真实加密节点验证。原auto-route等未实现能力仍拒绝，设备分片重叠/IPv6扩展头及负载长稳仍未验。记录见 `target/reality-tun-device-{full,mtu1280}.log`，已验产物独立保留在 `target/accepted-dd7f932/`。

下一步顺序：UI/重载与 Nikki 集成及实际 DNS/IPv6 接管 → 高级 DNS → 自动组与 RULE-SET/MRS → 进程规则。主机、合成 Go 互通和设备验收结果分别记录在 COMPATIBILITY.md；不以静态节点编译代替真实节点互通。本次材料为 `target/subscription-audit-reality-tun/{details,meta}.json`。

## Reality 选项实现前的订阅复核（`30fa922`，含当时工作区状态）

2026-11-08 08:58（北京时间）再次只读读取设备上的 5 份订阅、生成运行配置及 mixin，在内存中解析，仅保存脱敏统计；文件大小、节点数量、阻塞分类与前次审计一致。静态配置检查复用已验收 controller Release 的审计辅助程序，并独立核对当前工作区的相关配置门禁；没有把该旧辅助程序的 TUN 拒绝结果当作当前工作区状态。工作区 TUN 已接线，完整设备验收仍未完成。

节点仍为 **37 条记录（跨文件未去重）：1 条 SS AES-256-GCM、21 条 VMess WSS、15 条 Reality Vision**。SS 和 21 条 VMess 可独立通过配置编译，15 条 Reality 仍隔离。独立节点编译不等于实际节点互通；**5 份订阅与生成运行配置均未通过完整配置编译**。

| 文件 | 当前剩余阻塞 |
|---|---|
| `cfg070caa.yaml` | 现用节点来源，SS 协议已有支持。订阅原文仍包含 2 个 DNS fallback 上游，DNS 子配置编译失败；controller 与 GEOIP 不再是本文件的功能缺口 |
| `cfg1d0caa.yaml` | 21 条 VMess WSS 可编译；13 条 Reality 因顶层 ALPN 隔离。另有 7 个 url-test、1 个 load-balance、92 条 PROCESS-NAME 未实现；共 18129 条规则。`mode: Rule` 已兼容，不再列为缺口 |
| `cfg060caa.yaml` | 1 条 Reality 被 `support-x25519mlkem768: true` 隔离；另缺 DNS fallback、1 条 RULE-SET 和 domain/MRS HTTP rule-provider |
| `cfg1a0caa.yaml` | 原文重复 YAML 键，严格解析失败；仅内存规范化后的节点检查仍受 ML-KEM 选项阻塞。另缺 4 个 HTTPS DNS 上游、2 个 bootstrap/default-nameserver、1 项 nameserver-policy、2 条 RULE-SET 及 domain/ipcidr MRS provider |
| `subscription.yaml` | 0 个节点、11 个 select、22 处未定义成员引用，且没有 proxy-provider，文件自身不完整。另缺 DNS fallback、bootstrap 和 respect-rules |

现用 `/etc/nikki/run/config.yaml` 与订阅原文应分别判断：

- 现用节点仍与 `cfg070caa.yaml` 的 SS 一致；Nikki 设置仍为 **TCP TPROXY、UDP TUN**，启用 IPv6 代理及 IPv4/IPv6 DNS 劫持。
- **现用 DNS 子配置、profile 子配置本轮均可通过配置编译**。运行配置是 5 个普通 DNS 上游，没有 fallback、default-nameserver 或 nameserver-policy；无 fallback 时的惰性 fallback-filter 校验已经兼容。不能把其他订阅的 DoH/fallback 缺口套到现运行配置。
- 基础 controller、认证/CORS、手动选择、选择持久化和三种 mode 已实现并有前批验收。现用配置的 `external-ui` 仍未实现；连接/流量/日志事件、配置重载与 Nikki 服务生命周期仍缺。
- Linux TPROXY TCP/UDP 已有前批私有 namespace 验收；当前运行配置同时生成的 `redir-port` 仍不支持。Nikki 实际选用的 UDP TUN 在工作区已有 TCP/UDP、DNS 劫持和本地 ICMP echo 接线；1031 项 Rust 门禁、ASan/TSan 各 567 项、165 项 Python 设施通过，miwifi 平台 54 项与启动回滚 3 项及清理通过。**完整设备流量矩阵尚未通过，MTU1280 边界尚未执行**；最近完整矩阵在 Rust 代理路径 IPv6 大 UDP 回复处失败，产品与测试端点存活因素仍待定位。这不构成 Nikki/LAN/IPv6 接管已通过的证据。
- 当前 TUN 开发子集不提供自动路由/自动重定向；现运行配置的 auto-route、auto-redirect、auto-detect-interface 均为 false，不能把这些未启用选项当作当前阻塞。

按实际配置建议的顺序为：**完成 TUN 与设备 DNS/IPv6 验收 → 外部 UI/重载、redir 和 Nikki 集成 → Reality 两类选项兼容 → DNS 高级策略 → 自动组、RULE-SET/MRS 与进程规则**。其中现运行 SS 路径不依赖 Reality、新 DNS 策略或自动组，可以分别推进验收。

13 条 Reality 的 ALPN 均为单条 `h2,http/1.1` 字符串；仅在内存中去掉该字段后，13 条节点均可编译，这只定位隔离原因。另两条记录的 ML-KEM 允许标记不等于服务器必须使用 PQ 密钥交换，后续需按 Go 的真实语义验证。没有修改订阅来绕过这些限制。

本轮没有发现 gRPC/H2、Trojan、SS2022、Hysteria2 或 TUIC 节点，继续后排；现运行配置未启用 sniffer。嗅探目前也只有解析器，未接入运行时，不能因未知顶层字段被容忍而算作支持。所有文件均无 proxy-provider；动态代理订阅刷新不是这次静态文件核对的直接阻塞，实际存在的 rule-provider 则需要实现。

本次重新读取的脱敏材料：`target/subscription-audit-20261108-review/{features,details,meta}.json`；前次附加字段统计保留在 `target/subscription-audit-current/flags.json`。本次订阅复核只运行静态分析辅助程序，没有启动代理、探测真实节点或修改生产服务；没有新增产品构建与设备流量测试，上述 TUN 数字来自既有验收日志。本节以后旧基线的“controller 未实现”“运行 DNS 校验失败”“TUN 未实现”等表述属于当时状态，以本节及后续阶段验收记录为准。

前一TPROXY批Linux `tproxy-port` TCP＋UDP已接线；Mac **875项Rust门禁**及fmt/clippy、Linuxcross/clippy、设备平台11项＋启动专项6项、Python57项、普通Go1512严格/47策略通过。设备私有namespace loopback-uid/NAT矩阵 **80项通过**（76共同严格/2Rust策略/2Go观察）并清理，非LAN/veth/Nikki或设备加密透明验收。Release已重建；最终六包ASan/TSan各 **388项通过**，无新增豁免/环境调整；中间两项process原3秒偶发失败根因仍未明，仅增强测试失败诊断，不称产品已修复。UDP TUN、设备UDP DNS/完整IPv6接管、控制接口、DNS策略和部分Reality等缺口仍在，5份配置不能原样替换。

前一DNS/Fake-IP批次的850项Rust、34项Python、Go DNS190/190、Release/musl、ASan/TSan各352项和miwifi TCP DNS/70001B/重启等6项隔离验收仍保留，均不覆盖本批透明路径。该DNS批普通10工具992严格/15策略通过，VMess仅诊断条件通过；本批普通VMess520/32通过，但不解释或关闭历史失败。

## 控制接口实现前的订阅复核（`cc4c5ee`）

重新读取设备现有文件，仅在本地进程内存中解析；静态审计工具重新链接当前 Release 的 config/core 库，不初始化资源、不监听、不拨号。5 份订阅仍为 **37 条记录：1 SS、21 VMess WSS、15 Reality Vision**，跨文件未去重。5 份原文及生成运行配置均未通过完整配置编译。节点独立检查中，SS 1 条与 VMess 21 条可接受；Reality 15 条仍被隔离。这里的“可接受”仅指配置编译，不代表真实节点互通或可达。

| 文件 | 当前节点情况 | 当前完整配置缺口 |
|---|---|---|
| `cfg070caa.yaml` | SS AES-256-GCM 1 条，显式 UDP=true，可独立编译；仍是现用节点来源 | external-controller；DNS 有 2 个 fallback 上游，DNS 子配置单独编译仍失败。GEOIP 已有本地 MMDB 接线，不能再称为规则未实现 |
| `cfg1d0caa.yaml` | VMess WSS 21 条可独立编译；Reality Vision 13 条被顶层 ALPN 隔离 | external-controller、`mode: Rule` 大小写、7 个 url-test、1 个 load-balance、92 条 PROCESS-NAME；共 18129 条规则 |
| `cfg060caa.yaml` | Reality Vision 1 条被 ML-KEM=true 选项隔离 | external-controller、2 个 DNS fallback 上游、1 条 RULE-SET、1 个 domain/MRS HTTP rule-provider |
| `cfg1a0caa.yaml` | 原文重复 YAML 键，严格拒绝；仅内存规范化后的 Reality 仍被 ML-KEM=true 隔离 | external-controller、4 个 HTTPS DNS 上游、2 个 bootstrap/default-nameserver、1 项 nameserver-policy、2 条 RULE-SET、domain/ipcidr 两类 MRS provider |
| `subscription.yaml` | 无节点，11 个 select；22 处成员引用未定义，无 proxy-provider | 文件自身缺少节点定义；另外有 external-controller、2 个 fallback、2 个 bootstrap/default-nameserver、respect-rules=true |

现用 `/etc/nikki/run/config.yaml` 的明确阻塞需与订阅原文分开：

- SS 节点、手动 select、普通 DNS/Fake-IP 和本地 MMDB 的基础功能已有实现；现用配置仍因 controller、TUN、redir、`profile.store-selected: true` 无法原样使用。UI、认证控制接口和重载尚未接线；`store-fake-ip: true` 已支持。
- Nikki 当前仍为 **TCP TPROXY、UDP TUN**，TUN stack 为 mixed；IPv4/IPv6 DNS 劫持与 IPv6 代理开启。Rust TPROXY TCP/UDP 已实现并有隔离内核验收，不能替代当前选用的 UDP TUN；LAN/Nikki 接管、设备 UDP DNS、实际 DNS 劫持与加密透明路径仍未验收。
- 运行 DNS 的 5 个上游均为普通传输；没有 fallback、default-nameserver 或 nameserver-policy，`direct-nameserver-follow-policy` 为 false。不能把订阅原文的 DoH/fallback 要求误套到现运行配置。
- **运行 DNS 子配置单独编译仍失败，且存在 Rust 校验过严**：保留的 fallback-filter 中有 1 条 ipcidr，当前 Rust 仅接受该列表为空，因此拒绝。固定 Go 仅在 fallback 非空时构造和使用该过滤器；无 fallback 时它不生效。应兼容这一惰性元数据，不必为此实现 fallback；非空 fallback 仍是独立的真实功能缺口。依据为 Go `config/config.go:1555`、`dns/resolver.go:627` 的非空门控及 `dns/resolver.go:314` 的主上游直接返回路径；不能通过删除配置字段掩盖差异。

按实际使用排序，下一步仍应优先控制 API/选择持久化与 Nikki 集成、UDP TUN 和设备 DNS/IPv6 接管验收；然后补齐 Reality 两类选项、实际 DNS 高级配置、自动组及 MRS/RULE-SET/PROCESS-NAME。`mode: Rule` 和未启用 fallback 时的过滤器校验过严，是可单独修复的兼容问题。gRPC/H2、Trojan、SS2022、Hysteria2、TUIC 均未出现在这些节点中，继续后排。

本轮未修改产品源码或路由器状态。重新生成的脱敏材料为 `target/miwifi-subscription-features.json`、`target/miwifi-subscription-details.json`、`target/miwifi-subscription-current-flags.json`；原始配置和凭据未写入本地文件。独立 DNS/profile 编译仅用于定位阻塞，不表示运行时资源已加载；重复键文件的规范化视图也不表示原文有效。

## 控制接口批次进展（2026-11-08）

上述 `cc4c5ee` 逐文件表是本批实现前的审计快照。当前已补基础controller、认证/CORS、公共节点/组/规则/config/provider查询、手动切换、rule/direct/global、选择持久化与指定节点/组的真实HEAD探测；也已修 `mode: Rule` 和无fallback时的惰性过滤器兼容。**5份订阅与现用生成配置仍不能原样替换**：UDP TUN、外部UI/WS/遥测/重载、有效DNS高级策略、Reality两类选项、自动组、MRS/RULE-SET与PROCESS-NAME等仍缺。

最终940项Rust、68项Python设施、Release/musl/Linux严格clippy、八包ASan/TSan各476项通过。固定产物Go验证为1688共同严格、59Rust策略和4Go观察；miwifi私有实例8组通过，精确3次HEAD与正常TERM/同端口重启恢复选择，已清理，无功能重试或Nikki切换。API实例单样本6336KiB/5threads/12fds，backend4900KiB/4threads/11fds，非负载峰值。设备是合成HTTP代理路径，不覆盖LAN接管、加密透明协议、设备HTTPS握手或长期运行。

选择缓存仅controller启用时初始化，使用Rust独立格式；非Go bbolt兼容。空provider查询来自严格拒绝非空provider配置，不能称动态provider已支持。主动手动组测速不代表url-test/load-balance自动组实现。初轮uhttpd测试文件权限与Go分组无序集合的设施问题、修后验证及完整产物SHA均见COMPATIBILITY.md末节；历史失败不删除。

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

34 节点文件没有显式 `udp: true`；当前 Rust 不会为其中节点开放 UDP。已复核固定 Go 的 VMess/VLESS 零值配置与 SupportUDP，默认行为一致，不列为迁移缺陷；不能把 TCP 编译通过称为这些记录已开启 UDP。

逐节点结论来自当前 Release 依赖构建的只读配置编译工具：直接调用现有 `RuntimeSnapshot::from_config`，不初始化 DNS、TLS 信任或监听器，不建立连接。将 13 个 Reality 节点**仅在内存中去掉 `alpn` 后**再次编译，13 个均可接受；这证明当前隔离原因，不证明改配置后真实节点一定可连。原始订阅未改动。

## 历史批次优先级（最新状态及顺序见首节）

| 优先级 | 需要补齐 | 具体依据与验收边界 |
|---|---|---|
| P0 | 设备UDP DNS与DNS劫持验收 | 主机850项Rust/34项设施、Go DNS190/190、Release/musl及ASan/TSan各352项通过；miwifi已验TCP DNS/Fake-IP/重启恢复。设备UDP DNS和实际IPv4/IPv6劫持仍未验，不能以主机或TCP短测代替 |
| P0 | TPROXY实际验收与UDP TUN | Linux TCP＋UDP TPROXY已接线并过最新Mac875项门禁；Linux cross/clippy与设备平台11项通过；loopback-uid/NAT的IPv4/IPv6连续包、双客户端/延迟回复80项已通过；veth setup失败且无对应模块文件，LAN/Nikki仍待验。Nikki当前UDP用TUN，TPROXY UDP不能代替尚未实现的TUN；不能只放开字段或据单次成功宣称可切换 |
| P0 | 生产服务集成与 IPv6/DNS 劫持 | cross入口和前批隔离短测已完成；还没有安装/切换现用服务。需Nikki服务生命周期、IPv4/IPv6透明入口/劫持与资源验收，随后才评估生产替换 |
| P0/P1 | 剩余控制 API 与 Nikki 对接 | 基础认证/CORS、查询切换、三mode、选择持久化和主动HEAD已过本地Go与设备短测；现用配置仍有未支持external-ui，连接/流量/日志、重载、SIGHUP与Nikki生命周期仍缺，不能整体替换 |
| P1 | 剩余 DNS 策略与普通缓存 | 原审计中现运行配置5个普通上游；cfg070caa/cfg060caa各4个普通上游，cfg1a0caa有4个HTTPS+2个普通上游，subscription有8个普通上游（均为字段统计，非可达性测试）。当前仅普通literal-IP UDP/TCP，非空fallback、DoH、bootstrap、nameserver-policy、respect-rules等仍阻塞对应原配置；cache固定0、IPv6 Fake-IP未实现 |
| P1 | 真实 GeoIP/GeoSite 数据与提供器 | MMDB GEOIP/LAN的TCP/UDP及合成数据验收已完成，不再列为“无规则接线”。现用真实数据库、GeoIP.dat/GeoSite/MRS、下载/更新与设备内存仍需分别验收；不得删除真实规则绕过 |
| P1 | Reality 配置兼容 | 顶层 `alpn` 拦住 13 个节点；ML-KEM 允许标记拦住另外两条记录。先按固定 Go 行为和合成服务端补测试，区分配置选项兼容、固定 Chrome120 指纹与真正新增 PQ 密钥交换能力 |
| P1 | 自动组与规则提供器 | 实际有 url-test/load-balance 和 domain/ipcidr MRS、RULE-SET。需有界下载、更新、缓存、解析与路由接线；不能只开放字段或改成静态 select |
| P1 | 进程规则 | `mode: Rule` 大小写已修，三mode已接线验收；大订阅92条PROCESS-NAME及OpenWrt进程元数据仍缺，不能静默丢规则 |
| P2 | gRPC/H2 与其他新协议 | 本次文件中没有这些节点；降低优先级。嗅探也未在现运行配置启用，本次不以它替代上述真实阻塞 |

## 容易误判的边界

- 当前 Go Reality 路径调用 `GetRealityConn` 时不传普通 TLS 的 ALPN 覆盖。13 条记录的 ALPN 实际是**单个字符串 `h2,http/1.1`**，不是两个独立协议名；不能未经验证就在 Rust 中拆分或照普通 TLS 发送。
- Go 的 `support-x25519mlkem768: true` 表示不移除指纹中的该组，并不单独证明服务端只接受 PQ。Rust已接纳false/true惰性标记，但chrome仍对应固定Chrome120经典组，不新增PQ或Auto/133；标记兼容与新浏览器指纹/PQ能力须分开。
- 原审计中部分 provider、DNS/profile/IPv6 字段曾被接受后丢弃。本批已显式建模 DNS 上游/角色/IPv6解析与store-fake-ip，并拒绝非空未实现DNS策略；本批controller启用时已接store-selected，外部UI/WS/重载仍缺；其他未建模顶层字段仍有容忍范围。不能用“YAML能解析”证明功能生效，更不能把IPv6真实DNS解析误当作TUN/劫持已实现。
- 重复键和缺失节点引用属于文件本身也需要处理的问题。不能通过放宽解析、凭空补节点或静默直连来换取加载成功。
- 运行配置同时生成 redir/tproxy/TUN 字段，不代表三种入口都经过真实流量验收；本次按 UCI 的 TCP TPROXY、UDP TUN 排序。顶层tproxy-port与本批redir-port均已绑定TCP/UDP；REDIR只验TCP NAT＋同端口UDP TPROXY，基本TUN已过独立私有矩阵。以上不等于Nikki生产UDP TUN、LAN/IPv6/DNS接管已验收。

## 源码依据与本次材料

- `crates/mihomo-config/src/model.rs`、`dns.rs`：全局功能拒绝、mode校验、select限制，以及DNS/profile显式支持与拒绝范围。
- `crates/mihomo-core/src/vless.rs`、`vmess.rs`、`ss.rs`：实际节点选项白名单和 TCP/UDP 接线。
- `crates/mihomo-rules/src/rule.rs`、`crates/mihomo-geodata/`：基础/GEOIP/LAN规则和本地MMDB；RULE-SET、PROCESS-NAME仍未实现。
- `crates/mihomo-dns/`、`crates/mihomo-transport/src/dns_exchange.rs`、`crates/mihomo-core/src/dns.rs`：DNS服务、普通上游、同一Fake-IP池及TCP/UDP恢复接线；实现不等于已完成本批验收。
- `crates/mihomo/src/runtime.rs`、`transparent_tcp.rs`、`transparent_udp.rs`、`udp_channel.rs`及transport `transparent.rs`：TPROXY/REDIR TCP/UDP成对监听、REDIR conntrack原始目标、实际socket地址族覆盖、共享通道与取消/资源边界；`main.rs`/`build.sh`为CLI/目标构建入口。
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
