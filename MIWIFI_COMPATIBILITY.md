# miwifi 已下载订阅与 Rust 迁移缺口

核对时间：2026-11-08。审计基线：`ab54ebf`；以下缺口表保留该时点，后续进展见末节。只读检查路由器已有文件、Nikki 设置和进程配置目录；没有更新订阅、修改路由器配置或连接真实代理节点。本文只保留数量、协议枚举和固定诊断，不保存节点地址、名称、UUID、密码、公钥或订阅链接。

## 实际使用与订阅范围

- 路由器为 aarch64。正在运行的 mihomo 进程使用 `/etc/nikki/run`；该目录的运行配置节点与 `subscriptions/cfg070caa.yaml` 一致：**1 个 SS AES-256-GCM，显式启用 UDP**。
- Nikki 设置为 **TCP TPROXY、UDP TUN**，启用 DNS、Fake-IP、IPv6 代理及 IPv4/IPv6 DNS 劫持。这里核对的是设置与生成配置，没有据此声称抓包验证了所有防火墙路径。
- `/etc/nikki/subscriptions` 有 5 份 YAML，共 **37 条节点记录（跨文件未去重）**。未发现 gRPC/H2、Trojan、SS2022、Hysteria2 或 TUIC 节点。
- 现用 SS 节点的协议与配置字段在 Rust 支持范围内，但**5 份订阅及生成的运行配置均不能原样交给当前 Rust 使用**。缺口同时存在于全局配置、规则、路由器入口和部分节点选项。

## 按文件核对

| 已下载文件 | 节点与结构 | 当前 Rust 的具体缺口 |
|---|---|---|
| `cfg070caa.yaml` | 1 SS AES-256-GCM，UDP 开启；1 select；60 条规则 | 节点单独编译通过。整份配置仍有控制接口、DNS 服务和 GEOIP 规则阻塞；它是现用节点的来源 |
| `cfg1d0caa.yaml` | 21 VMess WSS + 13 Reality Vision；29 组；18129 条规则 | 21 个 VMess 单独编译通过，alterId 均为整数 0；13 个 Reality 均因顶层 `alpn` 被隔离。另缺 `mode: Rule` 大小写兼容、7 个 url-test、1 个 load-balance、92 条 PROCESS-NAME 和 1 条 GEOIP 的支持 |
| `cfg060caa.yaml` | 1 Reality Vision；1 select；61 条规则 | `support-x25519mlkem768: true` 被隔离；还有 DNS、控制接口、GEOIP、RULE-SET 与 domain/MRS 规则提供器 |
| `cfg1a0caa.yaml` | 1 Reality Vision；1 select；61 条规则 | 原文有重复 YAML 映射键，当前 Rust 严格拒绝；经 Ruby 内存规范化得到的字段分析视图中，节点仍被 ML-KEM 选项隔离。还有 Fake-IP、DoH、DNS 策略、2 条 RULE-SET 和 domain/ipcidr 两类 MRS 提供器 |
| `subscription.yaml` | 0 节点；11 select；1353 条规则 | 组中有 22 处成员引用在本文件内无定义，且没有 proxy-provider；单靠本文件不能构造完整节点图。另缺 DNS、控制接口和 GEOIP |

34 节点文件没有显式 `udp: true`；当前 Rust 不会为其中节点开放 UDP。这是配置默认行为需要单独评估的边界，不能把 TCP 编译通过称为其 UDP 也已可用。

逐节点结论来自当前 Release 依赖构建的只读配置编译工具：直接调用现有 `RuntimeSnapshot::from_config`，不初始化 DNS、TLS 信任或监听器，不建立连接。将 13 个 Reality 节点**仅在内存中去掉 `alpn` 后**再次编译，13 个均可接受；这证明当前隔离原因，不证明改配置后真实节点一定可连。原始订阅未改动。

## 对下一批实现的影响

| 优先级 | 需要补齐 | 具体依据与验收边界 |
|---|---|---|
| P0 | 路由器平台构建和部署 | 当前 cross 入口仍占位；需 aarch64 OpenWrt/musl 构建、安装/服务生命周期与资源验收。主机 Release 不算路由器通过 |
| P0 | TCP TPROXY 与 UDP TUN | 当前运行时只有 mixed/HTTP/SOCKS 显式代理入口。需原始目标、UDP 接管、策略路由/防火墙、取消回收与 IPv6；按 Nikki 当前实际设置验收 |
| P0 | DNS 服务、Fake-IP 与缓存 | 当前只有供拨号使用的系统 Hickory resolver。缺 DNS 监听、Fake-IP 分配/反查/过滤/持久化、上游/代理端点 DNS 策略及与透明入口接线；IPv6/DNS 劫持不能遗漏 |
| P0 | GEOIP 规则 | 现用配置有 GEOIP；路由器已有 GeoIP 数据文件，但 Rust 没有数据库和规则接线。需要真实规则匹配，而不是删除规则使配置能启动 |
| P0/P1 | 控制 API 与 Nikki 对接 | 所有订阅设置 external-controller；现运行配置还有 secret、external-ui、profile。当前控制监听明确拒绝。需认证、节点/组查询切换、配置/连接/流量及重载所需接口，随后补 UI 服务和选择持久化 |
| P1 | Reality 配置兼容 | 顶层 `alpn` 拦住 13 个节点；ML-KEM 允许标记拦住另外两条记录。先按固定 Go 行为和合成服务端补测试，区分配置选项兼容、固定 Chrome120 指纹与真正新增 PQ 密钥交换能力 |
| P1 | 自动组与规则提供器 | 实际有 url-test/load-balance 和 domain/ipcidr MRS、RULE-SET。需有界下载、更新、缓存、解析与路由接线；不能只开放字段或改成静态 select |
| P1 | `mode` 大小写、进程规则 | 大订阅使用 `Rule`；PROCESS-NAME 有 92 条。需核对 Go 的大小写及 OpenWrt 进程元数据行为，不能静默丢弃规则 |
| P2 | gRPC/H2 与其他新协议 | 本次文件中没有这些节点；降低优先级。嗅探也未在现运行配置启用，本次不以它替代上述真实阻塞 |

## 容易误判的边界

- 当前 Go Reality 路径调用 `GetRealityConn` 时不传普通 TLS 的 ALPN 覆盖。13 条记录的 ALPN 实际是**单个字符串 `h2,http/1.1`**，不是两个独立协议名；不能未经验证就在 Rust 中拆分或照普通 TLS 发送。
- Go 的 `support-x25519mlkem768: true` 表示不移除指纹中的该组，并不单独证明服务端只接受 PQ。Rust 目前只允许 false，且 chrome 对应固定 Chrome120；应分别验证允许标记与新浏览器指纹/PQ 需求。
- provider、DNS 上游、profile、IPv6 等部分顶层/嵌套字段现在会被接受后丢弃；另一些字段会明确拒绝。不能用“YAML 能解析”证明功能生效。
- 重复键和缺失节点引用属于文件本身也需要处理的问题。不能通过放宽解析、凭空补节点或静默直连来换取加载成功。
- 运行配置同时生成 redir/tproxy/TUN 字段，不代表三种入口都经过真实流量验收；本次按 UCI 的 TCP TPROXY、UDP TUN 排序。

## 源码依据与本次材料

- `crates/mihomo-config/src/model.rs`：全局功能拒绝、mode 校验、select 限制和未建模字段边界。
- `crates/mihomo-core/src/vless.rs`、`vmess.rs`、`ss.rs`：实际节点选项白名单和 TCP/UDP 接线。
- `crates/mihomo-rules/src/rule.rs`：现有七种规则，尚无 GEOIP、RULE-SET、PROCESS-NAME。
- `crates/mihomo/src/runtime.rs`、`main.rs`、`build.sh`：DNS/入口、服务编排、CLI 与目标构建边界。
- 固定 Go 源码 `transport/vmess/tls.go`、`component/tls/reality.go`：Reality ALPN 与 ML-KEM 标记语义。
- 仅含脱敏统计的本地材料：`target/miwifi-subscription-features.json`、`target/miwifi-subscription-details.json`；原始配置只经内存读取，没有写入本地或版本库。

本次是实际配置的静态/编译审计，没有运行真实节点可达性、吞吐、路由器部署或长期稳定性测试；未修改生产源码或路由器状态。


## 后续迁移进展（2026-11-08）

- 已接通本地 MMDB GEOIP 的 TCP/UDP 规则匹配及启动资源加载，并完成合成数据库的 Go/Rust 122 项验证；GeoIP2/sing/Meta、LAN/no-resolve、错误 fail-closed 均已接线。GeoIP.dat、GeoSite、MRS 仍未完成。原审计表中 GEOIP 阻塞已取得这一范围的进展，不能据此称整份 Nikki 配置已可用。
- `./build.sh cross` 已可构建 aarch64 musl 静态 ELF，miwifi 隔离实例完成合成 GEOIP/认证及 HTTP/SOCKS/CONNECT 70001B 基础验证和退出；原表中的“cross 占位”属于审计时点，现已关闭。当前没有生产服务安装/切换、透明入口或负载/长稳验收。
- DNS/Fake-IP、TCP TPROXY/UDP TUN、IPv6 接管、控制接口和其余配置兼容仍按表中优先级推进；详细验证范围和资源限制以 `COMPATIBILITY.md` 最新阶段记录为准。
