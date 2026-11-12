# OpenWrt musl 交叉构建与部署

`./build.sh cross [target]` 构建 release 的 mihomo 可执行程序，默认 `aarch64-unknown-linux-musl`，并固定使用 Cargo.lock。它只调用已安装工具，不安装 SDK、不读取运行配置、不连接设备，也不替换任何现用服务。

## 前置条件与当前可复用路径

先由工作区统一构建负责人准备 Rust std target：

```sh
rustup target add aarch64-unknown-linux-musl
```

本机检查发现 cpp 已有 OpenWrt 25.12.5 / GCC 14.3.0 / aarch64_cortex-a53 / musl sysroot，及可在 macOS 执行的 Homebrew LLVM 23.1.4 + lld 包装器。SDK 原始 GCC 是 Linux x86_64 ELF，不能在 macOS 直接执行；现有 clang-cc 使用原 SDK 的头、libc 和启动文件，且 -dumpmachine 报告 aarch64-openwrt-linux-musl。

默认 aarch64 构建在未设置标准 linker/CC 时发现已有 cpp 缓存的 clang-cc：

- 缓存路径优先 MIHOMO_OPENWRT_CACHE，否则 XDG_CACHE_HOME 或用户缓存目录下的 mihomo-cpp-openwrt。
- 只复用已有包装器，不执行 cpp setup、不下载或重装 SDK。
- 该包装器本身固化 sysroot/LLVM/lld 路径；若依赖被移动，预检明确失败，不回退主机编译器。
- 本批不要求安装 Zig、cargo-zigbuild 或 Docker；后续切换生态构建后端应单独评估，不在本入口自动选择。

因此已有缓存可直接运行：

```sh
./build.sh cross
```

## 显式工具链

使用主机上确实可执行的 musl GCC 或配置好目标的 clang 包装器时，标准环境优先于缓存：

```sh
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=/path/to/native-host-aarch64-musl-cc
export CC_aarch64_unknown_linux_musl="$CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER"
export AR_aarch64_unknown_linux_musl=/path/to/llvm-ar
./build.sh cross aarch64-unknown-linux-musl
```

变量内容须是单个可执行文件路径；需要 --target/--sysroot 等参数时使用包装器，入口不 eval shell 文本。CC/AR 同时服务 ring 等本地依赖，不能只设置 Rust linker。未指定 AR 时优先同前缀 GCC ar，再用 llvm-ar。其它 Rust Linux musl target 必须显式提供对应工具链，本批真实验收范围仍以 aarch64 为准。

入口检查 Rust target 已安装、linker/CC/AR 可在主机执行、CC 的 -dumpmachine 为对应架构 musl；失败给固定诊断，不打印环境值。Cargo 编译失败退出码原样返回。可通过 CARGO_BUILD_JOBS 控制并行度，CARGO_TARGET_DIR 使用 Cargo 的标准语义。

```sh
python3 tools/openwrt-cross-test.py -v
```

以上测试只使用临时 cargo/rustup/编译器命令桩，覆盖默认/显式 target、带空格路径、环境优先级、缺 target/工具、主机编译器误用、参数拒绝和 Cargo 失败透传，不运行真实 Cargo。

## 构建产物独立验收

默认产物是 target/aarch64-unknown-linux-musl/release/mihomo；设置 CARGO_TARGET_DIR 时使用其相应子目录。

```sh
file target/aarch64-unknown-linux-musl/release/mihomo
llvm-readelf --file-header --program-headers --dynamic target/aarch64-unknown-linux-musl/release/mihomo
```

确认 ELF64、little endian、AArch64 和 EXEC/PIE。默认 Rust musl 静态构建应没有 INTERP 与 NEEDED；若有动态链接，解释器须为 /lib/ld-musl-aarch64.so.1，并逐一确认 NEEDED 的库存在于目标机，不能把 glibc loader 或额外宿主共享库当成合格产物。主机上不直接执行 Linux ELF。

ELF/链接检查只证明构建格式，不能证明目标固件的内核、musl ABI、证书存储、资源占用或网络功能已通过。

## 设备验收建议（独立人工步骤）

- 在设备新建 mktemp 的私有 /tmp 工作目录，umask 077，仅放待测二进制与合成 config.yaml；不要读取或复制真实订阅、节点凭据或现用服务配置。
- 先运行待测二进制的 -d 临时目录 -t。运行时选择已确认空闲的高位 loopback mixed-port，规则只用 DIRECT/REJECT、合成认证，避免影响现有端口。
- 在前台启动该临时实例，只对本地合成 TCP/UDP/HTTP/TLS 端点验证；通过该进程自己的 SIGTERM/退出路径回收，不停止/改名/覆盖任何现有服务。
- 记录 /proc 中该实例的 RSS、线程、fd、空闲和负载变化，验证取消、半关闭、关联回收和日志目录有界；TLS 用临时 CA 与本地端点，单独验证目标固件的信任加载。
- 验收后只删除本次 mktemp 目录和本次实例。`cross`本身不包含SSH或服务切换；升级现用服务使用下面的显式`deploy`入口。

## 部署到 miwifi 的 Nikki

参考 mihomo-cpp 的独立部署脚本，`deploy`使用已有产物，不自动构建。默认目标是SSH主机别名`miwifi`，可用`MIHOMO_ROUTER_HOST`或第一个位置参数覆盖；默认产物是`${CARGO_TARGET_DIR:-target}/aarch64-unknown-linux-musl/release/mihomo`，相对路径按仓库根目录解释。

```sh
./build.sh cross
./build.sh deploy
./build.sh deploy miwifi /path/to/mihomo
./build.sh deploy --status miwifi
./build.sh deploy --wait miwifi
./build.sh deploy --help
```

**执行部署会切换现用Nikki核心并重启服务。** 这一入口针对root/aarch64、`/etc/init.d/nikki`、`/etc/nikki/run`和执行链接`/usr/libexec/mihomo`的既有布局。检测到现有部署锁或未恢复的回滚现场时拒绝继续；缺失、悬空或不可执行链接可先从本机已校验备份恢复。不直接修改业务运行配置、持久UCI、路由或防火墙，网络状态仍由Nikki管理。它不是通用OpenWrt安装器。

本机需要Bash、OpenSSH的`ssh`/支持`-O`的`scp`和`sha256sum`或`shasum`等常用工具；路由器沿用C++脚本的BusyBox命令、`setsid`、`curl`、`netstat`、`uci`与`ip`，不安装依赖。设备预检和私有目录锁通过后，先将当前核心下载至`dist/router-backups/mihomo-router-<SHA前12位>`并核对完整SHA；已有备份校验异常时停止。完整上传候选与worker后，路由器以独立会话执行，因此SSH断开后仍可完成或回滚。

核心和worker上传均先写入每次尝试独有的0700暂存目录，再复核原任务SHA、锁inode、未启动状态及文件完整SHA，通过后同目录原子发布。断线后旧SCP即使仍持有文件描述符，也无法改写已发布文件。重试删除父重试循环记录的前一次暂存目录；原请求恢复时，先取得最多256个既有暂存ID的只读快照，后续只按这些固定ID回收旧残留，迟到准备请求不能删除后来的上传。新部署取得新锁后统一回收残留，随后检查`/tmp`空间。SCP传输中断可重试，发布时的SHA、权限或任务身份校验失败立即停止。

worker复核完整SHA、`Mihomo Rust`版本标识，并运行候选的`-d /etc/nikki/run -t`。配置检查失败在切换前停止；通过后安装`/usr/libexec/mihomo-rust-<SHA前12位>`，原子更新执行链接，再重启Nikki。检查服务、实际进程可执行文件、9090控制端口、7890监听，以及当前TUN模式需要的`nikki`接口；连续三轮通过才确认成功，最多检查60轮。激活与回滚的Nikki重启各由独立进程组监督，最多120轮，每轮约一秒；超时先停止该init脚本进程组，确认停止后才执行回滚，避免重启互相覆盖，不向procd管理的核心进程按名字发信号。重启或健康检查失败会恢复原链接、重启并检查旧核心。相同SHA且服务健康时不重启。失败时只清理本次新建且校验未变的候选文件；所有原有binary和本地备份均保留。

Nikki 的在线优先订阅可能在停止核心后重新下载，下载本身又依赖代理，造成长时间断网。worker 在切换前准备0700私有 UCI 视图，仅将当前订阅的 `prefer` 改为 `local`，使用设备已有缓存；通过 `UCI_CONFIG_DIR` 仅传给本次重启，激活和回滚共用，不修改持久 UCI 或日常更新策略。其他配置包仍可读取，导出和错误不包含在日志中。缓存必须非空、可读，并在切换和重启前复核SHA；未提交的 UCI 改动若会覆盖本地选择或重复应用列表等内容，则在切换前拒绝。成功或正常失败清理私有视图，回滚未恢复时保留私有现场。这减少在线下载造成的停机等待，仍不能消除核心重启时的短暂断流。

部署状态放在`/tmp/mihomo-rust-deploy`。`--status`不要求本地产物，不发起新部署：退出0为明确成功；1为失败、已回滚或回滚失败；2为准备中、执行中或未知；3为连接失败或状态无法确认。默认持续等待约600秒；切换核心造成SSH暂断时会重连，直到确认成功、明确失败或等待期限结束。`MIHOMO_DEPLOY_WAIT_SECONDS=900 ./build.sh deploy`可设置1..3600秒的本机等待窗口，超时只表示结果未确认，远端继续独立执行。`--wait`不要求本地产物，恢复连接后可继续等待当前任务，不重新上传或切换；`--status`仍仅查询一次。新任务状态包含由部署锁inode得到的任务身份，等待者同时核对完整SHA和任务身份，兼容读取旧版三字段状态。启动回包丢失后，仅在确认同一任务仍为preparing/upload时安全补发启动；worker原子领取唯一运行资格并再次核对任务身份，已运行的任务不重复切换、不截断日志。回滚未确认成功时保留`rollback.bin`及诊断，并阻止后续部署覆盖恢复材料。现有C++部署锁会使Rust预检拒绝，但两个项目没有共同的原子锁协议，不应同时发起部署。

上述健康门禁验证服务生命周期；它不证明真实订阅、WAN代理、LAN/DNS接管或负载长稳通过。

损坏链接恢复也使用同一重连窗口：备份上传到root私有目录，每次传输使用独立临时文件；重试循环保留前次上传ID，准备检查只清理该前次文件，迟到的旧检查不能删除后来正在上传的文件。发布时与普通部署共用准备锁，核对完整SHA后才安装并原子更新链接。修复回包丢失后先确认目标是否已安装，不重复覆盖其他健康核心或已有内容不符的binary。回包前释放修复锁，避免SSH管道关闭留下锁。

部署开始时会打印包含`MIHOMO_DEPLOY_REQUEST_TOKEN`的原请求恢复命令。若准备回包丢失或启动请求未送达，断网又超过等待期限，恢复连接后可用该命令和同一产物继续。远端仍核对原token、产物SHA、锁inode和未启动状态，其他请求不能接管；已运行的任务用`--wait`观察。`--wait`不会上传文件或启动仍在preparing/upload的任务。不要同时运行同一请求的恢复命令。

