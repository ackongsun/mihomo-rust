# OpenWrt musl 交叉构建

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
- 验收后只删除本次 mktemp 目录和本次实例；升级现用服务是另一项需要明确范围的任务。本入口不包含 SSH、上传、安装、服务切换或真实路由修改。

