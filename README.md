# mihomo-rust

用 Rust 重构 [mihomo](https://github.com/MetaCubeX/mihomo) 的代理内核，目标是在资源受限设备（OpenWrt）上逐步兼容 Go mihomo 的配置、数据面与控制 API，并对齐既有 `../mihomo-cpp` 实现的外部行为。验证流程参照 mihomo-cpp 标准。

> 当前为 **0.1 脚手架 + 首个可测切片**，尚不能替换生产环境中的完整 mihomo。已实现范围见 [COMPATIBILITY.md](COMPATIBILITY.md)，模块规划与迁移顺序见 [ARCHITECTURE.md](ARCHITECTURE.md)。

## 技术栈

- **运行时**：`tokio`（多线程异步调度器）
- **控制面**：`axum`/`hyper`（REST/WebSocket，待接入）
- **日志**：`tracing` + `tracing-appender`（有界滚动文件）
- **TLS**：`rustls`（常规 TLS）；VLESS Reality/uTLS 将在项目内单独建包定制
- **序列化/配置**：`serde` + `serde_yaml`

基础工具优先复用稳定、已验证的 Rust 生态；确实需要定制时再在 `crates/` 下单独建包。详见 [ARCHITECTURE.md](ARCHITECTURE.md) 的依赖映射表。

## 目录结构

```
mihomo-rust/
├── Cargo.toml                 # workspace 根，统一依赖版本
├── rust-toolchain.toml        # 固定 stable 工具链 + rustfmt/clippy
├── build.sh                   # 构建/测试/lint 入口（对齐 cpp 批量验证）
├── crates/
│   ├── mihomo-common/         # FlowMetadata、有界缓冲（首批，已测试）
│   ├── mihomo-config/         # 配置模型 + YAML 解析 + 校验（子集，已测试）
│   └── mihomo/                # 进程入口二进制（app-entry 垂直）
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
```

### 运行

```bash
# 配置校验（测试模式），对齐 cpp 的 `mihomo -d <dir> -t`
./target/debug/mihomo -d <run-dir> -t        # 校验 <run-dir>/config.yaml，成功打印 configuration OK

# 正常模式：加载校验配置、初始化滚动日志、等待 SIGINT/SIGTERM 干净关闭
./target/debug/mihomo -d <run-dir>
```

> 正常模式当前只做 app-entry 垂直（配置加载/校验 + 日志 + 优雅关闭）；数据面尚未接线。

## OpenWrt 交叉编译（规划）

设备批次落地时启用：

```bash
rustup target add aarch64-unknown-linux-musl
cargo build --release --target aarch64-unknown-linux-musl
```

交叉链接器/sysroot 与部署脚本参照 `../mihomo-cpp/toolchains/openwrt` 与 `../mihomo-cpp/deploy/openwrt`，在本项目内以受测方式重建。

## 许可

GPL-3.0-or-later，与上游 mihomo 一致。
