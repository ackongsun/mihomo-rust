# tun-rs source and exclusive device ownership

The sibling `tun-rs` directory is the published `tun-rs` 2.8.18 crate from
<https://crates.io/crates/tun-rs/2.8.18>. Original source, license and VCS metadata
are retained. The crate archive SHA-256 is
`d7300c968315399fcef3b386a0690e9d772cc4005e92d3d6be1dec6774fb98fd`.

The Linux device creator has one functional patch: add `IFF_TUN_EXCL` to the
`TUNSETIFF` request. This application creates and owns a new, nonpersistent
interface and must fail atomically when the name already exists. A preceding
name lookup cannot prevent attaching a device created between lookup and ioctl.
It must never reconfigure another process's persistent interface, MTU or offload
state. No new unsafe block or alternate ioctl implementation is introduced.

The normalized Cargo manifest also retains only the Rust `lib` crate type.
The upstream standalone static/C dynamic outputs are not consumed here, and
musl does not support the requested `cdylib`. `Cargo.toml.orig` is unchanged.

Only `async_tokio` is enabled. Offload, packet information and multiqueue are
disabled by the application. The wrapper verifies `/dev/net/tun` already exists
and is a character device, so dependency fallback node creation is not used.
Device/address/UP changes are confined to the owned interface; assigning an
address creates normal kernel connected/local routes. The application installs
no default/policy routes and never calls `resolvectl` or a firewall command.

Host compilation is not Linux ownership/cancellation evidence. Exclusive name
collision, startup rollback and final deletion must be checked in an isolated
Linux network namespace before claiming device acceptance.
