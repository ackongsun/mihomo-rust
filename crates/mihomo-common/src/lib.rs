//! Shared primitives for mihomo: the normalized flow description used by every
//! inbound listener and outbound channel, and the fixed-capacity byte buffer that
//! bounds user-space memory on the data path.
//!
//! Mirrors the mihomo-cpp `FlowMetadata` and `BoundedBuffer` contracts: the
//! routing layer never depends on a concrete listener, and buffers never grow
//! after construction.

pub mod buffer;
pub mod flow;
mod ip;
mod resource_epoch;

pub use buffer::{BoundedBuffer, BufferError};
pub use flow::{Destination, FlowMetadata, Network};
pub use ip::is_lan_ip;
pub use resource_epoch::ResourceEpoch;
