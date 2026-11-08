//! Shared core UDP protocol channel; inbounds retain their own authorization.
pub(crate) use mihomo_core::udp_channel::{discard_control, UdpChannel, DATAGRAM_CAPACITY};
