//! Process-owned connection budgets; prepared configurations only carry limits.
use mihomo_budget::Budget;
use mihomo_config::RuntimeOptions;
use std::sync::Arc;

#[derive(Clone)]
pub(crate) struct Control {
    tcp: Arc<Budget>,
    udp: Arc<Budget>,
}
impl Control {
    pub(crate) fn new(tcp: Arc<Budget>, udp: Arc<Budget>) -> Self {
        Self { tcp, udp }
    }
    /// Configuration validation bounds both values before activation. This is
    /// an infallible final publication step and never revokes an owned permit.
    pub(crate) fn apply(&self, limits: &RuntimeOptions) {
        self.tcp.set_limit(limits.tcp_max_connections);
        self.udp.set_limit(limits.udp_max_connections);
    }
}
