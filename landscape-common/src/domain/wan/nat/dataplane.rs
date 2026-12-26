//! NAT dataplane: reconcile the static NAT mapping maps with the
//! resolved configuration.  The NAT *stage* attach itself is owned by
//! the wan link via [`crate::domain::wan::wan_chain`].

use crate::domain::static_nat::config4::StaticNatMappingV4RuntimeConfig;
use crate::domain::static_nat::config6::StaticNatMappingV6RuntimeConfig;

/// eBPF capability for the static NAT mapping maps.
pub trait NatDataplane: Send + Sync {
    /// Reconcile the IPv4 static NAT map to `configs`.
    fn sync_static_nat4(&self, configs: &[StaticNatMappingV4RuntimeConfig]);

    /// Reconcile the IPv6 static NAT map to `configs`.
    fn sync_static_nat6(&self, configs: &[StaticNatMappingV6RuntimeConfig]);
}

/// No-op implementation for tests.
pub struct NoopNatDataplane;

impl NatDataplane for NoopNatDataplane {
    fn sync_static_nat4(&self, _configs: &[StaticNatMappingV4RuntimeConfig]) {}

    fn sync_static_nat6(&self, _configs: &[StaticNatMappingV6RuntimeConfig]) {}
}
