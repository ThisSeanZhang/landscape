//! NAT dataplane: reconcile the static NAT mapping maps with the
//! resolved configuration.  The NAT *stage* attach itself is owned by
//! the wan link via [`crate::domain::wan::wan_chain`].

use crate::domain::static_nat::config4::StaticNat4MappingRuntimeConfig;
use crate::domain::static_nat::config6::StaticNat6MappingRuntimeConfig;

/// eBPF capability for the static NAT mapping maps.
pub trait NatDataplane: Send + Sync {
    /// Reconcile the IPv4 static NAT map to `configs`.
    fn sync_static_nat4(&self, configs: &[StaticNat4MappingRuntimeConfig]);

    /// Reconcile the IPv6 static NAT map to `configs`.
    fn sync_static_nat6(&self, configs: &[StaticNat6MappingRuntimeConfig]);
}

/// No-op implementation for tests.
pub struct NoopNatDataplane;

impl NatDataplane for NoopNatDataplane {
    fn sync_static_nat4(&self, _configs: &[StaticNat4MappingRuntimeConfig]) {}

    fn sync_static_nat6(&self, _configs: &[StaticNat6MappingRuntimeConfig]) {}
}
