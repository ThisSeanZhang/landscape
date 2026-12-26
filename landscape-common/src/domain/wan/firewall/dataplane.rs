//! Firewall dataplane: reconcile the blacklist LPM maps with the
//! resolved configuration.  The firewall *stage* attach itself is owned
//! by the wan link via [`crate::domain::wan::wan_chain`].

use crate::domain::flow::ip_mark::IpConfig;

/// A failed map batch can have applied a subset of the requested changes.
/// The other address family has an independent map and can still be confirmed.
#[derive(Debug, thiserror::Error)]
pub enum BlacklistSyncError {
    #[error("IPv4 blacklist update failed ({0})")]
    Ipv4(String),
    #[error("IPv6 blacklist update failed ({0})")]
    Ipv6(String),
    #[error("IPv4 ({ipv4}) and IPv6 ({ipv6}) blacklist updates failed")]
    Both { ipv4: String, ipv6: String },
}

impl BlacklistSyncError {
    pub fn affects(&self, prefix: &IpConfig) -> bool {
        match self {
            Self::Ipv4(_) => prefix.ip.is_ipv4(),
            Self::Ipv6(_) => prefix.ip.is_ipv6(),
            Self::Both { .. } => true,
        }
    }
}

pub fn valid_blacklist_prefix(prefix: &IpConfig) -> bool {
    let max = if prefix.ip.is_ipv4() { 32 } else { 128 };
    if prefix.prefix > max {
        tracing::warn!(ip = %prefix.ip, prefix = prefix.prefix, "skipping invalid blacklist prefix");
        return false;
    }
    true
}

/// eBPF capability for the firewall blacklist maps.
pub trait FirewallDataplane: Send + Sync {
    /// Reconcile the blacklist maps from `old_ips` to `new_ips`.
    fn sync_blacklist(&self, new_ips: Vec<IpConfig>, old_ips: Vec<IpConfig>);

    /// Report which map updates need reconciliation.
    fn try_sync_blacklist(
        &self,
        new_ips: Vec<IpConfig>,
        old_ips: Vec<IpConfig>,
    ) -> Result<(), BlacklistSyncError> {
        self.sync_blacklist(new_ips, old_ips);
        Ok(())
    }
}

/// No-op implementation for tests.
pub struct NoopFirewallDataplane;

impl FirewallDataplane for NoopFirewallDataplane {
    fn sync_blacklist(&self, _new_ips: Vec<IpConfig>, _old_ips: Vec<IpConfig>) {}
}
