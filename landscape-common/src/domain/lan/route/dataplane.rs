//! SVI redirect state and per-member TC route configuration.

/// The SVI owns static routes and redirect state. The LAN network manager
/// owns the ingress filters shared by its members.
pub trait LanRouteDataplane: Send + Sync {
    /// Mark `ifindex` as XDP-redirect-able (or not).
    fn set_redirect_able(&self, ifindex: u32, able: bool);

    /// Forget the XDP redirect-able state of `ifindex`.
    fn del_redirect_able(&self, ifindex: u32);
}

/// No-op implementation for tests.
pub struct NoopLanRouteDataplane;

impl LanRouteDataplane for NoopLanRouteDataplane {
    fn set_redirect_able(&self, _ifindex: u32, _able: bool) {}

    fn del_redirect_able(&self, _ifindex: u32) {}
}

/// A routed LAN as seen by one member interface. The VID is the internal
/// switch VID for a native LAN and the wire VID for a tagged LAN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LanMemberContext {
    pub svi_ifindex: u32,
    pub lan_vid: u16,
    pub gateway_mac: crate::net::MacAddr,
}

/// Per-interface input to the TC and XDP loaders. Empty slots become zeroed BPF contexts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LanMemberConfig {
    pub native: Option<LanMemberContext>,
    pub tagged: [Option<LanMemberContext>; crate::domain::lan::network::MAX_TAGGED_LANS_PER_IFACE],
}

impl LanMemberConfig {
    pub fn has_tagged(&self) -> bool {
        self.tagged.iter().any(Option::is_some)
    }
}
