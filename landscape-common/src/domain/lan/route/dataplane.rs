//! LAN-side route chains: install the per-interface XDP/TC datapath
//! and manage the XDP redirect-able flag.

use crate::ebpf::DataplaneGuard;

/// eBPF capability for the LAN route service.
pub trait LanRouteDataplane: Send + Sync {
    /// Attach the XDP LAN intro program in native mode.
    /// Dropping the returned guard detaches it.
    fn install_xdp_intro(
        &self,
        ifindex: u32,
        has_eth_header: bool,
    ) -> Result<Box<dyn DataplaneGuard>, String>;

    /// Attach the TC ingress LAN-route intro program.  Dropping
    /// the returned guard detaches it.
    fn install_tc_route(
        &self,
        ifindex: u32,
        has_eth_header: bool,
        xdp_handoff_enabled: bool,
    ) -> Result<Box<dyn DataplaneGuard>, String>;

    /// Mark `ifindex` as XDP-redirect-able (or not).
    fn set_redirect_able(&self, ifindex: u32, able: bool);

    /// Forget the XDP redirect-able state of `ifindex`.
    fn del_redirect_able(&self, ifindex: u32);
}

/// No-op implementation for tests.
pub struct NoopLanRouteDataplane;

impl LanRouteDataplane for NoopLanRouteDataplane {
    fn install_xdp_intro(
        &self,
        _ifindex: u32,
        _has_eth_header: bool,
    ) -> Result<Box<dyn DataplaneGuard>, String> {
        Ok(Box::new(()))
    }

    fn install_tc_route(
        &self,
        _ifindex: u32,
        _has_eth_header: bool,
        _xdp_handoff_enabled: bool,
    ) -> Result<Box<dyn DataplaneGuard>, String> {
        Ok(Box::new(()))
    }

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

/// Per-interface input to the TC loader. Empty slots become zeroed BPF contexts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LanMemberConfig {
    pub native: Option<LanMemberContext>,
    pub tagged: [Option<LanMemberContext>; crate::domain::lan::network::MAX_TAGGED_LANS_PER_PORT],
}
