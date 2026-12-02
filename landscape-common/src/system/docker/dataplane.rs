//! Host-side ingress redirect filter for Flow-enrolled container peer veths.

use crate::ebpf::DataplaneGuard;

/// Attaches a lightweight TC ingress filter (`tc_container_ingress`) on the
/// host-side peer `veth` of a Flow-enrolled container.
///
/// Outbound LAN traffic to a Flow-bound container is injected directly onto
/// the container's host-side `veth` via `bpf_redirect`, bypassing host L3
/// `nf_conntrack`. Return traffic sent back by the container (e.g. TPROXY or
/// route-mode spoofed replies) therefore has no matching host conntrack entry
/// and is marked `INVALID` if it enters host `PREROUTING`/`FORWARD`, causing
/// netavark (Podman) or strict host firewalls with `ct state invalid drop` to
/// drop it.
///
/// The filter redirects eligible LAN-bound return packets directly to their
/// destination LAN interface at `veth` TC ingress while leaving container-subnet
/// traffic (such as `-p` DNAT replies, bridge-local frames, and container-to-host
/// traffic) on the normal host stack.
pub trait ContainerIngressDataplane: Send + Sync {
    /// Attach `tc_container_ingress` on `veth_ifindex`.
    ///
    /// `bridge_ifindex` is the `IFLA_MASTER` bridge index of `veth_ifindex`,
    /// or `0` when the peer `veth` is not enslaved to a bridge. Dropping the
    /// returned guard detaches the TC filter.
    fn install_tc_container_ingress(
        &self,
        veth_ifindex: u32,
        bridge_ifindex: u32,
    ) -> Result<Box<dyn DataplaneGuard>, String>;
}

/// No-op implementation for tests.
pub struct NoopContainerIngressDataplane;

impl ContainerIngressDataplane for NoopContainerIngressDataplane {
    fn install_tc_container_ingress(
        &self,
        _veth_ifindex: u32,
        _bridge_ifindex: u32,
    ) -> Result<Box<dyn DataplaneGuard>, String> {
        Ok(Box::new(()))
    }
}
