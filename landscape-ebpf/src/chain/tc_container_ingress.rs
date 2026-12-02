use libbpf_rs::skel::{OpenSkel, SkelBuilder};

use std::sync::Arc;

use crate::bpf_ctx;
use crate::bpf_error::LdEbpfResult;
use crate::landscape::{OwnedOpenObject, TcHookProxy, pin_and_reuse_map};
use crate::runtime::EbpfRuntime;

use crate::skel::tc_container_ingress::{TcContainerIngressSkel, TcContainerIngressSkelBuilder};

/// Standalone TC ingress filter attached to a Flow-enrolled container's
/// host-side peer `veth`, redirecting LAN-bound return traffic directly to its
/// target LAN interface before host `nf_conntrack` and `FORWARD` firewall chains.
pub struct TcContainerIngressHandle {
    _skel: TcContainerIngressSkel<'static>,
    _backing: OwnedOpenObject,
    ingress_hook: Option<TcHookProxy>,
    _veth_ifindex: u32,
}

unsafe impl Send for TcContainerIngressHandle {}
unsafe impl Sync for TcContainerIngressHandle {}

impl Drop for TcContainerIngressHandle {
    fn drop(&mut self) {
        self.ingress_hook.take();
    }
}

/// Attach `tc_container_ingress` on `veth_ifindex`, reusing the shared
/// `rt4_lan_map`, `rt6_lan_map`, `ip_mac_v4`, and `ip_mac_v6` maps.
pub fn init_tc_container_ingress(
    rt: &Arc<EbpfRuntime>,
    veth_ifindex: u32,
    bridge_ifindex: u32,
) -> LdEbpfResult<TcContainerIngressHandle> {
    let paths = &rt.paths;

    let (backing, obj) = OwnedOpenObject::new();
    let builder = TcContainerIngressSkelBuilder::default();
    let mut open_skel = bpf_ctx!(builder.open(obj), "open per-veth tc_container_ingress")?;
    open_skel.maps.rodata_data.as_deref_mut().unwrap().container_bridge_ifindex = bridge_ifindex;

    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.rt4_lan_map, &paths.rt4_lan_map),
        "tc_container_ingress pin rt4_lan_map"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.rt6_lan_map, &paths.rt6_lan_map),
        "tc_container_ingress pin rt6_lan_map"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.ip_mac_v4, &paths.ip_mac_v4),
        "tc_container_ingress pin ip_mac_v4"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.ip_mac_v6, &paths.ip_mac_v6),
        "tc_container_ingress pin ip_mac_v6"
    )?;

    let skel = bpf_ctx!(open_skel.load(), "load per-veth tc_container_ingress")?;
    let mut ingress_hook = TcHookProxy::new(
        &skel.progs.tc_container_ingress,
        veth_ifindex as i32,
        libbpf_rs::TC_INGRESS,
        crate::TC_CONTAINER_INGRESS_PRIORITY,
    );
    ingress_hook.try_attach()?;

    Ok(TcContainerIngressHandle {
        _skel: skel,
        _backing: backing,
        ingress_hook: Some(ingress_hook),
        _veth_ifindex: veth_ifindex,
    })
}

#[cfg(test)]
mod tests {
    use std::mem::MaybeUninit;

    use libbpf_rs::skel::SkelBuilder as _;

    use super::TcContainerIngressSkelBuilder;
    use crate::maps::{
        assert_skel_map_matches,
        mac::{IP_MAC_V4_SPEC, IP_MAC_V6_SPEC},
        route::{RT4_LAN_MAP_SPEC, RT6_LAN_MAP_SPEC},
    };

    #[test]
    fn tc_container_ingress_skeleton_opens_and_matches_shared_map_specs() {
        let mut obj = MaybeUninit::uninit();
        let mut open = TcContainerIngressSkelBuilder::default()
            .open(&mut obj)
            .expect("open tc_container_ingress skeleton");

        let rodata = open.maps.rodata_data.as_deref_mut().expect("rodata mapped");
        assert_eq!(rodata.container_bridge_ifindex, 0);
        rodata.container_bridge_ifindex = 42;
        assert_eq!(rodata.container_bridge_ifindex, 42);

        assert_skel_map_matches(&open.maps.rt4_lan_map, &RT4_LAN_MAP_SPEC);
        assert_skel_map_matches(&open.maps.rt6_lan_map, &RT6_LAN_MAP_SPEC);
        assert_skel_map_matches(&open.maps.ip_mac_v4, &IP_MAC_V4_SPEC);
        assert_skel_map_matches(&open.maps.ip_mac_v6, &IP_MAC_V6_SPEC);
    }
}
