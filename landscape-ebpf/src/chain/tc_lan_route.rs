use std::{
    mem::MaybeUninit,
    os::fd::{AsFd, AsRawFd},
    sync::Arc,
};

use libbpf_rs::{
    MapCore, MapFlags, MapHandle,
    skel::{OpenSkel, SkelBuilder},
};

use crate::bpf_ctx;
use crate::bpf_error::LdEbpfResult;
use crate::landscape::pin_and_reuse_map;
use crate::runtime::EbpfRuntime;
use crate::skel::tc_lan_route::{TcLanRouteSkel, TcLanRouteSkelBuilder};

/// One worker pair per LAN manager. Keep a userspace FD open for the entire
/// lifetime of the filters or the kernel will clear the PROG_ARRAY slots.
#[derive(Clone)]
pub struct TcLanMemberRoutes {
    pub(crate) tails: Arc<MapHandle>,
}

impl TcLanMemberRoutes {
    pub(crate) fn from_workers(skel: &TcLanRouteSkel<'_>) -> LdEbpfResult<Self> {
        let tails = crate::route_backbone::create_prog_array_map("ls_lan_ingress_tails", 2)?;
        // Slot order matches TC_SLOT_V4 / TC_SLOT_V6 in chain/tc_cb.h.
        for (slot, worker) in [&skel.progs.tc_route4_lan_ingress, &skel.progs.tc_route6_lan_ingress]
            .into_iter()
            .enumerate()
        {
            tails.update(
                &(slot as u32).to_ne_bytes(),
                &worker.as_fd().as_raw_fd().to_ne_bytes(),
                MapFlags::ANY,
            )?;
        }
        Ok(Self { tails: Arc::new(tails) })
    }
}

pub fn load_tc_lan_member_routes(rt: &EbpfRuntime) -> LdEbpfResult<TcLanMemberRoutes> {
    let paths = &rt.paths;
    let mut obj = MaybeUninit::uninit();
    let builder = TcLanRouteSkelBuilder::default();
    let mut open_skel = bpf_ctx!(builder.open(&mut obj), "open LAN route workers")?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.flow_match_map, &paths.flow_match_map),
        "tc_lan_route pin flow_match_map"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.rt4_lan_map, &paths.rt4_lan_map),
        "tc_lan_route pin rt4_lan_map"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.rt6_lan_map, &paths.rt6_lan_map),
        "tc_lan_route pin rt6_lan_map"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.rt4_flow_target_map, &paths.rt4_flow_target_map),
        "tc_lan_route pin rt4_flow_target_map"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.rt6_flow_target_map, &paths.rt6_flow_target_map),
        "tc_lan_route pin rt6_flow_target_map"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.flow4_dns_map, &paths.flow4_dns_map),
        "tc_lan_route pin flow4_dns_map"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.flow6_dns_map, &paths.flow6_dns_map),
        "tc_lan_route pin flow6_dns_map"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.flow4_ip_map, &paths.flow4_ip_map),
        "tc_lan_route pin flow4_ip_map"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.flow6_ip_map, &paths.flow6_ip_map),
        "tc_lan_route pin flow6_ip_map"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.flow_l4_rule_map, &paths.flow_l4_rule_map),
        "tc_lan_route pin flow_l4_rule_map"
    )?;
    crate::bpf_ctx!(
        rt.backbone().reuse_route_cache(
            &mut open_skel.maps.rt_cache_ctrl_map,
            &mut open_skel.maps.rt_cache_arena,
        ),
        "tc_lan_route reuse route_cache"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.ip_mac_v4, &paths.ip_mac_v4),
        "tc_lan_route pin ip_mac_v4"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.ip_mac_v6, &paths.ip_mac_v6),
        "tc_lan_route pin ip_mac_v6"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.xdp_redirect_able, &paths.xdp_redirect_able),
        "tc_lan_route pin xdp_redirect_able"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.frag4_cache_lan, &paths.frag4_cache_lan),
        "tc_lan_route pin frag4_cache_lan"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.frag6_cache_lan, &paths.frag6_cache_lan),
        "tc_lan_route pin frag6_cache_lan"
    )?;
    let skel = bpf_ctx!(open_skel.load(), "load LAN route workers")?;
    TcLanMemberRoutes::from_workers(&skel)
}
