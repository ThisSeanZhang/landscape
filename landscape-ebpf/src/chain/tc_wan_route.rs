use libbpf_rs::TC_EGRESS;
use libbpf_rs::skel::{OpenSkel, SkelBuilder};

use std::sync::Arc;

use crate::bpf_ctx;
use crate::bpf_error::LdEbpfResult;
use crate::landscape::{OwnedOpenObject, TcHookProxy, pin_and_reuse_map};
use crate::runtime::EbpfRuntime;

use crate::skel::tc_wan_ingress_intro::{TcWanIngressIntroSkel, TcWanIngressIntroSkelBuilder};

use crate::skel::tc_wan_egress_route::{TcWanEgressRouteSkel, TcWanEgressRouteSkelBuilder};

pub struct TcWanRouteHandle {
    _intro_skel: TcWanIngressIntroSkel<'static>,
    _intro_backing: OwnedOpenObject,
    _egress_route_skel: TcWanEgressRouteSkel<'static>,
    _egress_route_backing: OwnedOpenObject,
    ingress_hook: Option<TcHookProxy>,
    egress_hook: Option<TcHookProxy>,
    _ifindex: u32,
}

unsafe impl Send for TcWanRouteHandle {}
unsafe impl Sync for TcWanRouteHandle {}

impl Drop for TcWanRouteHandle {
    fn drop(&mut self) {
        self.ingress_hook.take();
        self.egress_hook.take();
    }
}

pub fn init_tc_wan_route(
    rt: &Arc<EbpfRuntime>,
    ifindex: u32,
    has_eth_header: bool,
    xdp_handoff_enabled: bool,
) -> LdEbpfResult<TcWanRouteHandle> {
    let paths = &rt.paths;

    let l3_offset: u32 = if has_eth_header { 14 } else { 0 };

    let (intro_backing, obj) = OwnedOpenObject::new();
    let builder = TcWanIngressIntroSkelBuilder::default();
    let mut open_skel = bpf_ctx!(builder.open(obj), "open per-if tc_wan_ingress_intro")?;
    open_skel.maps.rodata_data.as_deref_mut().unwrap().current_l3_offset = l3_offset;
    open_skel.maps.rodata_data.as_deref_mut().unwrap().xdp_handoff_enabled = xdp_handoff_enabled;
    crate::maps::reuse_pinned_map_or_recreate(
        &mut open_skel.maps.tc_pipe_root_progs,
        &paths.tc_pipe_root_progs_path(),
    );
    rt.backbone().reuse_wan_trie_map(&mut open_skel.maps.wan_trie_arena)?;
    rt.backbone().reuse_wan_ctrl_ringbuf(&mut open_skel.maps.wan_ctrl_ringbuf)?;

    let intro_skel = bpf_ctx!(open_skel.load(), "load per-if tc_wan_ingress_intro")?;

    let mut ingress_hook = TcHookProxy::new(
        &intro_skel.progs.tc_wan_ingress_intro,
        ifindex as i32,
        libbpf_rs::TC_INGRESS,
        1,
    );
    ingress_hook.attach();

    let (egress_route_backing, egress_obj) = OwnedOpenObject::new();
    let builder = TcWanEgressRouteSkelBuilder::default();
    let mut open_skel = bpf_ctx!(builder.open(egress_obj), "open per-if tc_wan_egress_route")?;
    open_skel.maps.rodata_data.as_deref_mut().unwrap().current_l3_offset = l3_offset;
    crate::maps::reuse_pinned_map_or_recreate(
        &mut open_skel.maps.tc_wan_egress_roots,
        &paths.tc_wan_egress_roots_path(),
    );
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.flow_match_map, &paths.flow_match_map),
        "tc_wan_egress pin flow_match_map"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.rt4_lan_map, &paths.rt4_lan_map),
        "tc_wan_egress pin rt4_lan_map"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.rt6_lan_map, &paths.rt6_lan_map),
        "tc_wan_egress pin rt6_lan_map"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.rt4_flow_target_map, &paths.rt4_flow_target_map),
        "tc_wan_egress pin rt4_flow_target_map"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.rt6_flow_target_map, &paths.rt6_flow_target_map),
        "tc_wan_egress pin rt6_flow_target_map"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.flow4_dns_map, &paths.flow4_dns_map),
        "tc_wan_egress pin flow4_dns_map"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.flow6_dns_map, &paths.flow6_dns_map),
        "tc_wan_egress pin flow6_dns_map"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.flow4_ip_map, &paths.flow4_ip_map),
        "tc_wan_egress pin flow4_ip_map"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.flow6_ip_map, &paths.flow6_ip_map),
        "tc_wan_egress pin flow6_ip_map"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.flow_l4_rule_map, &paths.flow_l4_rule_map),
        "tc_wan_egress pin flow_l4_rule_map"
    )?;
    crate::bpf_ctx!(
        rt.backbone().reuse_route_cache(
            &mut open_skel.maps.rt_cache_ctrl_map,
            &mut open_skel.maps.rt_cache_arena,
        ),
        "tc_wan_egress reuse route_cache"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.ip_mac_v4, &paths.ip_mac_v4),
        "tc_wan_egress pin ip_mac_v4"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.ip_mac_v6, &paths.ip_mac_v6),
        "tc_wan_egress pin ip_mac_v6"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.xdp_redirect_able, &paths.xdp_redirect_able),
        "tc_wan_egress pin xdp_redirect_able"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.frag4_cache_lan, &paths.frag4_cache_lan),
        "tc_wan_egress pin frag4_cache_lan"
    )?;
    crate::bpf_ctx!(
        pin_and_reuse_map(&mut open_skel.maps.frag6_cache_lan, &paths.frag6_cache_lan),
        "tc_wan_egress pin frag6_cache_lan"
    )?;
    let egress_route_skel = bpf_ctx!(open_skel.load(), "load per-if tc_wan_egress_route")?;
    let mut egress_hook = TcHookProxy::new(
        &egress_route_skel.progs.tc_wan_egress_route,
        ifindex as i32,
        TC_EGRESS,
        1,
    );
    egress_hook.attach();

    Ok(TcWanRouteHandle {
        _intro_skel: intro_skel,
        _intro_backing: intro_backing,
        _egress_route_skel: egress_route_skel,
        _egress_route_backing: egress_route_backing,
        ingress_hook: Some(ingress_hook),
        egress_hook: Some(egress_hook),
        _ifindex: ifindex,
    })
}
