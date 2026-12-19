use std::os::fd::{AsFd, AsRawFd};
use std::sync::Arc;

use crate::bpf_ctx;
use crate::bpf_error::LdEbpfResult;
use crate::chain::wan_link::WanLinkDataplane;
use crate::pppoe::pppoe_handle::PppoeEgressTmpl;

pub struct XdpPppoeHandle {
    dp: Arc<WanLinkDataplane>,
    skel: crate::skel::xdp_pppoe::XdpPppoeSkel<'static>,
    _backing: crate::landscape::OwnedOpenObject,
}

unsafe impl Send for XdpPppoeHandle {}
unsafe impl Sync for XdpPppoeHandle {}

impl Drop for XdpPppoeHandle {
    fn drop(&mut self) {
        self.dp.xdp().remove_pppoe(self.skel.maps.next_stage.as_fd());
    }
}

pub fn init_xdp_pppoe(
    dp: &Arc<WanLinkDataplane>,
    tmpl: &PppoeEgressTmpl,
) -> LdEbpfResult<XdpPppoeHandle> {
    use crate::chain::stage::{FamilyProg, FromLanStageType, StageFamily};
    use crate::landscape::{OwnedOpenObject, pin_and_reuse_map};
    use libbpf_rs::skel::{OpenSkel, SkelBuilder};

    use crate::skel::xdp_pppoe::XdpPppoeSkelBuilder;

    let paths = dp.backbone().paths();
    let builder = XdpPppoeSkelBuilder::default();
    let (backing, obj) = OwnedOpenObject::new();
    let mut open_skel = bpf_ctx!(builder.open(obj), "open xdp_pppoe skeleton")?;

    crate::bpf_ctx!(
        pin_and_reuse_map(
            &mut open_skel.maps.xdp_pipe_root_progs,
            &paths.xdp_pipe_root_progs_path()
        ),
        "xdp_pppoe pin xdp_pipe_root_progs"
    )?;
    dp.reuse_xdp_lan_exit_map(&mut open_skel.maps.xdp_from_lan_exit_map)?;
    crate::bpf_ctx!(
        pin_and_reuse_map(
            &mut open_skel.maps.xdp_lan_pipe_root_progs,
            &paths.xdp_lan_pipe_root_progs_path(),
        ),
        "xdp_pppoe pin xdp_lan_pipe_root_progs"
    )?;

    // The two skeletons generate distinct Rust types for the shared C header.
    open_skel.maps.rodata_data.as_deref_mut().unwrap().pppoe_tmpl =
        crate::skel::xdp_pppoe::types::pppoe_egress_tmpl {
            dmac: tmpl.dmac,
            smac: tmpl.smac,
            eth_proto: tmpl.eth_proto,
            ver_type: tmpl.ver_type,
            code: tmpl.code,
            session_id: tmpl.session_id,
            ..Default::default()
        };

    let skel = bpf_ctx!(open_skel.load(), "load xdp_pppoe skeleton")?;

    // PPPoE encap is family-agnostic (one body, two entry programs) and
    // LAN-side only.
    let next_stage_fd = skel.maps.next_stage.as_fd().as_raw_fd();
    // Roll back both rows on a partial attach before releasing the program FDs.
    let handle = XdpPppoeHandle { dp: dp.clone(), skel, _backing: backing };
    for (family, prog_fd) in [
        (StageFamily::V4, handle.skel.progs.xdp_pppoe_encap_lan_v4.as_fd().as_raw_fd()),
        (StageFamily::V6, handle.skel.progs.xdp_pppoe_encap_lan_v6.as_fd().as_raw_fd()),
    ] {
        dp.xdp().inject_from_lan(
            FromLanStageType::Pppoe,
            family,
            FamilyProg { prog_fd, next_stage_map_fd: next_stage_fd },
        )?;
    }

    Ok(handle)
}
