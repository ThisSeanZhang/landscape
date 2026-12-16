//! Native LAN ingress. All member programs tail-call two shared route workers.
use std::{
    io,
    mem::MaybeUninit,
    os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
    sync::Arc,
};

use landscape_common::domain::lan::route::dataplane::{LanMemberConfig, LanMemberContext};
use libbpf_rs::{
    MapCore, MapFlags, MapHandle, OpenObject, ProgramHandle, Xdp, XdpFlags, libbpf_sys,
    skel::{OpenSkel, SkelBuilder},
};

use crate::{
    bpf_error::LdEbpfResult,
    landscape::pin_and_reuse_map,
    runtime::EbpfRuntime,
    skel::{
        xdp_lan_member::{XdpLanMemberSkel, XdpLanMemberSkelBuilder, types},
        xdp_lan_route::XdpLanRouteSkelBuilder,
    },
};

#[derive(Clone)]
pub struct XdpLanMemberRoutes(Arc<MapHandle>);

impl XdpLanMemberRoutes {
    pub fn load(rt: &EbpfRuntime) -> LdEbpfResult<Self> {
        let mut obj = MaybeUninit::uninit();
        let mut open = XdpLanRouteSkelBuilder::default().open(&mut obj)?;
        open.maps.rodata_data.as_deref_mut().unwrap().from_member = true;
        super::reuse_lan_maps!(rt, open);
        pin_and_reuse_map(
            &mut open.maps.xdp_lan_pipe_root_progs,
            &rt.paths.xdp_lan_pipe_root_progs_path(),
        )?;
        rt.backbone().shaped_chains.reuse(&mut open.maps.shaped_chains)?;
        let skel = open.load()?;
        Self::from_workers(&skel)
    }

    pub(crate) fn from_workers(
        skel: &crate::skel::xdp_lan_route::XdpLanRouteSkel<'_>,
    ) -> LdEbpfResult<Self> {
        let tails = crate::route_backbone::create_prog_array_map("ls_xdp_lan_route", 2)?;
        // Keep this order in sync with XDP_LAN_SLOT_V4/V6 in lan/xdp.h.
        for (slot, worker) in
            [&skel.progs.xdp_route4_lan_ingress, &skel.progs.xdp_route6_lan_ingress]
                .into_iter()
                .enumerate()
        {
            tails.update(
                &(slot as u32).to_ne_bytes(),
                &worker.as_fd().as_raw_fd().to_ne_bytes(),
                MapFlags::ANY,
            )?;
        }
        Ok(Self(Arc::new(tails)))
    }
}

fn slot(ctx: Option<LanMemberContext>) -> types::lan_member_context {
    let Some(ctx) = ctx else { return Default::default() };
    types::lan_member_context {
        svi_ifindex: ctx.svi_ifindex,
        lan_vid: ctx.lan_vid,
        gateway_mac: ctx.gateway_mac.octets(),
    }
}

pub(crate) fn load_member<'a>(
    object: &'a mut MaybeUninit<OpenObject>,
    config: &LanMemberConfig,
    routes: &XdpLanMemberRoutes,
) -> LdEbpfResult<XdpLanMemberSkel<'a>> {
    let mut open = XdpLanMemberSkelBuilder::default().open(object)?;
    open.maps.ls_xdp_lan_route.reuse_fd(routes.0.as_fd())?;
    let ro = open.maps.rodata_data.as_deref_mut().expect("xdp_lan_member rodata");
    ro.has_tagged = config.has_tagged();
    ro.member_config = types::lan_member_config {
        native: slot(config.native),
        tagged: config.tagged.map(slot),
    };
    Ok(open.load()?)
}

pub struct XdpLanMemberHandle {
    paths: Arc<crate::LandscapeMapPath>,
    cache: Arc<crate::maps::route::cache::RouteCache>,
    _link: OwnedFd,
    program: ProgramHandle,
    _routes: XdpLanMemberRoutes,
    ifindex: u32,
}

impl XdpLanMemberHandle {
    pub fn install(
        rt: &EbpfRuntime,
        ifindex: u32,
        config: &LanMemberConfig,
        routes: &XdpLanMemberRoutes,
    ) -> LdEbpfResult<Self> {
        rt.xdp_attach().check_allowed(ifindex)?;
        let mut object = MaybeUninit::uninit();
        let skel = load_member(&mut object, config, routes)?;
        let program = ProgramHandle::try_from(&skel.progs.xdp_lan_member)?;
        // A driver-mode BPF link cannot replace a foreign program. Closing
        // this FD detaches exactly this member, even on process exit.
        let opts = libbpf_sys::bpf_link_create_opts {
            sz: size_of::<libbpf_sys::bpf_link_create_opts>() as _,
            flags: XdpFlags::DRV_MODE.bits(),
            ..Default::default()
        };
        let fd = unsafe {
            libbpf_sys::bpf_link_create(
                program.as_fd().as_raw_fd(),
                ifindex as i32,
                libbpf_sys::BPF_XDP,
                &opts,
            )
        };
        if fd < 0 {
            return Err(io::Error::from_raw_os_error(-fd).into());
        }
        // SAFETY: bpf_link_create returned a new, nonnegative descriptor.
        let link = unsafe { OwnedFd::from_raw_fd(fd) };
        // RX support does not imply ndo_xdp_xmit. A veth with no XDP
        // receiver on its peer is a common example. TC remains usable.
        const NETDEV_XDP_ACT_NDO_XMIT: u64 = 1 << 2;
        let can_redirect = Xdp::new(program.as_fd())
            .query(ifindex as i32, XdpFlags::DRV_MODE)
            .is_ok_and(|info| info.feature_flags & NETDEV_XDP_ACT_NDO_XMIT != 0);
        rt.route_cache().sync_xdp_redirect_able_with(ifindex, can_redirect, || {
            crate::maps::redirect_able::set_xdp_redirect_able(rt.paths(), ifindex, can_redirect)
        });
        Ok(Self {
            paths: rt.paths().clone(),
            cache: rt.route_cache().clone(),
            _link: link,
            program,
            _routes: routes.clone(),
            ifindex,
        })
    }

    pub fn is_attached(&self) -> bool {
        Xdp::new(self.program.as_fd())
            .query_id(self.ifindex as i32, XdpFlags::DRV_MODE)
            .is_ok_and(|id| id == self.program.id())
    }
}

impl Drop for XdpLanMemberHandle {
    fn drop(&mut self) {
        self.cache.sync_xdp_redirect_able_with(self.ifindex, false, || {
            crate::maps::redirect_able::del_xdp_redirect_able(&self.paths, self.ifindex)
        });
    }
}
