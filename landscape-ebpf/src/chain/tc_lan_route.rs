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
    let mut obj = MaybeUninit::uninit();
    let builder = TcLanRouteSkelBuilder::default();
    let mut open_skel = bpf_ctx!(builder.open(&mut obj), "open LAN route workers")?;
    super::reuse_lan_maps!(rt, open_skel);
    let skel = bpf_ctx!(open_skel.load(), "load LAN route workers")?;
    TcLanMemberRoutes::from_workers(&skel)
}
