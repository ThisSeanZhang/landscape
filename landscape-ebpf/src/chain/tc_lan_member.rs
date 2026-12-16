//! Per-member TC ingress. The filter owns a dedicated slot on the shared clsact qdisc.
use std::{io, mem::MaybeUninit, os::fd::AsFd};

use landscape_common::domain::lan::route::dataplane::{LanMemberConfig, LanMemberContext};
use libbpf_rs::{
    OpenObject, ProgramHandle, TC_INGRESS, TcHook,
    skel::{OpenSkel, SkelBuilder},
};

use super::tc_lan_route::TcLanMemberRoutes;
use crate::bpf_error::LdEbpfResult;
use crate::skel::tc_lan_member::{TcLanMemberSkel, TcLanMemberSkelBuilder, types};

fn slot(ctx: Option<LanMemberContext>) -> types::lan_member_context {
    let Some(ctx) = ctx else { return Default::default() };
    types::lan_member_context {
        svi_ifindex: ctx.svi_ifindex,
        lan_vid: ctx.lan_vid,
        gateway_mac: ctx.gateway_mac.octets(),
    }
}

#[cfg(all(test, any(feature = "test-chain", feature = "test-route")))]
pub(crate) fn load_tc_lan_member<'a>(
    object: &'a mut MaybeUninit<OpenObject>,
    config: &LanMemberConfig,
    routes: &TcLanMemberRoutes,
) -> LdEbpfResult<TcLanMemberSkel<'a>> {
    load_member(object, config, routes, false)
}

fn load_member<'a>(
    object: &'a mut MaybeUninit<OpenObject>,
    config: &LanMemberConfig,
    routes: &TcLanMemberRoutes,
    handoff: bool,
) -> LdEbpfResult<TcLanMemberSkel<'a>> {
    let mut open = TcLanMemberSkelBuilder::default().open(object)?;
    open.maps.ls_lan_ingress_tails.reuse_fd(routes.tails.as_fd())?;
    // Array assignment also checks the C and Rust slot counts at compile time.
    let ro = open.maps.rodata_data.as_deref_mut().expect("tc_lan_member rodata");
    ro.xdp_handoff_enabled = handoff;
    ro.has_tagged = config.has_tagged();
    ro.member_config = types::lan_member_config {
        native: slot(config.native),
        tagged: config.tagged.map(slot),
    };
    Ok(open.load()?)
}

// The member program runs after other ingress classifiers.
// Keep it separate from the SVI route and DAO priorities, even on an ifindex reuse.
const MEMBER_PRIORITY: u32 = u16::MAX as u32;
const MEMBER_HANDLE: u32 = 0x4c44;

pub struct TcLanMemberHandle {
    ifindex: Option<u32>,
    program: ProgramHandle,
    // Tail-call slots are cleared when the last userspace map FD is closed.
    _routes: TcLanMemberRoutes,
}

// Keep the owned program fd across tasks. TcHook itself is a short-lived
// libbpf request and contains raw pointers that must not cross an await.
fn member_hook(program: &ProgramHandle, ifindex: u32) -> TcHook {
    let mut hook = TcHook::new(program.as_fd());
    hook.ifindex(ifindex as i32)
        .attach_point(TC_INGRESS)
        .priority(MEMBER_PRIORITY)
        .handle(MEMBER_HANDLE);
    hook
}

impl TcLanMemberHandle {
    /// Load first, then atomically replace only our own filter. Until attach
    /// succeeds there is no guard whose Drop could remove the previous filter.
    pub fn install(
        ifindex: u32,
        config: &LanMemberConfig,
        routes: &TcLanMemberRoutes,
    ) -> LdEbpfResult<Self> {
        Self::install_with_handoff(ifindex, config, routes, false)
    }

    pub fn install_with_handoff(
        ifindex: u32,
        config: &LanMemberConfig,
        routes: &TcLanMemberRoutes,
        handoff: bool,
    ) -> LdEbpfResult<Self> {
        let mut object = MaybeUninit::uninit();
        let skel = load_member(&mut object, config, routes, handoff)?;
        let program = ProgramHandle::try_from(&skel.progs.tc_lan_member)?;
        let mut hook = member_hook(&program, ifindex);
        hook.create()?;
        if let Ok(id) = hook.query() {
            // An unclean daemon exit leaves a classic TC filter in the kernel.
            let previous = ProgramHandle::from_prog_id(id)?;
            if previous.name() != program.name() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("TC member slot on ifindex {ifindex} belongs to {:?}", previous.name()),
                )
                .into());
            }
            hook.replace(true);
        }
        hook.attach()?;
        Ok(Self {
            ifindex: Some(ifindex),
            program,
            _routes: routes.clone(),
        })
    }

    pub fn is_attached(&self) -> bool {
        self.ifindex.is_some_and(|index| {
            member_hook(&self.program, index).query().is_ok_and(|id| id == self.program.id())
        })
    }

    pub fn detach(&mut self) -> LdEbpfResult<()> {
        // A successful replace changes the program ID before the old guard drops.
        if let Some(index) = self.ifindex {
            let mut hook = member_hook(&self.program, index);
            if hook.query().is_ok_and(|id| id == self.program.id()) {
                hook.detach()?;
            }
            self.ifindex = None;
        }
        Ok(())
    }
}

impl Drop for TcLanMemberHandle {
    fn drop(&mut self) {
        if let Err(error) = self.detach() {
            tracing::warn!(%error, program = self.program.id(), "failed to detach LAN member TC");
        }
    }
}
