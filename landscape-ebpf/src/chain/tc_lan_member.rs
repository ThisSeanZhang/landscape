//! Load a per-member TC program without attaching it to a live interface.
use std::mem::MaybeUninit;

use landscape_common::domain::lan::route::dataplane::{LanMemberConfig, LanMemberContext};
use libbpf_rs::{
    OpenObject,
    skel::{OpenSkel, SkelBuilder},
};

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

pub fn load_tc_lan_member<'a>(
    object: &'a mut MaybeUninit<OpenObject>,
    config: &LanMemberConfig,
) -> LdEbpfResult<TcLanMemberSkel<'a>> {
    let mut open = TcLanMemberSkelBuilder::default().open(object)?;
    // Array assignment also checks the C and Rust slot counts at compile time.
    open.maps.rodata_data.as_deref_mut().expect("tc_lan_member rodata").member_config =
        types::lan_member_config {
            native: slot(config.native),
            tagged: config.tagged.map(slot),
        };
    Ok(open.load()?)
}
