use std::mem::MaybeUninit;

use landscape_common::{
    domain::lan::route::dataplane::{LanMemberConfig, LanMemberContext},
    net::MacAddr,
};
use libbpf_rs::{
    ProgramInput,
    skel::{OpenSkel, SkelBuilder},
};
use zerocopy::IntoBytes;

use crate::chain::tc_lan_member::load_tc_lan_member;
use crate::tests::{TestSkb, test_tc_lan_member::TestTcLanMemberSkelBuilder};

const NATIVE: MacAddr = MacAddr(2, 0, 0, 0, 0, 1);
const TAGGED: MacAddr = MacAddr(2, 0, 0, 0, 0, 2);

fn frame(dst: MacAddr, tags: &[u16]) -> Vec<u8> {
    let mut bytes = dst.octets().to_vec();
    bytes.extend_from_slice(&[2, 0, 0, 0, 0, 9]);
    for tci in tags {
        bytes.extend_from_slice(&[0x81, 0]);
        bytes.extend_from_slice(&tci.to_be_bytes());
    }
    bytes.extend_from_slice(&[0x08, 0]);
    bytes.resize(64, 0);
    bytes
}

#[test]
fn member_loader_sets_rodata_and_keeps_packets_intact() {
    let mut config = LanMemberConfig {
        native: Some(LanMemberContext { svi_ifindex: 21, lan_vid: 1, gateway_mac: NATIVE }),
        ..Default::default()
    };
    config.tagged[7] = Some(LanMemberContext {
        svi_ifindex: 90,
        lan_vid: 4094,
        gateway_mac: TAGGED,
    });
    let mut obj = MaybeUninit::uninit();
    let skel = load_tc_lan_member(&mut obj, &config).unwrap();
    let loaded = &skel.maps.rodata_data.unwrap().member_config;
    assert_eq!(std::mem::size_of_val(loaded), 108);
    assert_eq!(loaded.native.svi_ifindex, 21);
    assert_eq!(loaded.native.gateway_mac, NATIVE.octets());
    assert_eq!(loaded.tagged[0].lan_vid, 0);
    assert_eq!(loaded.tagged[7].lan_vid, 4094);
    assert_eq!(loaded.tagged[7].gateway_mac, TAGGED.octets());
    for packet in [frame(NATIVE, &[]), frame(TAGGED, &[4094]), frame(TAGGED, &[8])] {
        let mut out = [0; 128];
        let result = skel
            .progs
            .tc_lan_member
            .test_run(ProgramInput {
                data_in: Some(&packet),
                data_out: Some(&mut out),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(result.return_value, 0);
        assert_eq!(&out[..packet.len()], &packet);
    }
}

#[test]
fn member_matches_native_inline_and_metadata_tags_by_gateway_mac() {
    let mut obj = MaybeUninit::uninit();
    let mut open = TestTcLanMemberSkelBuilder::default().open(&mut obj).unwrap();
    let config = &mut open.maps.rodata_data.as_deref_mut().unwrap().member_config;
    config.native.lan_vid = 1;
    config.native.svi_ifindex = 21;
    config.native.gateway_mac = NATIVE.octets();
    for (i, slot) in config.tagged.iter_mut().enumerate() {
        slot.lan_vid = 10 + i as u16;
        slot.svi_ifindex = 30 + i as u32;
        slot.gateway_mac = TAGGED.octets();
    }
    let skel = open.load().unwrap();
    let classify = |frame: &[u8], mark: u32| {
        let mut ctx = TestSkb { mark, ..Default::default() };
        skel.progs
            .test_tc_lan_member
            .test_run(ProgramInput {
                data_in: Some(frame),
                context_in: Some(ctx.as_mut_bytes()),
                ..Default::default()
            })
            .unwrap()
            .return_value
    };
    assert_eq!(classify(&frame(NATIVE, &[]), 0), 21);
    assert_eq!(classify(&frame(NATIVE, &[0xa000]), 0), 21);
    assert_eq!(classify(&frame(NATIVE, &[]), 0xa000), 21);
    for vid in 10u16..=17 {
        assert_eq!(classify(&frame(TAGGED, &[0xa000 | vid]), 0), 20 + vid as u32);
        assert_eq!(classify(&frame(TAGGED, &[]), vid as u32), 20 + vid as u32);
    }
    assert_eq!(classify(&frame(NATIVE, &[10]), 0), 0);
    assert_eq!(classify(&frame(TAGGED, &[]), 0), 0);
    assert_eq!(classify(&frame(TAGGED, &[18]), 0), 0);
    assert_eq!(classify(&frame(TAGGED, &[10, 11]), 0), 0);
    assert_eq!(classify(&frame(TAGGED, &[11]), 10), 0);
    assert_eq!(classify(&frame(TAGGED, &[10])[..16], 0), 0);
}

#[test]
fn member_filter_replacement_and_drop_preserve_other_programs() {
    use crate::chain::tc_lan_member::TcLanMemberHandle;
    use libbpf_rs::{Program, TC_INGRESS, TcHook};
    use std::{os::fd::AsFd, process::Command};
    nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET).unwrap();
    assert!(
        Command::new("ip")
            .args(["link", "add", "member0", "type", "dummy"])
            .status()
            .unwrap()
            .success()
    );
    let index = nix::net::if_::if_nametoindex("member0").unwrap();
    let config = LanMemberConfig {
        native: Some(LanMemberContext { svi_ifindex: 21, lan_vid: 1, gateway_mac: NATIVE }),
        ..Default::default()
    };
    let old = TcLanMemberHandle::install(index, &config).unwrap();
    assert!(old.is_attached());
    let mut changed = config;
    changed.native.as_mut().unwrap().svi_ifindex = 22;
    let new = TcLanMemberHandle::install(index, &changed).unwrap();
    assert!(!old.is_attached());
    drop(old);
    assert!(new.is_attached());

    let mut obj = MaybeUninit::uninit();
    let foreign = TestTcLanMemberSkelBuilder::default().open(&mut obj).unwrap().load().unwrap();
    let fd = foreign.progs.test_tc_lan_member.as_fd();
    let mut hook = TcHook::new(fd);
    hook.ifindex(index as i32)
        .attach_point(TC_INGRESS)
        .priority(65535)
        .handle(0x4c44)
        .replace(true);
    hook.attach().unwrap();
    let foreign_id = Program::id_from_fd(fd).unwrap();
    assert!(TcLanMemberHandle::install(index, &config).is_err());
    drop(new);
    assert_eq!(hook.query().unwrap(), foreign_id);
    hook.detach().unwrap();
    let active = TcLanMemberHandle::install(index, &config).unwrap();
    assert!(active.is_attached());
    drop(active);
    assert!(hook.query().is_err());
}
