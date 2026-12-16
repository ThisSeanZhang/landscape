use std::{
    mem::MaybeUninit,
    net::{Ipv4Addr, Ipv6Addr},
    os::fd::{AsFd, AsRawFd},
};

use landscape_common::{
    domain::lan::route::dataplane::{LanMemberConfig, LanMemberContext},
    net::MacAddr,
    route::{RouteTargetInfo, WanRouteTarget},
};
use libbpf_rs::{
    MapCore, MapFlags, ProgramInput,
    skel::{OpenSkel, SkelBuilder},
};
use zerocopy::IntoBytes;

use super::XdpMd;
use crate::{
    chain::xdp_lan_member::{XdpLanMemberRoutes, load_member},
    maps::route::{seed_flow_targets_v4, seed_flow_targets_v6},
    skel::{xdp_lan_exit::XdpLanExitSkelBuilder, xdp_lan_route::XdpLanRouteSkelBuilder},
    tests::{
        helper::map::*,
        isolated_pin_root,
        pkt::{simple_ipv4_tcp, simple_ipv6_tcp_syn},
    },
};

const NATIVE: MacAddr = MacAddr(2, 0, 0, 0, 0, 1);
const TAGGED: MacAddr = MacAddr(2, 0, 0, 0, 0, 2);

#[test]
fn xdp_member_routes_native_and_tagged_without_altering_pass_frames() {
    check_xdp_ingress(1);
}

#[test]
fn xdp_direct_ingress_accepts_a_native_slot_without_a_vid() {
    check_xdp_ingress(0);
}

fn check_xdp_ingress(native_vid: u16) {
    let pin = isolated_pin_root("xdp-member");
    let mut builder = XdpLanRouteSkelBuilder::default();
    builder.object_builder_mut().pin_root_path(&pin).unwrap();
    let mut obj = MaybeUninit::uninit();
    let mut open = builder.open(&mut obj).unwrap();
    open.maps.rodata_data.as_deref_mut().unwrap().from_member = true;
    let worker = open.load().unwrap();
    let maps = &worker.maps;
    create_route4_cache_inner_map(maps, LAN_CACHE);
    create_route6_cache_inner_map(maps, LAN_CACHE);
    let routes = XdpLanMemberRoutes::from_workers(&worker).unwrap();
    let mut config = LanMemberConfig {
        native: Some(LanMemberContext {
            svi_ifindex: 21,
            lan_vid: native_vid,
            gateway_mac: NATIVE,
        }),
        ..Default::default()
    };
    let trunk = native_vid != 0;
    let (index, mac, tags): (u32, MacAddr, &[u16]) = if trunk {
        config.tagged[7] =
            Some(LanMemberContext { svi_ifindex: 90, lan_vid: 10, gateway_mac: TAGGED });
        (90, TAGGED, &[10])
    } else {
        (21, NATIVE, &[])
    };
    let mut object = MaybeUninit::uninit();
    let member = load_member(&mut object, &config, &routes).unwrap();

    assert_eq!(member.maps.rodata_data.as_deref().unwrap().has_tagged, trunk);
    let run = |pkt: &[u8], action: u32, expected: &[u8]| {
        let mut input = XdpMd {
            data_end: pkt.len() as u32,
            ingress_ifindex: 1,
            ..Default::default()
        };
        let mut output = XdpMd::default();
        let mut bytes = [0; 256];
        let res = member
            .progs
            .xdp_lan_member
            .test_run(ProgramInput {
                data_in: Some(pkt),
                data_out: Some(&mut bytes),
                context_in: Some(input.as_mut_bytes()),
                context_out: Some(output.as_mut_bytes()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(res.return_value, action);
        let out = res.data.unwrap().to_vec();
        let n = (output.data - output.data_meta) as usize;
        assert_eq!(&out[n..], expected);
        out[..n].to_vec()
    };
    let frame = |mut pkt: Vec<u8>, dst: MacAddr, tags: &[u16]| {
        pkt[..6].copy_from_slice(&dst.octets());
        pkt[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 9]);
        for tci in tags.iter().rev() {
            let [hi, lo] = tci.to_be_bytes();
            pkt.splice(12..12, [0x81, 0, hi, lo]);
        }
        pkt
    };
    let src4 = Ipv4Addr::new(10, 0, 0, 9);
    let gw4 = Ipv4Addr::new(10, 0, 0, 1);
    let src6 = "fd00::9".parse().unwrap();
    let gw6 = "fd00::1".parse().unwrap();
    insert_route4_lan_entry(&maps.rt4_lan_map, 24, gw4, gw4, 0, 21, true, NATIVE.octets());
    insert_route6_lan_entry(&maps.rt6_lan_map, 64, gw6, gw6, 0, index, true, mac.octets());
    for (dst, tags) in [(TAGGED, &[][..]), (TAGGED, &[11]), (NATIVE, &[10]), (TAGGED, &[10, 1])] {
        let pkt = frame(simple_ipv4_tcp(src4, gw4), dst, tags);
        assert!(run(&pkt, 2, &pkt).is_empty());
    }
    assert_eq!(lookup_ip4_vmac(&maps.ip4_vmac, 21, src4), None);
    for pkt in [
        frame(simple_ipv4_tcp(src4, gw4), NATIVE, &[]),
        frame(simple_ipv4_tcp(src4, gw4), NATIVE, &[0xa000]),
        frame(simple_ipv6_tcp_syn(src6, gw6), mac, if trunk { &[0xa00a] } else { &[] }),
    ] {
        assert_eq!(run(&pkt, 2, &pkt).len(), 12);
    }
    let src = [2, 0, 0, 0, 0, 9];
    assert_eq!(lookup_ip4_vmac(&maps.ip4_vmac, 21, src4), Some((src, NATIVE.octets(), 1)));
    assert_eq!(lookup_ip6_vmac(&maps.ip6_vmac, index, src6), Some((src, mac.octets(), 1)));
    assert_eq!(lookup_ip6_vmac(&maps.ip6_vmac, 1, src6), None);

    let target = |ip| (WanRouteTarget::link(3, RouteTargetInfo::dummy(11, "wan", ip)), 1);
    seed_flow_targets_v4(&maps.rt4_flow_target_map, 0, &[target(Ipv4Addr::UNSPECIFIED.into())]);
    seed_flow_targets_v6(&maps.rt6_flow_target_map, 0, &[target(Ipv6Addr::UNSPECIFIED.into())]);
    let handoff = frame(simple_ipv4_tcp(src4, "203.0.113.41".parse().unwrap()), mac, tags);
    for _ in 0..2 {
        let meta = run(&handoff, 2, &handoff);
        assert_eq!(meta.len(), 24);
        assert_eq!(&meta[8..12], &11u32.to_ne_bytes());
        assert_eq!(&meta[12..14], &3u16.to_ne_bytes());
    }

    let mut exit_obj = MaybeUninit::uninit();
    let exit = XdpLanExitSkelBuilder::default().open(&mut exit_obj).unwrap().load().unwrap();
    maps.xdp_lan_pipe_root_progs
        .update(
            &3u32.to_ne_bytes(),
            &exit.progs.xdp_lan_exit.as_fd().as_raw_fd().to_ne_bytes(),
            MapFlags::ANY,
        )
        .unwrap();
    maps.xdp_redirect_able
        .update(&11u32.to_ne_bytes(), &1u32.to_ne_bytes(), MapFlags::ANY)
        .unwrap();
    for pkt in [
        simple_ipv4_tcp(src4, "203.0.113.42".parse().unwrap()),
        simple_ipv6_tcp_syn(src6, "2001:db8::42".parse().unwrap()),
    ] {
        let plain = frame(pkt.clone(), mac, &[]);
        let wire = frame(pkt, mac, tags);
        for _ in 0..2 {
            let meta = run(&wire, 4, &plain);
            assert_eq!(meta.len(), 12);
            assert_eq!(&meta[4..8], &11u32.to_ne_bytes());
        }
    }
}
