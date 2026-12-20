use std::{mem::MaybeUninit, net::Ipv6Addr, str::FromStr};

use etherparse::{PacketBuilder, PacketHeaders};
use libbpf_rs::{
    MapCore, MapFlags, ProgramInput,
    skel::{OpenSkel, SkelBuilder as _},
};
use zerocopy::IntoBytes;

use crate::{
    maps::nat::StaticNatMappingV6Item,
    maps::{Nat6MappingKey, Nat6TimerKey, Nat6TimerValue},
    skel::tc_nat6::TcNat6SkelBuilder,
    tests::TestSkb,
};

const IFINDEX: u32 = 6;

fn wan_ip() -> Ipv6Addr {
    Ipv6Addr::from_str("2409:8888:6666:4f21::").unwrap()
}

fn lan_host() -> Ipv6Addr {
    Ipv6Addr::from_str("fd00:1234:5678:abc5::100").unwrap()
}

fn local_target() -> Ipv6Addr {
    Ipv6Addr::from_str("::cafe").unwrap()
}

fn local_wan_ip() -> Ipv6Addr {
    Ipv6Addr::from_str("2409:8888:6666:4f21::cafe").unwrap()
}

fn remote() -> Ipv6Addr {
    Ipv6Addr::from_str("2001:db8:2::1").unwrap()
}

fn remote2() -> Ipv6Addr {
    Ipv6Addr::from_str("2001:db8:3::1").unwrap()
}

fn wan_npt_addr() -> Ipv6Addr {
    Ipv6Addr::from_str("2409:8888:6666:4f25::100").unwrap()
}

fn build_ipv6_tcp(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(
        [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
    )
    .ipv6(src.octets(), dst.octets(), 64)
    .tcp(src_port, dst_port, 0x12345678, 65535);

    let payload = [0u8; 0];
    let mut buf = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut buf, &payload).unwrap();
    buf
}

fn build_ipv6_udp(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(
        [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
    )
    .ipv6(src.octets(), dst.octets(), 64)
    .udp(src_port, dst_port);

    let payload = [0u8; 8];
    let mut buf = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut buf, &payload).unwrap();
    buf
}

#[allow(clippy::too_many_arguments)]
fn add_ct6_entry<T: MapCore>(
    timer_map: &T,
    l4proto: u8,
    client_suffix: [u8; 8],
    client_port: u16,
    id_byte: u8,
    client_prefix: [u8; 8],
    trigger_addr: Ipv6Addr,
    trigger_port: u16,
    need_prefix_replace: bool,
) {
    let key = Nat6TimerKey {
        local: Nat6MappingKey {
            client_suffix,
            client_port: client_port.to_be(),
            id_byte,
            l4_protocol: l4proto,
        },
        remote_addr: trigger_addr.octets(),
        remote_port: trigger_port.to_be(),
        _pad: 0,
    };
    let value = Nat6TimerValue {
        tcp_flags: if l4proto == 6 { super::TCP_BOTH_SYN } else { 0 },
        is_static: 1,
        need_prefix_replace: need_prefix_replace as u8,
        client_prefix,
        ..Default::default()
    };

    timer_map
        .update(key.as_bytes(), value.as_bytes(), MapFlags::ANY)
        .expect("failed to insert v3 v6 CT entry");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maps::nat::add_static_nat6_mapping;

    const TC_ACT_SHOT: i32 = 2;
    const INGRESS_STATIC_MARK: u32 = 1;
    const INGRESS_CACHE_MASK: u32 = 0x0000_00ff;
    const LAN_CLIENT_SUFFIX: [u8; 8] = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00];
    const LAN_CLIENT_PREFIX: [u8; 8] = [0xfd, 0x00, 0x12, 0x34, 0x56, 0x78, 0xab, 0xc5];
    const LAN_ID_BYTE: u8 = 0x05;
    const WAN_NPT_PREFIX: [u8; 8] = [0x24, 0x09, 0x88, 0x88, 0x66, 0x66, 0x4f, 0x25];
    const LOCAL_CLIENT_SUFFIX: [u8; 8] = [0, 0, 0, 0, 0, 0, 0xca, 0xfe];
    const LOCAL_CLIENT_PREFIX: [u8; 8] = [0x24, 0x09, 0x88, 0x88, 0x66, 0x66, 0x4f, 0x21];
    const LOCAL_ID_BYTE: u8 = 0x01;

    #[test]
    fn tcp_ingress_lan_host_v3() {
        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-static-v3-lan");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
            rodata.wan_ro_npt_mask = crate::stages::nat6::compute_npt_mask(60);
        }
        let skel = open_skel.load().unwrap();

        add_static_nat6_mapping(
            &skel.maps.nat6_static_map,
            vec![StaticNatMappingV6Item { port: 80, lan_ip: lan_host(), l4_protocol: 6 }],
        );

        add_ct6_entry(
            &skel.maps.nat6_timer_map,
            6,
            LAN_CLIENT_SUFFIX,
            80,
            LAN_ID_BYTE,
            LAN_CLIENT_PREFIX,
            remote(),
            9999,
            true,
        );

        let pkt = build_ipv6_tcp(remote(), wan_npt_addr(), 9999, 80);
        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        let mut ctx_out = TestSkb::default();
        let mut packet_out = vec![0u8; pkt.len()];
        let input = ProgramInput {
            data_in: Some(&pkt),
            context_in: Some(ctx.as_mut_bytes()),
            context_out: Some(ctx_out.as_mut_bytes()),
            data_out: Some(&mut packet_out),
            ..Default::default()
        };

        let result = skel.progs.tc_nat_wan_ingress_v6.test_run(input).expect("test_run failed");
        assert_eq!(result.return_value as i32, 0, "ingress should return TC_ACT_OK(0)");
        let mark = ctx_out.mark;
        assert_eq!(
            mark & INGRESS_CACHE_MASK,
            INGRESS_STATIC_MARK,
            "static CT hit with prefix replace must set INGRESS_STATIC_MARK",
        );

        let pkt_out = PacketHeaders::from_ethernet_slice(&packet_out).expect("parse output");
        if let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = pkt_out.net {
            let dst: Ipv6Addr = ipv6.destination.into();
            assert_eq!(&dst.octets()[..8], &LAN_CLIENT_PREFIX, "dst prefix should be rewritten");
            assert_eq!(&dst.octets()[8..], &LAN_CLIENT_SUFFIX, "dst suffix should be preserved");
        } else {
            panic!("expected IPv6 header in output");
        }
        if let Some(etherparse::TransportHeader::Tcp(tcp)) = pkt_out.transport {
            assert_eq!(tcp.destination_port, 80, "dst_port should be unchanged");
        } else {
            panic!("expected TCP transport header in output");
        }
    }

    #[test]
    fn tcp_egress_lan_host_v3() {
        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-static-v3-lan");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
            rodata.wan_ro_npt_mask = crate::stages::nat6::compute_npt_mask(60);
        }
        let skel = open_skel.load().unwrap();

        add_static_nat6_mapping(
            &skel.maps.nat6_static_map,
            vec![StaticNatMappingV6Item { port: 80, lan_ip: lan_host(), l4_protocol: 6 }],
        );

        add_ct6_entry(
            &skel.maps.nat6_timer_map,
            6,
            LAN_CLIENT_SUFFIX,
            80,
            LAN_ID_BYTE,
            LAN_CLIENT_PREFIX,
            remote(),
            9999,
            true,
        );

        let pkt = build_ipv6_tcp(lan_host(), remote(), 80, 9999);
        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        let mut packet_out = vec![0u8; pkt.len()];
        let input = ProgramInput {
            data_in: Some(&pkt),
            context_in: Some(ctx.as_mut_bytes()),
            data_out: Some(&mut packet_out),
            ..Default::default()
        };

        let result = skel.progs.tc_nat_wan_egress_v6.test_run(input).expect("test_run failed");
        assert_eq!(result.return_value as i32, -1, "egress should return TC_ACT_UNSPEC(-1)");

        let pkt_out = PacketHeaders::from_ethernet_slice(&packet_out).expect("parse output");
        if let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = pkt_out.net {
            let src: Ipv6Addr = ipv6.source.into();
            assert_eq!(&src.octets()[..8], &WAN_NPT_PREFIX, "src prefix should be NPT-translated");
            assert_eq!(&src.octets()[8..], &LAN_CLIENT_SUFFIX, "src suffix should be preserved");
        } else {
            panic!("expected IPv6 header in output");
        }
        if let Some(etherparse::TransportHeader::Tcp(tcp)) = pkt_out.transport {
            assert_eq!(tcp.source_port, 80, "src_port should be unchanged");
        } else {
            panic!("expected TCP transport header in output");
        }
    }

    #[test]
    fn tcp_ingress_local_router_v3() {
        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-static-v3-local");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
            rodata.wan_ro_npt_mask = crate::stages::nat6::compute_npt_mask(60);
        }
        let skel = open_skel.load().unwrap();

        add_static_nat6_mapping(
            &skel.maps.nat6_static_map,
            vec![StaticNatMappingV6Item { port: 80, lan_ip: local_target(), l4_protocol: 6 }],
        );

        add_ct6_entry(
            &skel.maps.nat6_timer_map,
            6,
            LOCAL_CLIENT_SUFFIX,
            80,
            LOCAL_ID_BYTE,
            LOCAL_CLIENT_PREFIX,
            remote(),
            9999,
            false,
        );

        let pkt = build_ipv6_tcp(remote(), local_wan_ip(), 9999, 80);
        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        let mut ctx_out = TestSkb::default();
        let mut packet_out = vec![0u8; pkt.len()];
        let input = ProgramInput {
            data_in: Some(&pkt),
            context_in: Some(ctx.as_mut_bytes()),
            context_out: Some(ctx_out.as_mut_bytes()),
            data_out: Some(&mut packet_out),
            ..Default::default()
        };

        let result = skel.progs.tc_nat_wan_ingress_v6.test_run(input).expect("test_run failed");
        assert_eq!(result.return_value as i32, 0, "ingress should return TC_ACT_OK(0)");
        let mark = ctx_out.mark;
        assert_eq!(
            mark & INGRESS_CACHE_MASK,
            INGRESS_STATIC_MARK,
            "static pass CT hit must set INGRESS_STATIC_MARK",
        );

        let pkt_out = PacketHeaders::from_ethernet_slice(&packet_out).expect("parse output");
        if let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = pkt_out.net {
            let dst: Ipv6Addr = ipv6.destination.into();
            assert_eq!(dst, local_wan_ip(), "dst should stay on local router address");
        } else {
            panic!("expected IPv6 header in output");
        }
        if let Some(etherparse::TransportHeader::Tcp(tcp)) = pkt_out.transport {
            assert_eq!(tcp.destination_port, 80, "dst_port should be unchanged");
        } else {
            panic!("expected TCP transport header in output");
        }
    }

    #[test]
    fn tcp_egress_local_router_v3() {
        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-static-v3-local");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
            rodata.wan_ro_npt_mask = crate::stages::nat6::compute_npt_mask(60);
        }

        let skel = open_skel.load().unwrap();

        add_static_nat6_mapping(
            &skel.maps.nat6_static_map,
            vec![StaticNatMappingV6Item { port: 80, lan_ip: local_target(), l4_protocol: 6 }],
        );

        add_ct6_entry(
            &skel.maps.nat6_timer_map,
            6,
            LOCAL_CLIENT_SUFFIX,
            80,
            LOCAL_ID_BYTE,
            LOCAL_CLIENT_PREFIX,
            remote(),
            9999,
            false,
        );

        let pkt = build_ipv6_tcp(local_wan_ip(), remote(), 80, 9999);
        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        let mut packet_out = vec![0u8; pkt.len()];
        let input = ProgramInput {
            data_in: Some(&pkt),
            context_in: Some(ctx.as_mut_bytes()),
            data_out: Some(&mut packet_out),
            ..Default::default()
        };

        let result = skel.progs.tc_nat_wan_egress_v6.test_run(input).expect("test_run failed");
        assert_eq!(result.return_value as i32, -1, "egress should return TC_ACT_UNSPEC(-1)");

        let pkt_out = PacketHeaders::from_ethernet_slice(&packet_out).expect("parse output");
        if let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = pkt_out.net {
            let src: Ipv6Addr = ipv6.source.into();
            assert_eq!(src, local_wan_ip(), "src should stay on local router address");
        } else {
            panic!("expected IPv6 header in output");
        }
        if let Some(etherparse::TransportHeader::Tcp(tcp)) = pkt_out.transport {
            assert_eq!(tcp.source_port, 80, "src_port should be unchanged");
        } else {
            panic!("expected TCP transport header in output");
        }
    }

    #[test]
    fn udp_ingress_local_router_v3() {
        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-static-v3-local");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
            rodata.wan_ro_npt_mask = crate::stages::nat6::compute_npt_mask(60);
        }
        let skel = open_skel.load().unwrap();

        add_static_nat6_mapping(
            &skel.maps.nat6_static_map,
            vec![StaticNatMappingV6Item { port: 53, lan_ip: local_target(), l4_protocol: 17 }],
        );

        add_ct6_entry(
            &skel.maps.nat6_timer_map,
            17,
            LOCAL_CLIENT_SUFFIX,
            53,
            LOCAL_ID_BYTE,
            LOCAL_CLIENT_PREFIX,
            remote(),
            12345,
            false,
        );

        let pkt = build_ipv6_udp(remote(), local_wan_ip(), 12345, 53);
        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        let mut packet_out = vec![0u8; pkt.len()];
        let input = ProgramInput {
            data_in: Some(&pkt),
            context_in: Some(ctx.as_mut_bytes()),
            data_out: Some(&mut packet_out),
            ..Default::default()
        };

        let result = skel.progs.tc_nat_wan_ingress_v6.test_run(input).expect("test_run failed");
        assert_eq!(result.return_value as i32, 0, "ingress should return TC_ACT_OK(0)");

        let pkt_out = PacketHeaders::from_ethernet_slice(&packet_out).expect("parse output");
        if let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = pkt_out.net {
            let dst: Ipv6Addr = ipv6.destination.into();
            assert_eq!(dst, local_wan_ip(), "dst should stay on local router address");
        } else {
            panic!("expected IPv6 header in output");
        }
        if let Some(etherparse::TransportHeader::Udp(udp)) = pkt_out.transport {
            assert_eq!(udp.destination_port, 53, "dst_port should be unchanged");
        } else {
            panic!("expected UDP transport header in output");
        }
    }

    #[test]
    fn udp_egress_local_router_v3() {
        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-static-v3-local");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
            rodata.wan_ro_npt_mask = crate::stages::nat6::compute_npt_mask(60);
        }
        let skel = open_skel.load().unwrap();

        add_static_nat6_mapping(
            &skel.maps.nat6_static_map,
            vec![StaticNatMappingV6Item { port: 53, lan_ip: local_target(), l4_protocol: 17 }],
        );

        add_ct6_entry(
            &skel.maps.nat6_timer_map,
            17,
            LOCAL_CLIENT_SUFFIX,
            53,
            LOCAL_ID_BYTE,
            LOCAL_CLIENT_PREFIX,
            remote(),
            12345,
            false,
        );

        let pkt = build_ipv6_udp(local_wan_ip(), remote(), 53, 12345);
        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        let mut packet_out = vec![0u8; pkt.len()];
        let input = ProgramInput {
            data_in: Some(&pkt),
            context_in: Some(ctx.as_mut_bytes()),
            data_out: Some(&mut packet_out),
            ..Default::default()
        };

        let result = skel.progs.tc_nat_wan_egress_v6.test_run(input).expect("test_run failed");
        assert_eq!(result.return_value as i32, -1, "egress should return TC_ACT_UNSPEC(-1)");

        let pkt_out = PacketHeaders::from_ethernet_slice(&packet_out).expect("parse output");
        if let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = pkt_out.net {
            let src: Ipv6Addr = ipv6.source.into();
            assert_eq!(src, local_wan_ip(), "src should stay on local router address");
        } else {
            panic!("expected IPv6 header in output");
        }
        if let Some(etherparse::TransportHeader::Udp(udp)) = pkt_out.transport {
            assert_eq!(udp.source_port, 53, "src_port should be unchanged");
        } else {
            panic!("expected UDP transport header in output");
        }
    }

    #[test]
    fn tcp_ingress_does_not_fallback_to_zero_suffix() {
        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-static-v3-local");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
            rodata.wan_ro_npt_mask = crate::stages::nat6::compute_npt_mask(60);
        }
        let skel = open_skel.load().unwrap();

        add_static_nat6_mapping(
            &skel.maps.nat6_static_map,
            vec![StaticNatMappingV6Item {
                port: 80,
                lan_ip: Ipv6Addr::UNSPECIFIED,
                l4_protocol: 6,
            }],
        );

        let pkt = build_ipv6_tcp(remote(), wan_npt_addr(), 9999, 80);
        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        let mut packet_out = vec![0u8; pkt.len()];
        let input = ProgramInput {
            data_in: Some(&pkt),
            context_in: Some(ctx.as_mut_bytes()),
            data_out: Some(&mut packet_out),
            ..Default::default()
        };

        let result = skel.progs.tc_nat_wan_ingress_v6.test_run(input).expect("test_run failed");
        assert_eq!(
            result.return_value as i32, TC_ACT_SHOT,
            "ingress with no matching mapping should return TC_ACT_SHOT(2)",
        );
    }

    #[test]
    fn tcp_ingress_port_zero_wildcard() {
        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-port-zero-wildcard");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
            rodata.wan_ro_npt_mask = crate::stages::nat6::compute_npt_mask(60);
        }
        let skel = open_skel.load().unwrap();

        add_static_nat6_mapping(
            &skel.maps.nat6_static_map,
            vec![StaticNatMappingV6Item { port: 0, lan_ip: lan_host(), l4_protocol: 6 }],
        );

        let pkt = build_ipv6_tcp(remote(), wan_npt_addr(), 9999, 443);
        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        let mut packet_out = vec![0u8; pkt.len()];
        let input = ProgramInput {
            data_in: Some(&pkt),
            context_in: Some(ctx.as_mut_bytes()),
            data_out: Some(&mut packet_out),
            ..Default::default()
        };

        let result = skel.progs.tc_nat_wan_ingress_v6.test_run(input).expect("test_run failed");
        assert_eq!(result.return_value as i32, 0, "ingress should return TC_ACT_OK(0)");

        let pkt_out = PacketHeaders::from_ethernet_slice(&packet_out).expect("parse output");
        if let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = pkt_out.net {
            let dst: Ipv6Addr = ipv6.destination.into();
            assert_eq!(&dst.octets()[..8], &LAN_CLIENT_PREFIX, "dst prefix should be rewritten");
            assert_eq!(&dst.octets()[8..], &LAN_CLIENT_SUFFIX, "dst suffix should be preserved");
        } else {
            panic!("expected IPv6 header in output");
        }
        if let Some(etherparse::TransportHeader::Tcp(tcp)) = pkt_out.transport {
            assert_eq!(tcp.destination_port, 443, "dst_port should be unchanged");
        } else {
            panic!("expected TCP transport header in output");
        }
    }

    #[test]
    fn tcp_egress_port_zero_wildcard() {
        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-port-zero-wildcard");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
            rodata.wan_ro_npt_mask = crate::stages::nat6::compute_npt_mask(60);
        }
        let skel = open_skel.load().unwrap();

        add_static_nat6_mapping(
            &skel.maps.nat6_static_map,
            vec![StaticNatMappingV6Item { port: 0, lan_ip: lan_host(), l4_protocol: 6 }],
        );

        let pkt = build_ipv6_tcp(lan_host(), remote(), 443, 9999);
        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        let mut packet_out = vec![0u8; pkt.len()];
        let input = ProgramInput {
            data_in: Some(&pkt),
            context_in: Some(ctx.as_mut_bytes()),
            data_out: Some(&mut packet_out),
            ..Default::default()
        };

        let result = skel.progs.tc_nat_wan_egress_v6.test_run(input).expect("test_run failed");
        assert_eq!(result.return_value as i32, -1, "egress should return TC_ACT_UNSPEC(-1)");

        let pkt_out = PacketHeaders::from_ethernet_slice(&packet_out).expect("parse output");
        if let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = pkt_out.net {
            let src: Ipv6Addr = ipv6.source.into();
            assert_eq!(&src.octets()[..8], &WAN_NPT_PREFIX, "src prefix should be NPT-translated");
            assert_eq!(&src.octets()[8..], &LAN_CLIENT_SUFFIX, "src suffix should be preserved");
        } else {
            panic!("expected IPv6 header in output");
        }
        if let Some(etherparse::TransportHeader::Tcp(tcp)) = pkt_out.transport {
            assert_eq!(tcp.source_port, 443, "src_port should be unchanged");
        } else {
            panic!("expected TCP transport header in output");
        }
    }

    #[test]
    fn tcp_ingress_specific_port_priority() {
        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-port-zero-wildcard-priority");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
            rodata.wan_ro_npt_mask = crate::stages::nat6::compute_npt_mask(60);
        }

        let skel = open_skel.load().unwrap();

        add_static_nat6_mapping(
            &skel.maps.nat6_static_map,
            vec![
                StaticNatMappingV6Item { port: 80, lan_ip: lan_host(), l4_protocol: 6 },
                StaticNatMappingV6Item { port: 0, lan_ip: lan_host(), l4_protocol: 6 },
            ],
        );

        // Send packet with dst_port=80 — should match the specific port=80 entry,
        // so the NPTv6 dst rewrite uses lan_host prefix (not the port=0 entry's lan_port value).
        let pkt = build_ipv6_tcp(remote(), wan_npt_addr(), 9999, 80);
        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        let mut ctx_out = TestSkb::default();
        let mut packet_out = vec![0u8; pkt.len()];
        let input = ProgramInput {
            data_in: Some(&pkt),
            context_in: Some(ctx.as_mut_bytes()),
            context_out: Some(ctx_out.as_mut_bytes()),
            data_out: Some(&mut packet_out),
            ..Default::default()
        };

        let result = skel.progs.tc_nat_wan_ingress_v6.test_run(input).expect("test_run failed");
        assert_eq!(result.return_value as i32, 0, "ingress should return TC_ACT_OK(0)");
        let mark = ctx_out.mark;
        assert_eq!(
            mark & INGRESS_CACHE_MASK,
            INGRESS_STATIC_MARK,
            "static CT hit with prefix replace must set INGRESS_STATIC_MARK",
        );

        let pkt_out = PacketHeaders::from_ethernet_slice(&packet_out).expect("parse output");
        if let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = pkt_out.net {
            let dst: Ipv6Addr = ipv6.destination.into();
            assert_eq!(
                &dst.octets()[..8],
                &LAN_CLIENT_PREFIX,
                "dst should be rewritten to specific port entry's LAN prefix",
            );
            assert_eq!(&dst.octets()[8..], &LAN_CLIENT_SUFFIX, "dst suffix should be preserved");
        } else {
            panic!("expected IPv6 header in output");
        }
        if let Some(etherparse::TransportHeader::Tcp(tcp)) = pkt_out.transport {
            assert_eq!(tcp.destination_port, 80, "dst_port should be unchanged");
        } else {
            panic!("expected TCP transport header in output");
        }
    }

    #[test]
    fn tcp_ingress_static_ct_reuse() {
        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-static-reuse");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
            rodata.wan_ro_npt_mask = crate::stages::nat6::compute_npt_mask(60);
        }
        let skel = open_skel.load().unwrap();

        add_static_nat6_mapping(
            &skel.maps.nat6_static_map,
            vec![StaticNatMappingV6Item { port: 80, lan_ip: lan_host(), l4_protocol: 6 }],
        );

        let mut outgoing = build_ipv6_tcp(lan_host(), remote(), 80, 9999);
        outgoing[67] |= 0x02;
        let mut outgoing_ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        let mut outgoing_out = vec![0u8; outgoing.len()];
        let outgoing_result = skel
            .progs
            .tc_nat_wan_egress_v6
            .test_run(ProgramInput {
                data_in: Some(&outgoing),
                context_in: Some(outgoing_ctx.as_mut_bytes()),
                data_out: Some(&mut outgoing_out),
                ..Default::default()
            })
            .expect("egress test_run failed");
        assert_eq!(outgoing_result.return_value as i32, -1);

        let pkt = build_ipv6_tcp(remote2(), wan_npt_addr(), 7777, 80);
        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        let mut ctx_out = TestSkb::default();
        let mut packet_out = vec![0u8; pkt.len()];
        let input = ProgramInput {
            data_in: Some(&pkt),
            context_in: Some(ctx.as_mut_bytes()),
            context_out: Some(ctx_out.as_mut_bytes()),
            data_out: Some(&mut packet_out),
            ..Default::default()
        };

        let result = skel.progs.tc_nat_wan_ingress_v6.test_run(input).expect("test_run failed");
        assert_eq!(result.return_value as i32, 0, "ingress should return TC_ACT_OK(0)");
        let mark = ctx_out.mark;
        assert_eq!(
            mark & INGRESS_CACHE_MASK,
            INGRESS_STATIC_MARK,
            "static replace ingress must set INGRESS_STATIC_MARK",
        );

        let pkt_out = PacketHeaders::from_ethernet_slice(&packet_out).expect("parse output");
        if let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = pkt_out.net {
            let dst: Ipv6Addr = ipv6.destination.into();
            assert_eq!(&dst.octets()[..8], &LAN_CLIENT_PREFIX, "dst prefix should be rewritten");
            assert_eq!(&dst.octets()[8..], &LAN_CLIENT_SUFFIX, "dst suffix should be preserved");
        } else {
            panic!("expected IPv6 header in output");
        }
    }

    #[test]
    fn tcp_ingress_dynamic_ct_does_not_set_static_mark() {
        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-dynamic-no-static-mark");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
            rodata.wan_ro_npt_mask = crate::stages::nat6::compute_npt_mask(60);
        }
        let skel = open_skel.load().unwrap();

        let key = Nat6TimerKey {
            local: Nat6MappingKey {
                client_suffix: LAN_CLIENT_SUFFIX,
                client_port: 12345u16.to_be(),
                id_byte: LAN_ID_BYTE,
                l4_protocol: 6,
            },
            remote_addr: remote().octets(),
            remote_port: 443u16.to_be(),
            _pad: 0,
        };
        let value = Nat6TimerValue {
            tcp_flags: super::super::TCP_BOTH_SYN,
            is_static: 0,
            need_prefix_replace: 1,
            client_prefix: LAN_CLIENT_PREFIX,
            ..Default::default()
        };
        skel.maps
            .nat6_timer_map
            .update(key.as_bytes(), value.as_bytes(), MapFlags::ANY)
            .expect("failed to insert dynamic v6 CT entry");

        let pkt = build_ipv6_tcp(remote(), wan_npt_addr(), 443, 12345);
        let initial_mark = 0x0000_0500;
        let mut ctx = TestSkb {
            ifindex: IFINDEX,
            mark: initial_mark,
            ..Default::default()
        };
        let mut ctx_out = TestSkb::default();
        let mut packet_out = vec![0u8; pkt.len()];
        let input = ProgramInput {
            data_in: Some(&pkt),
            context_in: Some(ctx.as_mut_bytes()),
            context_out: Some(ctx_out.as_mut_bytes()),
            data_out: Some(&mut packet_out),
            ..Default::default()
        };

        let result = skel.progs.tc_nat_wan_ingress_v6.test_run(input).expect("test_run failed");
        assert_eq!(result.return_value as i32, 0, "ingress should return TC_ACT_OK(0)");
        let mark = ctx_out.mark;
        assert_eq!(
            mark & INGRESS_CACHE_MASK,
            0,
            "dynamic CT ingress must not set INGRESS_STATIC_MARK",
        );
        assert_eq!(mark, initial_mark, "dynamic CT ingress must preserve skb->mark");

        let pkt_out = PacketHeaders::from_ethernet_slice(&packet_out).expect("parse output");
        if let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = pkt_out.net {
            let dst: Ipv6Addr = ipv6.destination.into();
            assert_eq!(&dst.octets()[..8], &LAN_CLIENT_PREFIX, "dst prefix should be rewritten");
            assert_eq!(&dst.octets()[8..], &LAN_CLIENT_SUFFIX, "dst suffix should be preserved");
        } else {
            panic!("expected IPv6 header in output");
        }
    }

    #[test]
    fn static_nat6_blocks_cross_subnet_nibble_collision_ct_hijack_and_squatting() {
        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-static-prefix-isolation");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
            rodata.wan_ro_npt_mask = crate::stages::nat6::compute_npt_mask(60);
        }
        let skel = open_skel.load().unwrap();

        // Static mapping for legitimate host fd00:1234:5678:abc5::100 (low nibble 0x5).
        add_static_nat6_mapping(
            &skel.maps.nat6_static_map,
            vec![StaticNatMappingV6Item { port: 80, lan_ip: lan_host(), l4_protocol: 17 }],
        );

        // Attacker on another VLAN with colliding low nibble 0x5 and identical IID ::100.
        let colliding_attacker = Ipv6Addr::from_str("fd00:dead:beef:1115::100").unwrap();
        // Benign host on another VLAN with non-colliding low nibble 0x2 and same IID ::100.
        let benign_other_vlan = Ipv6Addr::from_str("fd00:dead:beef:1112::100").unwrap();
        let benign_wan_npt = Ipv6Addr::from_str("2409:8888:6666:4f22::100").unwrap();

        // 1) Pre-CT squatting: attacker sends before legitimate host has any CT -> must DROP.
        let squat_pkt = build_ipv6_udp(colliding_attacker, remote(), 80, 9999);
        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        let mut out = vec![0u8; squat_pkt.len()];
        let r = skel
            .progs
            .tc_nat_wan_egress_v6
            .test_run(ProgramInput {
                data_in: Some(&squat_pkt),
                context_in: Some(ctx.as_mut_bytes()),
                data_out: Some(&mut out),
                ..Default::default()
            })
            .expect("squat egress test_run failed");
        assert_eq!(
            r.return_value as i32, TC_ACT_SHOT,
            "colliding cross-subnet host must not squat static NAT6 slot"
        );

        // 2) Legitimate ingress to 2409:8888:6666:4f25::100:80 creates static CT for lan_host.
        let legit_in = build_ipv6_udp(remote(), wan_npt_addr(), 9999, 80);
        let mut out_in = vec![0u8; legit_in.len()];
        let r = skel
            .progs
            .tc_nat_wan_ingress_v6
            .test_run(ProgramInput {
                data_in: Some(&legit_in),
                context_in: Some(ctx.as_mut_bytes()),
                data_out: Some(&mut out_in),
                ..Default::default()
            })
            .expect("legit ingress failed");
        assert_eq!(r.return_value as i32, 0);
        let parsed = PacketHeaders::from_ethernet_slice(&out_in).unwrap();
        let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = parsed.net else {
            panic!("expected IPv6");
        };
        assert_eq!(Ipv6Addr::from(ipv6.destination), lan_host());

        // 3) Post-CT hijack attempt: attacker sends egress with same (suffix, port, id_byte=0x5).
        // Must DROP and MUST NOT overwrite static CT's client_prefix.
        let mut out2 = vec![0u8; squat_pkt.len()];
        let r = skel
            .progs
            .tc_nat_wan_egress_v6
            .test_run(ProgramInput {
                data_in: Some(&squat_pkt),
                context_in: Some(ctx.as_mut_bytes()),
                data_out: Some(&mut out2),
                ..Default::default()
            })
            .expect("hijack egress failed");
        assert_eq!(
            r.return_value as i32, TC_ACT_SHOT,
            "colliding cross-subnet host must be dropped when static CT exists"
        );

        // Verify subsequent WAN ingress still delivers to legitimate lan_host (not attacker!).
        let mut out_in2 = vec![0u8; legit_in.len()];
        let r = skel
            .progs
            .tc_nat_wan_ingress_v6
            .test_run(ProgramInput {
                data_in: Some(&legit_in),
                context_in: Some(ctx.as_mut_bytes()),
                data_out: Some(&mut out_in2),
                ..Default::default()
            })
            .expect("post-hijack ingress failed");
        assert_eq!(r.return_value as i32, 0);
        let parsed = PacketHeaders::from_ethernet_slice(&out_in2).unwrap();
        let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = parsed.net else {
            panic!("expected IPv6");
        };
        assert_eq!(
            Ipv6Addr::from(ipv6.destination),
            lan_host(),
            "static CT client_prefix must remain immutable"
        );

        // 4) Ingress prefix mismatch (wrong subnet nibble 4f20 or wrong WAN prefix 2409:9999) drops.
        for bad_dst in [
            Ipv6Addr::from_str("2409:8888:6666:4f20::100").unwrap(),
            Ipv6Addr::from_str("2409:9999:0000:0005::100").unwrap(),
        ] {
            let bad_in = build_ipv6_udp(remote(), bad_dst, 9999, 80);
            let mut bad_out = vec![0u8; bad_in.len()];
            let r = skel
                .progs
                .tc_nat_wan_ingress_v6
                .test_run(ProgramInput {
                    data_in: Some(&bad_in),
                    context_in: Some(ctx.as_mut_bytes()),
                    data_out: Some(&mut bad_out),
                    ..Default::default()
                })
                .expect("bad ingress test_run failed");
            assert_eq!(
                r.return_value as i32, TC_ACT_SHOT,
                "ingress dst {bad_dst} with wrong prefix must be dropped"
            );
        }

        // 5) Non-colliding VLAN host (nibble 0x2) still works via dynamic NAT6 without interference.
        let benign_eg = build_ipv6_udp(benign_other_vlan, remote(), 80, 9999);
        let mut benign_out = vec![0u8; benign_eg.len()];
        let r = skel
            .progs
            .tc_nat_wan_egress_v6
            .test_run(ProgramInput {
                data_in: Some(&benign_eg),
                context_in: Some(ctx.as_mut_bytes()),
                data_out: Some(&mut benign_out),
                ..Default::default()
            })
            .expect("benign egress failed");
        assert_eq!(r.return_value as i32, -1);
        let parsed = PacketHeaders::from_ethernet_slice(&benign_out).unwrap();
        let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = parsed.net else {
            panic!("expected IPv6");
        };
        assert_eq!(Ipv6Addr::from(ipv6.source), benign_wan_npt);
    }

    #[test]
    fn static_nat6_zero_prefix_blocks_cross_id_byte_squatting_and_slash48_ct_collision() {
        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-zero-prefix-anti-squat");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        let pd_base = Ipv6Addr::from_str("2409:8888:6666:4f20::").unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(pd_base));
            rodata.wan_ro_npt_mask = crate::stages::nat6::compute_npt_mask(60);
        }
        let skel = open_skel.load().unwrap();

        add_static_nat6_mapping(
            &skel.maps.nat6_static_map,
            vec![StaticNatMappingV6Item { port: 53, lan_ip: local_target(), l4_protocol: 17 }],
        );

        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };
        for attacker in [
            Ipv6Addr::from_str("fd00:dead:beef:1110::cafe").unwrap(),
            Ipv6Addr::from_str("fd00:dead:beef:1111::cafe").unwrap(),
        ] {
            let pkt = build_ipv6_udp(attacker, remote(), 53, 9999);
            let mut out = vec![0u8; pkt.len()];
            let r = skel
                .progs
                .tc_nat_wan_egress_v6
                .test_run(ProgramInput {
                    data_in: Some(&pkt),
                    context_in: Some(ctx.as_mut_bytes()),
                    data_out: Some(&mut out),
                    ..Default::default()
                })
                .expect("zero-prefix squat egress failed");
            assert_eq!(
                r.return_value as i32, TC_ACT_SHOT,
                "ULA attacker {attacker} must not squat zero-prefix static NAT6 slot"
            );
        }

        // Legitimate PD GUA host 2409:8888:6666:4f21::cafe still passes ingress & egress.
        let pd_gua = Ipv6Addr::from_str("2409:8888:6666:4f21::cafe").unwrap();
        let in_pkt = build_ipv6_udp(remote(), pd_gua, 9999, 53);
        let mut in_out = vec![0u8; in_pkt.len()];
        let r = skel
            .progs
            .tc_nat_wan_ingress_v6
            .test_run(ProgramInput {
                data_in: Some(&in_pkt),
                context_in: Some(ctx.as_mut_bytes()),
                data_out: Some(&mut in_out),
                ..Default::default()
            })
            .expect("pd gua ingress failed");
        assert_eq!(r.return_value as i32, 0);

        // /48 WAN prefix: two pass-through GUAs differing in byte 6 (0x01 vs 0x02)
        // but sharing byte 7 (0x05) share nat6_timer_key.id_byte. Ingress for 0205
        // must NOT hit 0105's CT.
        let mut b48 = TcNat6SkelBuilder::default();
        let pin48 = crate::tests::isolated_pin_root("nat-v6-slash48-ct-isolation");
        b48.object_builder_mut().pin_root_path(&pin48).unwrap();
        let mut oo48 = MaybeUninit::uninit();
        let mut os48 = b48.open(&mut oo48).unwrap();
        let wan48 = Ipv6Addr::from_str("2409:8888:6666::").unwrap();
        {
            let rodata = os48.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan48));
            rodata.wan_ro_npt_mask = crate::stages::nat6::compute_npt_mask(48);
        }
        let skel48 = os48.load().unwrap();

        let host_0105 = Ipv6Addr::from_str("2409:8888:6666:0105::cafe").unwrap();
        let host_0205 = Ipv6Addr::from_str("2409:8888:6666:0205::cafe").unwrap();
        add_ct6_entry(
            &skel48.maps.nat6_timer_map,
            17,
            LOCAL_CLIENT_SUFFIX,
            53,
            0x05,
            host_0105.octets()[..8].try_into().unwrap(),
            remote(),
            9999,
            false,
        );

        let pkt_0205 = build_ipv6_udp(remote(), host_0205, 9999, 53);
        let mut out_0205 = vec![0u8; pkt_0205.len()];
        let r = skel48
            .progs
            .tc_nat_wan_ingress_v6
            .test_run(ProgramInput {
                data_in: Some(&pkt_0205),
                context_in: Some(ctx.as_mut_bytes()),
                data_out: Some(&mut out_0205),
                ..Default::default()
            })
            .expect("slash48 mismatch ingress failed");
        assert_eq!(
            r.return_value as i32, TC_ACT_SHOT,
            "/48 ingress to 0205::cafe must not hit 0105::cafe pass-through CT"
        );
    }

    #[test]
    fn static_nat6_all_port_zero_rule_passes_bidirectional_and_blocks_nibble_collision() {
        let mut builder = TcNat6SkelBuilder::default();
        let pin_root = crate::tests::isolated_pin_root("nat-v6-tc-static-port-zero");
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        {
            let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
            rodata.wan_ro_prefix6.b = crate::stages::nat6::wan_ro_prefix6(Some(wan_ip()));
            rodata.wan_ro_npt_mask = crate::stages::nat6::compute_npt_mask(60);
        }
        let skel = open_skel.load().unwrap();

        add_static_nat6_mapping(
            &skel.maps.nat6_static_map,
            vec![StaticNatMappingV6Item { port: 0, lan_ip: lan_host(), l4_protocol: 17 }],
        );

        let colliding_attacker = Ipv6Addr::from_str("fd00:dead:beef:1115::100").unwrap();
        let benign_other_vlan = Ipv6Addr::from_str("fd00:dead:beef:1112::100").unwrap();
        let benign_wan_npt = Ipv6Addr::from_str("2409:8888:6666:4f22::100").unwrap();
        let mut ctx = TestSkb { ifindex: IFINDEX, ..Default::default() };

        // 1) Colliding cross-subnet host cannot squat port==0 static rule.
        let squat = build_ipv6_udp(colliding_attacker, remote(), 51820, 9999);
        let mut out = vec![0u8; squat.len()];
        let r = skel
            .progs
            .tc_nat_wan_egress_v6
            .test_run(ProgramInput {
                data_in: Some(&squat),
                context_in: Some(ctx.as_mut_bytes()),
                data_out: Some(&mut out),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(r.return_value as i32, TC_ACT_SHOT);

        // 2) Legitimate host bidirectional traffic on arbitrary ports passes.
        for port in [51820u16, 8443u16] {
            let in_pkt = build_ipv6_udp(remote(), wan_npt_addr(), 9999, port);
            let mut in_out = vec![0u8; in_pkt.len()];
            let ri = skel
                .progs
                .tc_nat_wan_ingress_v6
                .test_run(ProgramInput {
                    data_in: Some(&in_pkt),
                    context_in: Some(ctx.as_mut_bytes()),
                    data_out: Some(&mut in_out),
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(ri.return_value as i32, 0);
            let parsed = PacketHeaders::from_ethernet_slice(&in_out).unwrap();
            let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = parsed.net else {
                panic!("expected IPv6");
            };
            assert_eq!(Ipv6Addr::from(ipv6.destination), lan_host());

            let eg_pkt = build_ipv6_udp(lan_host(), remote(), port, 9999);
            let mut eg_out = vec![0u8; eg_pkt.len()];
            let re = skel
                .progs
                .tc_nat_wan_egress_v6
                .test_run(ProgramInput {
                    data_in: Some(&eg_pkt),
                    context_in: Some(ctx.as_mut_bytes()),
                    data_out: Some(&mut eg_out),
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(re.return_value as i32, -1);
            let parsed = PacketHeaders::from_ethernet_slice(&eg_out).unwrap();
            let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = parsed.net else {
                panic!("expected IPv6");
            };
            assert_eq!(Ipv6Addr::from(ipv6.source), wan_npt_addr());
        }

        // 3) Post-CT hijack blocked and non-colliding VLAN continues normally.
        let r = skel
            .progs
            .tc_nat_wan_egress_v6
            .test_run(ProgramInput {
                data_in: Some(&squat),
                context_in: Some(ctx.as_mut_bytes()),
                data_out: Some(&mut out),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(r.return_value as i32, TC_ACT_SHOT);

        let benign = build_ipv6_udp(benign_other_vlan, remote(), 51820, 9999);
        let mut benign_out = vec![0u8; benign.len()];
        let rb = skel
            .progs
            .tc_nat_wan_egress_v6
            .test_run(ProgramInput {
                data_in: Some(&benign),
                context_in: Some(ctx.as_mut_bytes()),
                data_out: Some(&mut benign_out),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(rb.return_value as i32, -1);
        let parsed = PacketHeaders::from_ethernet_slice(&benign_out).unwrap();
        let Some(etherparse::NetHeaders::Ipv6(ipv6, _)) = parsed.net else {
            panic!("expected IPv6");
        };
        assert_eq!(Ipv6Addr::from(ipv6.source), benign_wan_npt);
    }
}
