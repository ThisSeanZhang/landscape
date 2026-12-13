use std::mem::MaybeUninit;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;

use etherparse::{
    IcmpEchoHeader, Icmpv4Type, IpFragOffset, IpHeaders, IpNumber, Ipv4Extensions, Ipv4Header,
    NetHeaders, PacketBuilder, PacketHeaders, TransportHeader, icmpv4,
};
use landscape_common::domain::flow::mark::{FlowMark, FlowMarkAction, MarkType, SocketMark};
use libbpf_rs::{
    MapCore, MapFlags, ProgramInput, ProgramMut,
    skel::{OpenSkel, SkelBuilder as _},
};
use zerocopy::IntoBytes;

use crate::tests::TestSkb;
use crate::tests::helper::map::skip_route_mark;
use crate::tests::tc_nat4_v4_skel::{TcNat4V4Skel, TcNat4V4SkelBuilder};

const TC_ACT_OK: i32 = 0;
const TC_ACT_SHOT: i32 = 2;
const TC_ACT_UNSPEC: i32 = -1;

const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

const KIND_FREE: u8 = 0;
const KIND_DYNAMIC: u8 = 1;
const KIND_STATIC: u8 = 2;

const STATE_ACTIVE: u64 = 1;
const STATE_CLOSED: u64 = 2;
const STATE_SHIFT: u64 = 56;
const CT_ACTIVE: u64 = 20;

const WAN_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
const LAN_HOST: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 100);
const REMOTE_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const LAN_PORT: u16 = 12345;
const REMOTE_PORT: u16 = 53;
const TCP_REMOTE_PORT: u16 = 80;
const UDP_NAT_PORT: u16 = 40000;
const TCP_NAT_PORT: u16 = 40001;
const ICMP_INTERNAL_ID: u16 = 0x4321;
const ICMP_EXTERNAL_ID: u16 = 0x1234;

const NAPT_FROM_WAN_TCP_BASE: u32 = 65536;
const NAPT_FROM_WAN_ICMP_BASE: u32 = 131072;

const MAC_SRC: [u8; 6] = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
const MAC_DST: [u8; 6] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];

fn with_skel<R>(
    udp_ports: &[u16],
    tcp_ports: &[u16],
    icmp_ids: &[u16],
    f: impl FnOnce(&TcNat4V4Skel<'_>) -> R,
) -> R {
    with_skel_opts(false, udp_ports, tcp_ports, icmp_ids, f)
}

fn with_skel_opts<R>(
    dpi_enabled: bool,
    udp_ports: &[u16],
    tcp_ports: &[u16],
    icmp_ids: &[u16],
    f: impl FnOnce(&TcNat4V4Skel<'_>) -> R,
) -> R {
    let builder = TcNat4V4SkelBuilder::default();
    let mut open_object = MaybeUninit::uninit();
    let mut open = builder.open(&mut open_object).unwrap();
    {
        let rodata = open.maps.rodata_data.as_deref_mut().unwrap();
        rodata.current_l3_offset = 14;
        rodata.land_nat_external_addr = u32::from_ne_bytes(WAN_IP.octets());
        rodata.land_nat_udp_range_start = 32768;
        rodata.land_nat_udp_range_end = 65535;
        rodata.land_nat_tcp_range_start = 32768;
        rodata.land_nat_tcp_range_end = 65535;
        rodata.dpi_enabled = dpi_enabled;
    }
    // Keep test memory small; the production ringbuf is pinned and larger.
    open.maps.dpi_sample_events.set_max_entries(1 << 16).unwrap();
    let skel = open.load().unwrap();

    for &port in udp_ports {
        queue_push(&skel.maps.napt_udp_ports, port, 0);
    }
    for &port in tcp_ports {
        queue_push(&skel.maps.napt_tcp_ports, port, 0);
    }
    for &id in icmp_ids {
        queue_push(&skel.maps.napt_icmp_ids, id, 0);
    }

    f(&skel)
}

fn queue_push(map: &impl MapCore, port: u16, generation: u32) {
    let mut value = [0u8; 8];
    value[0..2].copy_from_slice(&port.to_be_bytes());
    value[4..8].copy_from_slice(&generation.to_ne_bytes());
    let ret = unsafe {
        libbpf_sys::bpf_map_update_elem(
            map.as_fd().as_raw_fd(),
            std::ptr::null(),
            value.as_ptr().cast(),
            0,
        )
    };
    assert_eq!(ret, 0, "queue push failed");
}

fn run(prog: &ProgramMut<'_>, pkt: &[u8]) -> (i32, Vec<u8>) {
    let mut out = vec![0u8; pkt.len()];
    let input = ProgramInput {
        data_in: Some(pkt),
        data_out: Some(&mut out),
        ..Default::default()
    };
    let ret = prog.test_run(input).expect("test_run failed").return_value as i32;
    (ret, out)
}

fn run_marked(prog: &ProgramMut<'_>, pkt: &[u8], mark: u32) -> (i32, Vec<u8>) {
    let mut out = vec![0u8; pkt.len()];
    let mut ctx = TestSkb { mark, ..Default::default() };
    let input = ProgramInput {
        data_in: Some(pkt),
        data_out: Some(&mut out),
        context_in: Some(ctx.as_mut_bytes()),
        ..Default::default()
    };
    let ret = prog.test_run(input).expect("test_run failed").return_value as i32;
    (ret, out)
}

fn udp_pkt(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(MAC_SRC, MAC_DST)
        .ipv4(src.octets(), dst.octets(), 64)
        .udp(sport, dport);
    let payload = [0u8; 8];
    let mut pkt = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut pkt, &payload).unwrap();
    pkt
}

fn tcp_pkt(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, syn: bool) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(MAC_SRC, MAC_DST)
        .ipv4(src.octets(), dst.octets(), 64)
        .tcp(sport, dport, 0x1234_5678, 4096);
    let builder = if syn { builder.syn() } else { builder.ack(1) };
    let payload = [0u8; 0];
    let mut pkt = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut pkt, &payload).unwrap();
    pkt
}

fn icmp_pkt(src: Ipv4Addr, dst: Ipv4Addr, id: u16, request: bool) -> Vec<u8> {
    let echo = IcmpEchoHeader { id, seq: 1 };
    let ty = if request { Icmpv4Type::EchoRequest(echo) } else { Icmpv4Type::EchoReply(echo) };
    let builder =
        PacketBuilder::ethernet2(MAC_SRC, MAC_DST).ipv4(src.octets(), dst.octets(), 64).icmpv4(ty);
    let payload = [0u8; 8];
    let mut pkt = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut pkt, &payload).unwrap();
    pkt
}

fn ipv4_frag_udp(first: bool, id: u16) -> Vec<u8> {
    let l4 = if first {
        let payload = [0x11_u8, 0x22, 0x33, 0x44];
        let mut bytes = Vec::with_capacity(8 + payload.len());
        bytes.extend_from_slice(&LAN_PORT.to_be_bytes());
        bytes.extend_from_slice(&REMOTE_PORT.to_be_bytes());
        bytes.extend_from_slice(&(8_u16 + payload.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&0_u16.to_be_bytes());
        bytes.extend_from_slice(&payload);
        bytes
    } else {
        vec![0xAB_u8; 32]
    };

    let mut ipv4 =
        Ipv4Header::new(0u16, 64, IpNumber::UDP, LAN_HOST.octets(), REMOTE_IP.octets()).unwrap();
    ipv4.identification = id;
    ipv4.more_fragments = true;
    ipv4.fragment_offset = IpFragOffset::try_new(if first { 0 } else { 1 }).unwrap();
    ipv4.set_payload_len(l4.len()).unwrap();
    ipv4.header_checksum = ipv4.calc_header_checksum();

    let builder = PacketBuilder::ethernet2(MAC_SRC, MAC_DST)
        .ip(IpHeaders::Ipv4(ipv4, Ipv4Extensions::default()));
    let mut pkt = Vec::with_capacity(builder.size(l4.len()));
    builder.write(&mut pkt, IpNumber::UDP, &l4).unwrap();
    pkt
}

fn icmp_error_wan(
    inner_src: Ipv4Addr,
    inner_dst: Ipv4Addr,
    inner_sport: u16,
    inner_dport: u16,
    outer_src: Ipv4Addr,
    outer_dst: Ipv4Addr,
) -> Vec<u8> {
    let inner = PacketBuilder::ipv4(inner_src.octets(), inner_dst.octets(), 64)
        .udp(inner_sport, inner_dport);
    let payload = [0u8; 8];
    let mut inner_bytes = Vec::with_capacity(inner.size(payload.len()));
    inner.write(&mut inner_bytes, &payload).unwrap();
    let quoted = &inner_bytes[..20 + 8];

    let outer = PacketBuilder::ethernet2(MAC_SRC, MAC_DST)
        .ipv4(outer_src.octets(), outer_dst.octets(), 64)
        .icmpv4(Icmpv4Type::TimeExceeded(icmpv4::TimeExceededCode::TtlExceededInTransit));
    let mut pkt = Vec::with_capacity(outer.size(quoted.len()));
    outer.write(&mut pkt, quoted).unwrap();
    pkt
}

fn parse_ipv4_dst(pkt: &[u8]) -> Ipv4Addr {
    let parsed = PacketHeaders::from_ethernet_slice(pkt).expect("parse output");
    match parsed.net {
        Some(NetHeaders::Ipv4(ip, _)) => ip.destination.into(),
        _ => panic!("expected IPv4"),
    }
}

fn parse_ipv4_src(pkt: &[u8]) -> Ipv4Addr {
    let parsed = PacketHeaders::from_ethernet_slice(pkt).expect("parse output");
    match parsed.net {
        Some(NetHeaders::Ipv4(ip, _)) => ip.source.into(),
        _ => panic!("expected IPv4"),
    }
}

struct UdpOut {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
}

fn parse_udp(pkt: &[u8]) -> UdpOut {
    let parsed = PacketHeaders::from_ethernet_slice(pkt).expect("parse output");
    let (src, dst) = match parsed.net {
        Some(NetHeaders::Ipv4(ip, _)) => (ip.source.into(), ip.destination.into()),
        _ => panic!("expected IPv4"),
    };
    let (sport, dport) = match parsed.transport {
        Some(TransportHeader::Udp(udp)) => (udp.source_port, udp.destination_port),
        _ => panic!("expected UDP"),
    };
    UdpOut { src, dst, sport, dport }
}

fn parse_tcp_ports(pkt: &[u8]) -> (u16, u16) {
    let parsed = PacketHeaders::from_ethernet_slice(pkt).expect("parse output");
    match parsed.transport {
        Some(TransportHeader::Tcp(tcp)) => (tcp.source_port, tcp.destination_port),
        _ => panic!("expected TCP"),
    }
}

fn parse_icmp_dst_id(pkt: &[u8]) -> (Ipv4Addr, u16) {
    let parsed = PacketHeaders::from_ethernet_slice(pkt).expect("parse output");
    let dst = match parsed.net {
        Some(NetHeaders::Ipv4(ip, _)) => ip.destination.into(),
        _ => panic!("expected IPv4"),
    };
    let id = match parsed.transport {
        Some(TransportHeader::Icmpv4(icmp)) => match icmp.icmp_type {
            Icmpv4Type::EchoRequest(echo) | Icmpv4Type::EchoReply(echo) => echo.id,
            _ => panic!("expected echo"),
        },
        _ => panic!("expected ICMPv4"),
    };
    (dst, id)
}

fn from_lan_key(local_addr: Ipv4Addr, local_port: u16, proto: u8) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&local_addr.octets());
    out[4..6].copy_from_slice(&local_port.to_be_bytes());
    out[6] = proto;
    out
}

fn from_wan_index(proto: u8, external_port: u16) -> u32 {
    let base = match proto {
        PROTO_UDP => 0,
        PROTO_TCP => NAPT_FROM_WAN_TCP_BASE,
        PROTO_ICMP => NAPT_FROM_WAN_ICMP_BASE,
        _ => panic!("bad proto"),
    };
    base + external_port as u32
}

fn ct_key(
    local_addr: Ipv4Addr,
    local_port: u16,
    remote_addr: Ipv4Addr,
    remote_port: u16,
    proto: u8,
) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&local_addr.octets());
    out[4..8].copy_from_slice(&remote_addr.octets());
    out[8..10].copy_from_slice(&local_port.to_be_bytes());
    out[10..12].copy_from_slice(&remote_port.to_be_bytes());
    out[12] = proto;
    out
}

#[derive(Debug, PartialEq)]
struct LanValue {
    external_port: u16,
    kind: u8,
    generation: u32,
}

fn parse_lan_value(bytes: &[u8]) -> LanValue {
    LanValue {
        external_port: u16::from_be_bytes([bytes[0], bytes[1]]),
        kind: bytes[2],
        generation: u32::from_ne_bytes(bytes[4..8].try_into().unwrap()),
    }
}

#[derive(Debug, PartialEq)]
struct WanValue {
    internal_addr: Ipv4Addr,
    internal_port: u16,
    kind: u8,
    generation: u32,
    state_ref: u64,
}

fn parse_wan_value(bytes: &[u8]) -> WanValue {
    WanValue {
        internal_addr: Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]),
        internal_port: u16::from_be_bytes([bytes[4], bytes[5]]),
        kind: bytes[6],
        generation: u32::from_ne_bytes(bytes[16..20].try_into().unwrap()),
        state_ref: u64::from_ne_bytes(bytes[24..32].try_into().unwrap()),
    }
}

#[derive(Debug, PartialEq)]
struct CtValue {
    external_port: u16,
    is_static: u8,
    generation: u32,
    status: u64,
}

fn parse_ct_value(bytes: &[u8]) -> CtValue {
    CtValue {
        external_port: u16::from_be_bytes([bytes[0], bytes[1]]),
        is_static: bytes[2],
        generation: u32::from_ne_bytes(bytes[4..8].try_into().unwrap()),
        status: u64::from_ne_bytes(bytes[8..16].try_into().unwrap()),
    }
}

fn seed_static(
    skel: &TcNat4V4Skel<'_>,
    proto: u8,
    internal_addr: Ipv4Addr,
    internal_port: u16,
    external_port: u16,
) {
    let mut lan = [0u8; 16];
    lan[0..2].copy_from_slice(&external_port.to_be_bytes());
    lan[2] = KIND_STATIC;
    lan[3] = 1;
    let lan_key = from_lan_key(internal_addr, internal_port, proto);
    skel.maps.napt_from_lan.update(&lan_key, &lan, MapFlags::ANY).unwrap();

    let mut wan = [0u8; 32];
    wan[0..4].copy_from_slice(&internal_addr.octets());
    wan[4..6].copy_from_slice(&internal_port.to_be_bytes());
    wan[6] = KIND_STATIC;
    wan[7] = 1;
    wan[24..32].copy_from_slice(&(STATE_ACTIVE << STATE_SHIFT).to_ne_bytes());
    let wan_key = from_wan_index(proto, external_port).to_ne_bytes();
    skel.maps.napt_from_wan.update(&wan_key, &wan, MapFlags::ANY).unwrap();
}

#[allow(clippy::too_many_arguments)]
fn seed_dynamic(
    skel: &TcNat4V4Skel<'_>,
    proto: u8,
    internal_addr: Ipv4Addr,
    internal_port: u16,
    external_port: u16,
    remote_addr: Ipv4Addr,
    remote_port: u16,
    allow_reuse: u8,
) {
    let mut lan = [0u8; 16];
    lan[0..2].copy_from_slice(&external_port.to_be_bytes());
    lan[2] = KIND_DYNAMIC;
    lan[3] = allow_reuse;
    lan[8..12].copy_from_slice(&remote_addr.octets());
    lan[12..14].copy_from_slice(&remote_port.to_be_bytes());
    let lan_key = from_lan_key(internal_addr, internal_port, proto);
    skel.maps.napt_from_lan.update(&lan_key, &lan, MapFlags::ANY).unwrap();

    let mut wan = [0u8; 32];
    wan[0..4].copy_from_slice(&internal_addr.octets());
    wan[4..6].copy_from_slice(&internal_port.to_be_bytes());
    wan[6] = KIND_DYNAMIC;
    wan[7] = allow_reuse;
    wan[8..12].copy_from_slice(&remote_addr.octets());
    wan[12..14].copy_from_slice(&remote_port.to_be_bytes());
    wan[24..32].copy_from_slice(&((STATE_ACTIVE << STATE_SHIFT) | 1).to_ne_bytes());
    let wan_key = from_wan_index(proto, external_port).to_ne_bytes();
    skel.maps.napt_from_wan.update(&wan_key, &wan, MapFlags::ANY).unwrap();
}

#[test]
fn lan_udp_create_and_wan_reverse() {
    with_skel(&[UDP_NAT_PORT], &[], &[], |skel| {
        let (ret, out) =
            run(&skel.progs.tc_v4_from_lan, &udp_pkt(LAN_HOST, REMOTE_IP, LAN_PORT, REMOTE_PORT));
        assert_eq!(ret, TC_ACT_UNSPEC);
        let out = parse_udp(&out);
        assert_eq!(out.src, WAN_IP);
        assert_eq!(out.dst, REMOTE_IP);
        assert_eq!(out.sport, UDP_NAT_PORT);
        assert_eq!(out.dport, REMOTE_PORT);

        let key = from_lan_key(LAN_HOST, LAN_PORT, PROTO_UDP);
        let val = skel.maps.napt_from_lan.lookup(&key, MapFlags::ANY).unwrap().unwrap();
        assert_eq!(
            parse_lan_value(&val),
            LanValue {
                external_port: UDP_NAT_PORT,
                kind: KIND_DYNAMIC,
                generation: 0
            }
        );

        let key = from_wan_index(PROTO_UDP, UDP_NAT_PORT).to_ne_bytes();
        let val = skel.maps.napt_from_wan.lookup(&key, MapFlags::ANY).unwrap().unwrap();
        assert_eq!(
            parse_wan_value(&val),
            WanValue {
                internal_addr: LAN_HOST,
                internal_port: LAN_PORT,
                kind: KIND_DYNAMIC,
                generation: 0,
                state_ref: (STATE_ACTIVE << STATE_SHIFT) | 1,
            }
        );

        let key = ct_key(LAN_HOST, LAN_PORT, REMOTE_IP, REMOTE_PORT, PROTO_UDP);
        let val = skel.maps.napt_ct.lookup(&key, MapFlags::ANY).unwrap().unwrap();
        assert_eq!(
            parse_ct_value(&val),
            CtValue {
                external_port: UDP_NAT_PORT,
                is_static: 0,
                generation: 0,
                status: CT_ACTIVE
            }
        );

        let (ret, out) =
            run(&skel.progs.tc_v4_from_wan, &udp_pkt(REMOTE_IP, WAN_IP, REMOTE_PORT, UDP_NAT_PORT));
        assert_eq!(ret, TC_ACT_OK);
        let out = parse_udp(&out);
        assert_eq!(out.src, REMOTE_IP);
        assert_eq!(out.dst, LAN_HOST);
        assert_eq!(out.sport, REMOTE_PORT);
        assert_eq!(out.dport, LAN_PORT);
    });
}

#[test]
fn lan_tcp_syn_and_ack() {
    with_skel(&[], &[TCP_NAT_PORT], &[], |skel| {
        let (ret, out) = run(
            &skel.progs.tc_v4_from_lan,
            &tcp_pkt(LAN_HOST, REMOTE_IP, LAN_PORT, TCP_REMOTE_PORT, true),
        );
        assert_eq!(ret, TC_ACT_UNSPEC);
        assert_eq!(parse_tcp_ports(&out), (TCP_NAT_PORT, TCP_REMOTE_PORT));

        let (ret, out) = run(
            &skel.progs.tc_v4_from_lan,
            &tcp_pkt(LAN_HOST, REMOTE_IP, LAN_PORT, TCP_REMOTE_PORT, false),
        );
        assert_eq!(ret, TC_ACT_UNSPEC);
        assert_eq!(parse_tcp_ports(&out), (TCP_NAT_PORT, TCP_REMOTE_PORT));

        let key = ct_key(LAN_HOST, LAN_PORT, REMOTE_IP, TCP_REMOTE_PORT, PROTO_TCP);
        let val = skel.maps.napt_ct.lookup(&key, MapFlags::ANY).unwrap().unwrap();
        assert_eq!(parse_ct_value(&val).status, CT_ACTIVE);

        let (ret, _) = run(
            &skel.progs.tc_v4_from_lan,
            &tcp_pkt(LAN_HOST, REMOTE_IP, LAN_PORT + 1, TCP_REMOTE_PORT, false),
        );
        assert_eq!(ret, TC_ACT_SHOT);
    });
}

#[test]
fn lan_icmp_query_and_wan_reply() {
    with_skel(&[], &[], &[ICMP_EXTERNAL_ID], |skel| {
        let (ret, out) =
            run(&skel.progs.tc_v4_from_lan, &icmp_pkt(LAN_HOST, REMOTE_IP, ICMP_INTERNAL_ID, true));
        assert_eq!(ret, TC_ACT_UNSPEC);
        let (dst, id) = parse_icmp_dst_id(&out);
        assert_eq!(dst, REMOTE_IP);
        assert_eq!(id, ICMP_EXTERNAL_ID);

        let (ret, out) =
            run(&skel.progs.tc_v4_from_wan, &icmp_pkt(REMOTE_IP, WAN_IP, ICMP_EXTERNAL_ID, false));
        assert_eq!(ret, TC_ACT_OK);
        let (dst, id) = parse_icmp_dst_id(&out);
        assert_eq!(dst, LAN_HOST);
        assert_eq!(id, ICMP_INTERNAL_ID);
    });
}

#[test]
fn lan_static_udp_and_wan_reverse() {
    with_skel(&[], &[], &[], |skel| {
        seed_static(skel, PROTO_UDP, LAN_HOST, LAN_PORT, UDP_NAT_PORT);

        let (ret, out) =
            run(&skel.progs.tc_v4_from_lan, &udp_pkt(LAN_HOST, REMOTE_IP, LAN_PORT, REMOTE_PORT));
        assert_eq!(ret, TC_ACT_UNSPEC);
        let out = parse_udp(&out);
        assert_eq!(out.src, WAN_IP);
        assert_eq!(out.sport, UDP_NAT_PORT);

        let key = ct_key(LAN_HOST, LAN_PORT, REMOTE_IP, REMOTE_PORT, PROTO_UDP);
        let val = skel.maps.napt_ct.lookup(&key, MapFlags::ANY).unwrap().unwrap();
        assert_eq!(parse_ct_value(&val).is_static, 1);

        let (ret, out) =
            run(&skel.progs.tc_v4_from_wan, &udp_pkt(REMOTE_IP, WAN_IP, REMOTE_PORT, UDP_NAT_PORT));
        assert_eq!(ret, TC_ACT_OK);
        let out = parse_udp(&out);
        assert_eq!(out.dst, LAN_HOST);
        assert_eq!(out.dport, LAN_PORT);
    });
}

#[test]
fn lan_udp_fragment_first_and_nonfirst() {
    with_skel(&[UDP_NAT_PORT], &[], &[], |skel| {
        let (ret, out) = run(&skel.progs.tc_v4_from_lan, &ipv4_frag_udp(true, 0x7777));
        assert_eq!(ret, TC_ACT_UNSPEC);
        assert_eq!(parse_ipv4_src(&out), WAN_IP);
        let sport = u16::from_be_bytes([out[34], out[35]]);
        assert_eq!(sport, UDP_NAT_PORT);

        let (ret, out) = run(&skel.progs.tc_v4_from_lan, &ipv4_frag_udp(false, 0x7777));
        assert_eq!(ret, TC_ACT_UNSPEC);
        assert_eq!(parse_ipv4_src(&out), WAN_IP);
    });
}

#[test]
fn wan_udp_without_mapping_drops() {
    with_skel(&[], &[], &[], |skel| {
        let (ret, _) =
            run(&skel.progs.tc_v4_from_wan, &udp_pkt(REMOTE_IP, WAN_IP, REMOTE_PORT, UDP_NAT_PORT));
        assert_eq!(ret, TC_ACT_SHOT);
    });
}

#[test]
fn wan_icmp_error_rewrites_inner_udp_tuple() {
    with_skel(&[UDP_NAT_PORT], &[], &[], |skel| {
        let (ret, _) =
            run(&skel.progs.tc_v4_from_lan, &udp_pkt(LAN_HOST, REMOTE_IP, LAN_PORT, REMOTE_PORT));
        assert_eq!(ret, TC_ACT_UNSPEC);

        let pkt = icmp_error_wan(WAN_IP, REMOTE_IP, UDP_NAT_PORT, REMOTE_PORT, REMOTE_IP, WAN_IP);
        let (ret, out) = run(&skel.progs.tc_v4_from_wan, &pkt);
        assert_eq!(ret, TC_ACT_OK);

        assert_eq!(parse_ipv4_dst(&out), LAN_HOST);

        let inner_src = Ipv4Addr::new(out[54], out[55], out[56], out[57]);
        assert_eq!(inner_src, LAN_HOST);
        let inner_sport = u16::from_be_bytes([out[62], out[63]]);
        assert_eq!(inner_sport, LAN_PORT);
    });
}

#[test]
fn closed_mapping_is_not_reused_and_requeued_generation_advances() {
    with_skel(&[UDP_NAT_PORT], &[], &[], |skel| {
        let (ret, _) =
            run(&skel.progs.tc_v4_from_lan, &udp_pkt(LAN_HOST, REMOTE_IP, LAN_PORT, REMOTE_PORT));
        assert_eq!(ret, TC_ACT_UNSPEC);

        let wan_key = from_wan_index(PROTO_UDP, UDP_NAT_PORT).to_ne_bytes();
        let ct_key = ct_key(LAN_HOST, LAN_PORT, REMOTE_IP, REMOTE_PORT, PROTO_UDP);
        skel.maps.napt_ct.delete(&ct_key).unwrap();

        let mut closed = [0u8; 32];
        closed[0..4].copy_from_slice(&LAN_HOST.octets());
        closed[4..6].copy_from_slice(&LAN_PORT.to_be_bytes());
        closed[6] = KIND_DYNAMIC;
        closed[16..20].copy_from_slice(&0u32.to_ne_bytes());
        closed[24..32].copy_from_slice(&(STATE_CLOSED << STATE_SHIFT).to_ne_bytes());
        skel.maps.napt_from_wan.update(&wan_key, &closed, MapFlags::ANY).unwrap();

        let (ret, _) =
            run(&skel.progs.tc_v4_from_lan, &udp_pkt(LAN_HOST, REMOTE_IP, LAN_PORT, REMOTE_PORT));
        assert_eq!(ret, TC_ACT_SHOT, "CLOSED mapping must not be reused");

        let lan_key = from_lan_key(LAN_HOST, LAN_PORT, PROTO_UDP);
        skel.maps.napt_from_lan.delete(&lan_key).unwrap();
        let free = [0u8; 32];
        skel.maps.napt_from_wan.update(&wan_key, &free, MapFlags::ANY).unwrap();
        queue_push(&skel.maps.napt_udp_ports, UDP_NAT_PORT, 1);

        let (ret, out) =
            run(&skel.progs.tc_v4_from_lan, &udp_pkt(LAN_HOST, REMOTE_IP, LAN_PORT, REMOTE_PORT));
        assert_eq!(ret, TC_ACT_UNSPEC);
        assert_eq!(parse_udp(&out).sport, UDP_NAT_PORT);

        let val = skel.maps.napt_from_lan.lookup(&lan_key, MapFlags::ANY).unwrap().unwrap();
        assert_eq!(parse_lan_value(&val).generation, 1);
        let val = skel.maps.napt_from_wan.lookup(&wan_key, MapFlags::ANY).unwrap().unwrap();
        assert_eq!(parse_wan_value(&val).generation, 1);
    });
}

#[test]
fn unallocated_wan_slot_is_free() {
    with_skel(&[], &[], &[], |skel| {
        let key = from_wan_index(PROTO_UDP, UDP_NAT_PORT).to_ne_bytes();
        let val = skel.maps.napt_from_wan.lookup(&key, MapFlags::ANY).unwrap().unwrap();
        assert_eq!(parse_wan_value(&val).kind, KIND_FREE);
    });
}

#[test]
fn static_wildcard_wan_keeps_original_destination() {
    with_skel(&[], &[], &[], |skel| {
        seed_static(skel, PROTO_UDP, Ipv4Addr::UNSPECIFIED, LAN_PORT, UDP_NAT_PORT);

        let (ret, out) =
            run(&skel.progs.tc_v4_from_wan, &udp_pkt(REMOTE_IP, WAN_IP, REMOTE_PORT, UDP_NAT_PORT));
        assert_eq!(ret, TC_ACT_OK);
        let out = parse_udp(&out);
        assert_eq!(out.dst, WAN_IP, "wildcard static must keep the original destination");
        assert_eq!(out.dport, LAN_PORT);
    });
}

#[test]
fn lan_broadcast_is_not_natted() {
    with_skel(&[UDP_NAT_PORT], &[], &[], |skel| {
        let broadcast = Ipv4Addr::new(255, 255, 255, 255);
        let (ret, _) =
            run(&skel.progs.tc_v4_from_lan, &udp_pkt(LAN_HOST, broadcast, LAN_PORT, REMOTE_PORT));
        assert_eq!(ret, TC_ACT_UNSPEC);

        let key = from_wan_index(PROTO_UDP, UDP_NAT_PORT).to_ne_bytes();
        let wan = skel.maps.napt_from_wan.lookup(&key, MapFlags::ANY).unwrap().unwrap();
        assert_eq!(wan[6], KIND_FREE);
    });
}

#[test]
fn dynamic_mapping_without_allow_reuse_rejects_other_remote() {
    with_skel(&[], &[], &[], |skel| {
        let other_remote = Ipv4Addr::new(10, 0, 0, 2);
        seed_dynamic(skel, PROTO_UDP, LAN_HOST, LAN_PORT, UDP_NAT_PORT, REMOTE_IP, REMOTE_PORT, 0);

        let (ret, _) = run(
            &skel.progs.tc_v4_from_lan,
            &udp_pkt(LAN_HOST, other_remote, LAN_PORT, REMOTE_PORT),
        );
        assert_eq!(ret, TC_ACT_SHOT);

        let (ret, _) =
            run(&skel.progs.tc_v4_from_lan, &udp_pkt(LAN_HOST, REMOTE_IP, LAN_PORT, REMOTE_PORT));
        assert_eq!(ret, TC_ACT_UNSPEC);
    });
}

#[test]
fn dynamic_mapping_with_allow_reuse_accepts_other_remote() {
    with_skel(&[], &[], &[], |skel| {
        let other_remote = Ipv4Addr::new(10, 0, 0, 2);
        seed_dynamic(skel, PROTO_UDP, LAN_HOST, LAN_PORT, UDP_NAT_PORT, REMOTE_IP, REMOTE_PORT, 1);

        let (ret, _) = run(
            &skel.progs.tc_v4_from_lan,
            &udp_pkt(LAN_HOST, other_remote, LAN_PORT, REMOTE_PORT),
        );
        assert_eq!(ret, TC_ACT_UNSPEC);
    });
}

#[test]
fn dynamic_mapping_without_allow_reuse_rejects_other_wan_source() {
    with_skel(&[], &[], &[], |skel| {
        let other_remote = Ipv4Addr::new(10, 0, 0, 2);
        seed_dynamic(skel, PROTO_UDP, LAN_HOST, LAN_PORT, UDP_NAT_PORT, REMOTE_IP, REMOTE_PORT, 0);

        let (ret, _) = run(
            &skel.progs.tc_v4_from_wan,
            &udp_pkt(other_remote, WAN_IP, REMOTE_PORT, UDP_NAT_PORT),
        );
        assert_eq!(ret, TC_ACT_SHOT);
    });
}

#[test]
fn lan_broadcast_mac_is_not_natted() {
    with_skel(&[UDP_NAT_PORT], &[], &[], |skel| {
        let mut pkt = udp_pkt(LAN_HOST, REMOTE_IP, LAN_PORT, REMOTE_PORT);
        pkt[0..6].fill(0xff);
        let (ret, _) = run(&skel.progs.tc_v4_from_lan, &pkt);
        assert_eq!(ret, TC_ACT_UNSPEC);

        let key = from_wan_index(PROTO_UDP, UDP_NAT_PORT).to_ne_bytes();
        let wan = skel.maps.napt_from_wan.lookup(&key, MapFlags::ANY).unwrap().unwrap();
        assert_eq!(wan[6], KIND_FREE);
    });
}

fn ct_flow_id(bytes: &[u8]) -> u8 {
    bytes[std::mem::offset_of!(crate::tests::tc_nat4_v4_skel::types::napt_ct_value, flow_id)]
}

#[test]
fn skip_route_mark_does_not_leak_chain_id_into_ct_flow_id() {
    with_skel(&[UDP_NAT_PORT], &[], &[], |skel| {
        // bit 15 of the chain id is the Normal-layout allow_reuse bit; the
        // low byte is the Normal-layout flow id.
        let mark = skip_route_mark(0x8003);
        let (ret, _) = run_marked(
            &skel.progs.tc_v4_from_lan,
            &udp_pkt(LAN_HOST, REMOTE_IP, LAN_PORT, REMOTE_PORT),
            mark,
        );
        assert_eq!(ret, TC_ACT_UNSPEC);

        let key = ct_key(LAN_HOST, LAN_PORT, REMOTE_IP, REMOTE_PORT, PROTO_UDP);
        let val = skel.maps.napt_ct.lookup(&key, MapFlags::ANY).unwrap().unwrap();
        assert_eq!(ct_flow_id(&val), 0, "chain id must not become a CT flow id");

        let lan_key = from_lan_key(LAN_HOST, LAN_PORT, PROTO_UDP);
        let lan = skel.maps.napt_from_lan.lookup(&lan_key, MapFlags::ANY).unwrap().unwrap();
        assert_eq!(lan[3], 0, "chain id must not set allow_reuse");
    });
}

#[test]
fn normal_flow_mark_is_preserved_in_ct() {
    with_skel(&[UDP_NAT_PORT], &[], &[], |skel| {
        let mark = u32::from(SocketMark::new(
            MarkType::Normal(FlowMark::new(FlowMarkAction::Redirect, 5, true)),
            0,
        ));
        let (ret, _) = run_marked(
            &skel.progs.tc_v4_from_lan,
            &udp_pkt(LAN_HOST, REMOTE_IP, LAN_PORT, REMOTE_PORT),
            mark,
        );
        assert_eq!(ret, TC_ACT_UNSPEC);

        let key = ct_key(LAN_HOST, LAN_PORT, REMOTE_IP, REMOTE_PORT, PROTO_UDP);
        let val = skel.maps.napt_ct.lookup(&key, MapFlags::ANY).unwrap().unwrap();
        assert_eq!(ct_flow_id(&val), 5, "Normal layout keeps its flow id");

        let lan_key = from_lan_key(LAN_HOST, LAN_PORT, PROTO_UDP);
        let lan = skel.maps.napt_from_lan.lookup(&lan_key, MapFlags::ANY).unwrap().unwrap();
        assert_eq!(lan[3], 1, "Normal layout keeps allow_reuse");
    });
}

#[test]
fn skip_route_wan_icmp_probe_is_tracked_with_strict_reuse_and_reply_restores_id() {
    with_skel(&[], &[], &[ICMP_EXTERNAL_ID], |skel| {
        assert_eq!(skip_route_mark(2), 0x0200_0002);
        // Set bit 15 in chain_id (0x8002) under SkipRoute (tag=2) to prove
        // WAN-sourced ICMP probes create dynamic NAT4 mappings and CT entries
        // without leaking chain_id bits into allow_reuse or flow_id.
        let mark = skip_route_mark(0x8002);
        let (ret, out) = run_marked(
            &skel.progs.tc_v4_from_lan,
            &icmp_pkt(WAN_IP, REMOTE_IP, ICMP_INTERNAL_ID, true),
            mark,
        );
        assert_eq!(ret, TC_ACT_UNSPEC);
        let (dst, id) = parse_icmp_dst_id(&out);
        assert_eq!(dst, REMOTE_IP);
        assert_eq!(id, ICMP_EXTERNAL_ID);

        let wan_key = from_wan_index(PROTO_ICMP, ICMP_EXTERNAL_ID).to_ne_bytes();
        let wan_raw = skel.maps.napt_from_wan.lookup(&wan_key, MapFlags::ANY).unwrap().unwrap();
        assert_eq!(wan_raw[6], KIND_DYNAMIC);
        assert_eq!(wan_raw[7], 0, "SkipRoute ICMP mapping must force allow_reuse = 0");

        let lan_key = from_lan_key(WAN_IP, ICMP_INTERNAL_ID, PROTO_ICMP);
        let lan_raw = skel.maps.napt_from_lan.lookup(&lan_key, MapFlags::ANY).unwrap().unwrap();
        assert_eq!(lan_raw[3], 0, "SkipRoute ICMP LAN mapping must force allow_reuse = 0");

        let key = ct_key(WAN_IP, ICMP_INTERNAL_ID, REMOTE_IP, 0, PROTO_ICMP);
        let ct_raw = skel.maps.napt_ct.lookup(&key, MapFlags::ANY).unwrap().unwrap();
        assert_eq!(ct_flow_id(&ct_raw), 0, "SkipRoute ICMP CT must keep flow_id = 0");

        let (ret, out) =
            run(&skel.progs.tc_v4_from_wan, &icmp_pkt(REMOTE_IP, WAN_IP, ICMP_EXTERNAL_ID, false));
        assert_eq!(ret, TC_ACT_OK);
        let (dst, id) = parse_icmp_dst_id(&out);
        assert_eq!(dst, WAN_IP);
        assert_eq!(id, ICMP_INTERNAL_ID);
    });
}

// ── DPI first-bytes sampler (dpi/dpi_sample.h) ───────────────────────────────

const DPI_TCP_PORT: u16 = 443;

#[derive(Clone, Copy)]
enum Seg {
    Syn,
    SynAck,
    Fin,
    Rst,
    Data,
}

#[allow(clippy::too_many_arguments)]
fn tcp_seg(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    seq: u32,
    kind: Seg,
    payload: &[u8],
) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(MAC_SRC, MAC_DST)
        .ipv4(src.octets(), dst.octets(), 64)
        .tcp(sport, dport, seq, 4096);
    let builder = match kind {
        Seg::Syn => builder.syn(),
        Seg::SynAck => builder.syn().ack(1),
        Seg::Fin => builder.fin().ack(1),
        Seg::Rst => builder.rst(),
        Seg::Data => builder.ack(1).psh(),
    };
    let mut pkt = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut pkt, payload).unwrap();
    pkt
}

/// Outbound (LAN-originated) segment towards REMOTE_IP:443.
fn lan_seg(seq: u32, kind: Seg, payload: &[u8]) -> Vec<u8> {
    tcp_seg(LAN_HOST, REMOTE_IP, LAN_PORT, DPI_TCP_PORT, seq, kind, payload)
}

/// Minimal TLS ClientHello record: padding extension first (to push SNI into
/// the second segment), then server_name.
fn dpi_client_hello(sni: &str, pad: usize) -> Vec<u8> {
    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0015u16.to_be_bytes());
    exts.extend_from_slice(&(pad as u16).to_be_bytes());
    exts.extend_from_slice(&vec![0u8; pad]);
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&((sni.len() + 5) as u16).to_be_bytes());
    exts.extend_from_slice(&((sni.len() + 3) as u16).to_be_bytes());
    exts.push(0);
    exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni.as_bytes());

    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x11; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = vec![0x01];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn drain_dpi_samples(skel: &TcNat4V4Skel<'_>) -> Vec<landscape_dpi::Sample> {
    let samples = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let sink = samples.clone();
    let mut builder = libbpf_rs::RingBufferBuilder::new();
    builder
        .add(&skel.maps.dpi_sample_events, move |raw: &[u8]| {
            sink.borrow_mut().push(crate::dpi::decode_sample(raw).expect("decode dpi sample"));
            0
        })
        .unwrap();
    builder.build().unwrap().consume().unwrap();
    samples.take()
}

fn feed_all(samples: Vec<landscape_dpi::Sample>) -> Vec<landscape_dpi::Verdict> {
    let mut engine = landscape_dpi::DpiEngine::default();
    samples.into_iter().filter_map(|s| engine.feed(s)).collect()
}

fn ct_create_time(skel: &TcNat4V4Skel<'_>, key: &[u8]) -> u64 {
    let ct = skel.maps.napt_ct.lookup(key, MapFlags::ANY).unwrap().unwrap();
    let off =
        std::mem::offset_of!(crate::tests::tc_nat4_v4_skel::types::napt_ct_value, create_time);
    u64::from_ne_bytes(ct[off..off + 8].try_into().unwrap())
}

#[test]
fn dpi_outbound_tcp_samples_by_stream_offset() {
    with_skel_opts(true, &[], &[TCP_NAT_PORT], &[], |skel| {
        let lan = &skel.progs.tc_v4_from_lan;
        let wan = &skel.progs.tc_v4_from_wan;
        let isn = 0xffff_fe00u32; // stream offsets wrap the raw seq space
        let hello = dpi_client_hello("dpi.example.org", 1500);
        let (seg1, seg2) = hello.split_at(1200);
        let off2 = seg1.len() as u32;

        assert_eq!(run(lan, &lan_seg(isn, Seg::Syn, &[])).0, TC_ACT_UNSPEC);
        // Server SYN-ACK and a server data segment: responder direction.
        let synack = tcp_seg(REMOTE_IP, WAN_IP, DPI_TCP_PORT, TCP_NAT_PORT, 7, Seg::SynAck, &[]);
        assert_eq!(run(wan, &synack).0, TC_ACT_OK);
        assert_eq!(run(lan, &lan_seg(isn.wrapping_add(1), Seg::Data, &[])).0, TC_ACT_UNSPEC);
        assert!(drain_dpi_samples(skel).is_empty(), "SYN / SYN-ACK / pure ACK not sampled");

        // Second segment first (reordered), then the first one.
        for (off, data) in [(off2, seg2), (0, seg1)] {
            let (ret, out) = run(lan, &lan_seg(isn.wrapping_add(1 + off), Seg::Data, data));
            assert_eq!(ret, TC_ACT_UNSPEC);
            assert_eq!(parse_tcp_ports(&out), (TCP_NAT_PORT, DPI_TCP_PORT), "NAT still applied");
        }
        let reply = tcp_seg(REMOTE_IP, WAN_IP, DPI_TCP_PORT, TCP_NAT_PORT, 8, Seg::Data, b"hi");
        assert_eq!(run(wan, &reply).0, TC_ACT_OK);
        // Beyond the 4 KiB window: not sampled, and it ends sampling.
        run(lan, &lan_seg(isn.wrapping_add(1 + 5000), Seg::Data, b"far"));
        run(lan, &lan_seg(isn.wrapping_add(1), Seg::Data, seg1));

        let samples = drain_dpi_samples(skel);
        assert_eq!(
            samples.iter().map(|s| (s.pkt_idx, s.stream_off)).collect::<Vec<_>>(),
            vec![(0, Some(off2)), (1, Some(0))],
            "only originator data inside the window"
        );
        let s0 = &samples[0];
        assert_eq!(s0.dir, landscape_dpi::Direction::FromLan);
        assert_eq!(s0.key.src_addr, std::net::IpAddr::V4(LAN_HOST));
        assert_eq!(s0.key.dst_addr, std::net::IpAddr::V4(REMOTE_IP));
        assert_eq!((s0.key.src_port, s0.key.dst_port), (LAN_PORT, DPI_TCP_PORT));
        assert_eq!(s0.tcp_seq, isn.wrapping_add(1 + off2));
        let key = ct_key(LAN_HOST, LAN_PORT, REMOTE_IP, DPI_TCP_PORT, PROTO_TCP);
        assert_eq!(s0.key.create_time, ct_create_time(skel, &key), "sample joins the CT");

        let verdicts = feed_all(samples);
        assert_eq!(verdicts.len(), 1);
        assert_eq!(verdicts[0].class.proto, landscape_dpi::L7Proto::Tls);
        assert_eq!(verdicts[0].class.server_name.as_deref(), Some("dpi.example.org"));
    });
}

#[test]
fn dpi_tcp_sample_cap_and_truncation() {
    with_skel_opts(true, &[], &[TCP_NAT_PORT], &[], |skel| {
        let lan = &skel.progs.tc_v4_from_lan;
        run(lan, &lan_seg(1000, Seg::Syn, &[]));
        let big = vec![0x17u8; 2500];
        // (seq, payload): retransmitted first segment still counts towards the cap.
        let segs: [(u32, &[u8]); 5] = [
            (1001, b"aaaa"),
            (1001, b"aaaa"),
            (1005, &big),
            (1005 + 2500, b"bbbb"),
            (1005 + 2504, b"cccc"),
        ];
        for (seq, data) in segs {
            assert_eq!(run(lan, &lan_seg(seq, Seg::Data, data)).0, TC_ACT_UNSPEC);
        }

        let samples = drain_dpi_samples(skel);
        assert_eq!(samples.len(), 4, "DPI_TCP_MAX_SAMPLES");
        assert_eq!(samples[2].stream_off, Some(4));
        assert!(samples[2].truncated);
        assert_eq!(samples[2].payload_len, 2500);
        assert_eq!(samples[2].data.len(), crate::dpi::DPI_SNAP_LEN);
    });
}

#[test]
fn dpi_tcp_without_seen_syn_falls_back_to_raw_seq() {
    with_skel_opts(true, &[], &[], &[], |skel| {
        // CT already established (seeded), so the sampler never saw the SYN.
        seed_dynamic(skel, PROTO_TCP, LAN_HOST, LAN_PORT, TCP_NAT_PORT, REMOTE_IP, DPI_TCP_PORT, 1);
        let key = ct_key(LAN_HOST, LAN_PORT, REMOTE_IP, DPI_TCP_PORT, PROTO_TCP);
        let value = crate::tests::tc_nat4_v4_skel::types::napt_ct_value {
            external_port: TCP_NAT_PORT.to_be(),
            status: CT_ACTIVE,
            gress: 1, // NAPT_GRESS_LAN
            ..Default::default()
        };
        skel.maps
            .napt_ct
            .update(&key, crate::tests::helper::map::as_bytes(&value), MapFlags::ANY)
            .unwrap();

        let hello = dpi_client_hello("noisn.example", 0);
        let (ret, _) = run(&skel.progs.tc_v4_from_lan, &lan_seg(77, Seg::Data, &hello));
        assert_eq!(ret, TC_ACT_UNSPEC);

        let samples = drain_dpi_samples(skel);
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].stream_off, None);
        assert_eq!(samples[0].tcp_seq, 77);
        let verdicts = feed_all(samples);
        assert_eq!(verdicts[0].class.server_name.as_deref(), Some("noisn.example"));
    });
}

#[test]
fn dpi_inbound_static_mapping_samples_wan_originator() {
    with_skel_opts(true, &[], &[], &[], |skel| {
        const EXT: u16 = 8443;
        const SRV: u16 = 443;
        seed_static(skel, PROTO_TCP, LAN_HOST, SRV, EXT);
        let wan = &skel.progs.tc_v4_from_wan;
        let lan = &skel.progs.tc_v4_from_lan;
        let isn = 5000u32;
        let client = |seq, kind, data: &[u8]| {
            tcp_seg(REMOTE_IP, WAN_IP, TCP_REMOTE_PORT, EXT, seq, kind, data)
        };

        assert_eq!(run(wan, &client(isn, Seg::Syn, &[])).0, TC_ACT_OK);
        let synack = tcp_seg(LAN_HOST, REMOTE_IP, SRV, TCP_REMOTE_PORT, 9, Seg::SynAck, &[]);
        assert_eq!(run(lan, &synack).0, TC_ACT_UNSPEC);
        let req = b"GET / HTTP/1.1\r\nHost: nas.example\r\n\r\n";
        let (ret, out) = run(wan, &client(isn + 1, Seg::Data, req));
        assert_eq!(ret, TC_ACT_OK);
        assert_eq!(parse_ipv4_dst(&out), LAN_HOST, "inbound DNAT still applied");
        // Server response (responder direction) must not be sampled.
        let resp =
            tcp_seg(LAN_HOST, REMOTE_IP, SRV, TCP_REMOTE_PORT, 10, Seg::Data, b"HTTP/1.1 200");
        assert_eq!(run(lan, &resp).0, TC_ACT_UNSPEC);

        let samples = drain_dpi_samples(skel);
        assert_eq!(samples.len(), 1, "only the WAN originator's request");
        let s = &samples[0];
        assert_eq!(s.dir, landscape_dpi::Direction::FromWan);
        assert_eq!(s.stream_off, Some(0));
        assert_eq!(s.key.src_addr, std::net::IpAddr::V4(LAN_HOST), "src stays the LAN side");
        assert_eq!((s.key.src_port, s.key.dst_port), (SRV, TCP_REMOTE_PORT));

        let verdicts = feed_all(samples);
        assert_eq!(verdicts[0].dir, landscape_dpi::Direction::FromWan);
        assert_eq!(verdicts[0].class.server_name.as_deref(), Some("nas.example"));
    });
}

#[test]
fn dpi_udp_samples_first_three_datagrams() {
    with_skel_opts(true, &[UDP_NAT_PORT], &[], &[], |skel| {
        for _ in 0..5 {
            let (ret, _) =
                run(&skel.progs.tc_v4_from_lan, &udp_pkt(LAN_HOST, REMOTE_IP, LAN_PORT, 443));
            assert_eq!(ret, TC_ACT_UNSPEC);
        }
        let samples = drain_dpi_samples(skel);
        assert_eq!(samples.iter().map(|s| s.pkt_idx).collect::<Vec<_>>(), vec![0, 1, 2]);
        assert!(samples.iter().all(|s| s.stream_off.is_none() && s.key.l4_proto == PROTO_UDP));
    });
}

#[test]
fn dpi_disabled_emits_nothing() {
    with_skel(&[], &[TCP_NAT_PORT], &[], |skel| {
        let prog = &skel.progs.tc_v4_from_lan;
        run(prog, &lan_seg(100, Seg::Syn, &[]));
        let (ret, _) = run(prog, &lan_seg(101, Seg::Data, &dpi_client_hello("off.example", 0)));
        assert_eq!(ret, TC_ACT_UNSPEC);
        assert!(drain_dpi_samples(skel).is_empty());
    });
}

#[test]
fn dpi_stops_inspecting_pure_ack_stream() {
    with_skel_opts(true, &[], &[TCP_NAT_PORT], &[], |skel| {
        let lan = &skel.progs.tc_v4_from_lan;
        let isn = 100u32;
        run(lan, &lan_seg(isn, Seg::Syn, &[]));
        // Download-style flow: originator only ACKs, never sends payload.
        for _ in 0..20 {
            assert_eq!(run(lan, &lan_seg(isn + 1, Seg::Data, &[])).0, TC_ACT_UNSPEC);
        }
        // Payload after the inspection budget is no longer sampled.
        run(lan, &lan_seg(isn + 1, Seg::Data, b"late request"));
        assert!(drain_dpi_samples(skel).is_empty());

        let key = ct_key(LAN_HOST, LAN_PORT, REMOTE_IP, DPI_TCP_PORT, PROTO_TCP);
        let ct = skel.maps.napt_ct.lookup(&key, MapFlags::ANY).unwrap().unwrap();
        let off = std::mem::offset_of!(crate::tests::tc_nat4_v4_skel::types::napt_ct_value, dpi);
        let word = u64::from_ne_bytes(ct[off..off + 8].try_into().unwrap());
        assert_eq!((word >> 33) & 7, 7, "dpi.pkts == DPI_CT_DONE");
        assert_eq!((word >> 36) & 31, 16, "dpi.seen stops at DPI_MAX_INSPECT");
    });
}

// One dynamic port and one engine for both handshakes. A reused mapping
// must not allow TLS reassembly across two distinct TCP byte streams.
fn check_reopen(close: Seg, enabled: bool, complete: bool) {
    use crate::tests::helper::{map::read_unaligned, net::wait_for};
    use crate::tests::tc_nat4_v4_skel::types::napt_ct_value;
    use landscape_common::system::metric::connect::{ConnectMetric, ConnectStatusType};
    use std::time::Duration;

    const WAIT_TCP_CLOSE: u64 = 41;
    const LAN_SYN: u64 = 1;
    const BOTH_SYN: u64 = 3;

    with_skel_opts(enabled, &[], &[TCP_NAT_PORT], &[], |skel| {
        let key = ct_key(LAN_HOST, LAN_PORT, REMOTE_IP, DPI_TCP_PORT, PROTO_TCP);
        let ct = || {
            let raw = skel.maps.napt_ct.lookup(&key, MapFlags::ANY).unwrap().unwrap();
            assert_eq!(raw.len(), size_of::<napt_ct_value>());
            read_unaligned::<napt_ct_value>(&raw)
        };
        let lan = |seq, kind, data: &[u8]| {
            let (ret, out) = run(&skel.progs.tc_v4_from_lan, &lan_seg(seq, kind, data));
            assert_eq!(ret, TC_ACT_UNSPEC, "LAN seq={seq}");
            assert_eq!(parse_tcp_ports(&out), (TCP_NAT_PORT, DPI_TCP_PORT));
        };
        let wan = |seq, kind| {
            let pkt = tcp_seg(REMOTE_IP, WAN_IP, DPI_TCP_PORT, TCP_NAT_PORT, seq, kind, &[]);
            assert_eq!(run(&skel.progs.tc_v4_from_wan, &pkt).0, TC_ACT_OK);
        };
        let mut engine = landscape_dpi::DpiEngine::default();
        let first = dpi_client_hello("old.invalid", 0);
        let second = dpi_client_hello("new.example", 0);
        // Split inside SNI so using the old prefix gives an observable wrong verdict.
        let split = first.len() - ".example".len();
        lan(100, Seg::Syn, &[]);
        wan(7, Seg::SynAck);
        let created = ct().create_time;
        assert_ne!(created, 0);
        let sent = if complete { first.len() } else { split };
        let chunk = if complete { sent.div_ceil(4) } else { sent };
        for (i, part) in first[..sent].chunks(chunk).enumerate() {
            lan(101 + (i * chunk) as u32, Seg::Data, part);
        }
        let samples = drain_dpi_samples(skel);
        assert_eq!(
            samples.len(),
            if !enabled {
                0
            } else if complete {
                4
            } else {
                1
            }
        );
        assert!(samples.iter().all(|s| s.key.create_time == created));
        let initial: Vec<_> = samples.into_iter().filter_map(|s| engine.feed(s)).collect();
        if enabled && complete {
            assert_eq!(initial[0].class.server_name.as_deref(), Some("old.invalid"));
        } else {
            assert!(initial.is_empty());
        }

        if matches!(close, Seg::Fin) {
            lan(101 + sent as u32, Seg::Fin, &[]);
        }
        wan(8, close);
        wait_for("fast close", Duration::from_millis(800), || ct().status == WAIT_TCP_CLOSE);
        let closed = ct();
        for attempt in 1..=2 {
            lan(9000, Seg::Syn, &[]); // fresh SYN, then retransmission
            let state = ct();
            assert_eq!((state.status, state.tcp_flags), (CT_ACTIVE, LAN_SYN));
            assert_eq!(state.create_time, created);
            assert_eq!(state.egress_packets, closed.egress_packets + attempt);
            assert_eq!(state.from_wan_gen, closed.from_wan_gen);
            let index = from_wan_index(PROTO_TCP, TCP_NAT_PORT).to_ne_bytes();
            let raw = skel.maps.napt_from_wan.lookup(&index, MapFlags::ANY).unwrap().unwrap();
            assert_eq!(parse_wan_value(&raw).state_ref, (STATE_ACTIVE << STATE_SHIFT) | 1);
        }
        assert!(drain_dpi_samples(skel).is_empty());
        wan(70, Seg::SynAck);
        assert_eq!(ct().tcp_flags, BOTH_SYN);
        lan(9001, Seg::Data, &second[..split]);
        lan(9001 + split as u32, Seg::Data, &second[split..]);
        let current = ct();
        assert_eq!(current.ingress_packets, closed.ingress_packets + 1);
        assert_eq!(current.egress_packets, closed.egress_packets + 4);

        // The rearmed timer reports cumulative accounting for this CT.
        let mut reported = false;
        let mut builder = libbpf_rs::RingBufferBuilder::new();
        builder
            .add(&skel.maps.nat_metric_events, |raw| {
                let event = ConnectMetric::try_from(raw).unwrap();
                if event.status_type() == ConnectStatusType::Active
                    && event.create_time == created
                    && event.egress_packets == current.egress_packets
                    && event.egress_bytes == current.egress_bytes
                    && event.ingress_packets == current.ingress_packets
                    && event.ingress_bytes == current.ingress_bytes
                {
                    reported = true;
                }
                0
            })
            .unwrap();
        let ring = builder.build().unwrap();
        wait_for("rearmed report timer", Duration::from_secs(2), || ct().status != CT_ACTIVE);
        ring.consume().unwrap();
        drop(ring);
        assert!(reported);

        let samples = drain_dpi_samples(skel);
        if !enabled {
            assert!(samples.is_empty());
            return;
        }
        for sample in &samples {
            let offset = sample.stream_off.unwrap() as usize;
            assert_eq!(sample.data, second[offset..offset + sample.data.len()]);
        }
        let offsets: Vec<_> = samples.iter().map(|s| (s.pkt_idx, s.stream_off)).collect();
        let verdicts: Vec<_> = samples.into_iter().filter_map(|s| engine.feed(s)).collect();
        assert_eq!(
            verdicts.first().and_then(|v| v.class.server_name.as_deref()),
            Some("new.example"),
            "second handshake, samples={offsets:?}"
        );
        assert_eq!(offsets, [(0, Some(0)), (1, Some(split as u32))]);
    });
}

#[test]
fn reopen_fin_dpi_disabled() {
    check_reopen(Seg::Fin, false, true);
}

#[test]
fn reopen_rst_dpi_disabled() {
    check_reopen(Seg::Rst, false, false);
}

#[test]
fn reopen_fin_dpi_complete() {
    check_reopen(Seg::Fin, true, true);
}

#[test]
fn reopen_rst_dpi_complete() {
    check_reopen(Seg::Rst, true, true);
}

#[test]
fn reopen_fin_dpi_partial() {
    check_reopen(Seg::Fin, true, false);
}

#[test]
fn reopen_rst_dpi_partial() {
    check_reopen(Seg::Rst, true, false);
}

#[test]
fn reopen_control_retransmitted_syn_preserves_partial_hello() {
    with_skel_opts(true, &[], &[TCP_NAT_PORT], &[], |skel| {
        let lan = &skel.progs.tc_v4_from_lan;
        let syn = lan_seg(100, Seg::Syn, &[]);
        let hello = dpi_client_hello("same.example", 0);
        let (head, tail) = hello.split_at(32);
        assert_eq!(run(lan, &syn).0, TC_ACT_UNSPEC);
        let synack = tcp_seg(REMOTE_IP, WAN_IP, DPI_TCP_PORT, TCP_NAT_PORT, 7, Seg::SynAck, &[]);
        assert_eq!(run(&skel.progs.tc_v4_from_wan, &synack).0, TC_ACT_OK);
        assert_eq!(run(lan, &lan_seg(101, Seg::Data, head)).0, TC_ACT_UNSPEC);
        // Delayed duplicate without FIN or RST must not restart the sampler.
        assert_eq!(run(lan, &syn).0, TC_ACT_UNSPEC);
        assert_eq!(run(lan, &lan_seg(133, Seg::Data, tail)).0, TC_ACT_UNSPEC);
        let samples = drain_dpi_samples(skel);
        assert_eq!(samples.len(), 2);
        assert_eq!(samples[0].key, samples[1].key);
        assert_eq!((samples[1].pkt_idx, samples[1].stream_off), (1, Some(32)));
        let verdicts = feed_all(samples);
        assert_eq!(verdicts.len(), 1);
        assert_eq!(verdicts[0].class.server_name.as_deref(), Some("same.example"));
    });
}

// Covers concurrent TC/XDP SYN reopen racing on the same ISN followed by
// sequential TC data classification; full packet+timer interleaving is outside
// the scope of this single test.
#[test]
fn dpi_same_isn_reopens_once_across_tc_and_xdp() {
    use crate::skel::xdp_nat4_v4::XdpNat4V4SkelBuilder;
    use std::os::fd::AsFd;
    use std::sync::Barrier;

    with_skel_opts(true, &[], &[TCP_NAT_PORT], &[], |tc| {
        let mut object = MaybeUninit::uninit();
        let mut open = XdpNat4V4SkelBuilder::default().open(&mut object).unwrap();
        {
            let xdp_rodata = open.maps.rodata_data.as_deref_mut().unwrap();
            xdp_rodata.land_nat_external_addr = u32::from_ne_bytes(WAN_IP.octets());
            xdp_rodata.dpi_enabled = true;
        }
        open.maps.napt_ct.reuse_fd(tc.maps.napt_ct.as_fd()).unwrap();
        open.maps.napt_from_lan.reuse_fd(tc.maps.napt_from_lan.as_fd()).unwrap();
        open.maps.napt_from_wan.reuse_fd(tc.maps.napt_from_wan.as_fd()).unwrap();
        let xdp = open.load().unwrap();
        let lan = &tc.progs.tc_v4_from_lan;
        let syn = lan_seg(100, Seg::Syn, &[]);
        let rst = tcp_seg(REMOTE_IP, WAN_IP, DPI_TCP_PORT, TCP_NAT_PORT, 7, Seg::Rst, &[]);
        let key = ct_key(LAN_HOST, LAN_PORT, REMOTE_IP, DPI_TCP_PORT, PROTO_TCP);
        assert_eq!(run(lan, &syn).0, TC_ACT_UNSPEC);
        let created = ct_create_time(tc, &key);
        let mut engine = landscape_dpi::DpiEngine::default();
        for generation in 0..=16 {
            if generation != 0 {
                assert_eq!(run(&tc.progs.tc_v4_from_wan, &rst).0, TC_ACT_OK);
                // First force XDP alone to reopen. Then race two identical SYNs.
                let gate = Barrier::new(if generation == 1 { 1 } else { 2 });
                let fd = lan.as_fd().as_raw_fd();
                std::thread::scope(|scope| {
                    if generation > 1 {
                        scope.spawn(|| {
                            let mut opts = libbpf_sys::bpf_test_run_opts {
                                sz: size_of::<libbpf_sys::bpf_test_run_opts>() as _,
                                data_in: syn.as_ptr().cast(),
                                data_size_in: syn.len() as _,
                                ..Default::default()
                            };
                            gate.wait();
                            // SAFETY: the scoped thread borrows the packet and the live TC fd.
                            let rc = unsafe { libbpf_sys::bpf_prog_test_run_opts(fd, &mut opts) };
                            assert_eq!(rc, 0);
                            assert_eq!(opts.retval as i32, TC_ACT_UNSPEC);
                        });
                    }
                    gate.wait();
                    let (action, translated) = run(&xdp.progs.egress_nat_v4_v4, &syn);
                    assert_eq!(action, 2);
                    assert_eq!(parse_tcp_ports(&translated), (TCP_NAT_PORT, DPI_TCP_PORT));
                });
            }
            let name = format!("stream{generation}.example");
            let hello = dpi_client_hello(&name, 0);
            assert_eq!(run(lan, &lan_seg(101, Seg::Data, &hello)).0, TC_ACT_UNSPEC);
            let samples = drain_dpi_samples(tc);
            assert_eq!(samples.len(), 1);
            let s = &samples[0];
            assert_eq!((s.key.create_time, s.key.generation), (created, Some(generation)));
            assert_eq!((s.pkt_idx, s.stream_off), (0, Some(0)));
            let verdict = engine.feed(samples.into_iter().next().unwrap()).unwrap();
            assert_eq!(verdict.class.server_name, Some(name));
        }
    });
}

#[test]
fn dpi_static_wan_ct_can_reopen_from_lan_without_flipping_accounting() {
    use crate::tests::helper::map::read_unaligned;
    use crate::tests::tc_nat4_v4_skel::types::napt_ct_value;
    with_skel_opts(true, &[], &[], &[], |tc| {
        seed_static(tc, PROTO_TCP, LAN_HOST, LAN_PORT, TCP_NAT_PORT);
        let key = ct_key(LAN_HOST, LAN_PORT, REMOTE_IP, DPI_TCP_PORT, PROTO_TCP);
        let ct = || {
            let raw = tc.maps.napt_ct.lookup(&key, MapFlags::ANY).unwrap().unwrap();
            read_unaligned::<napt_ct_value>(&raw)
        };
        let wan = |seq, kind, data: &[u8]| {
            let pkt = tcp_seg(REMOTE_IP, WAN_IP, DPI_TCP_PORT, TCP_NAT_PORT, seq, kind, data);
            assert_eq!(run(&tc.progs.tc_v4_from_wan, &pkt).0, TC_ACT_OK);
        };
        wan(100, Seg::Syn, &[]);
        wan(101, Seg::Data, b"old");
        let before = ct();
        wan(104, Seg::Rst, &[]);
        let lan = &tc.progs.tc_v4_from_lan;
        assert_eq!(run(lan, &lan_seg(100, Seg::Syn, &[])).0, TC_ACT_UNSPEC);
        wan(7, Seg::SynAck, &[]);
        wan(8, Seg::Data, b"reply");
        assert_eq!(run(lan, &lan_seg(101, Seg::Data, b"new")).0, TC_ACT_UNSPEC);
        let after = ct();
        assert_eq!((after.create_time, after.gress), (before.create_time, before.gress));
        let samples = drain_dpi_samples(tc);
        assert_eq!(samples.len(), 2);
        assert_eq!(samples[0].dir, landscape_dpi::Direction::FromWan);
        assert_eq!(samples[1].dir, landscape_dpi::Direction::FromLan);
        assert_eq!(samples[1].key.generation, Some(1));
        assert_eq!(samples[1].data, b"new");
        assert_eq!((samples[1].pkt_idx, samples[1].stream_off), (0, Some(0)));
    });
}

fn ct_dpi_word(skel: &TcNat4V4Skel<'_>, key: &[u8]) -> u64 {
    let ct = skel.maps.napt_ct.lookup(key, MapFlags::ANY).unwrap().unwrap();
    let off = std::mem::offset_of!(crate::tests::tc_nat4_v4_skel::types::napt_ct_value, dpi);
    u64::from_ne_bytes(ct[off..off + 8].try_into().unwrap())
}

fn run_xdp(prog: &ProgramMut<'_>, pkt: &[u8]) -> (i32, Vec<u8>) {
    // Ingress static NAT prepends xdp_pipe_meta via bpf_xdp_adjust_meta, which
    // BPF_PROG_TEST_RUN copies before the packet bytes into data_out.
    let mut out = vec![0u8; pkt.len() + 64];
    let input = ProgramInput {
        data_in: Some(pkt),
        data_out: Some(&mut out),
        ..Default::default()
    };
    let res = prog.test_run(input).expect("xdp test_run failed");
    let bytes = res.data.expect("xdp data_out");
    let meta_prefix = bytes.len().saturating_sub(pkt.len());
    (res.return_value as i32, bytes[meta_prefix..].to_vec())
}

#[test]
fn xdp_dpi_disabled_skips_isn_anchor_and_reopen_generation() {
    use crate::skel::xdp_nat4_v4::XdpNat4V4SkelBuilder;
    use crate::tests::helper::map::read_unaligned;
    use crate::tests::tc_nat4_v4_skel::types::napt_ct_value;
    use std::os::fd::AsFd;

    const XDP_PASS: i32 = 2;
    const LAN_SYN: u64 = 1;
    const STATIC_SRV: u16 = 8443;
    const STATIC_EXT: u16 = 48443;

    with_skel_opts(false, &[], &[TCP_NAT_PORT], &[], |tc| {
        seed_static(tc, PROTO_TCP, LAN_HOST, STATIC_SRV, STATIC_EXT);

        let mut object = MaybeUninit::uninit();
        let mut open = XdpNat4V4SkelBuilder::default().open(&mut object).unwrap();
        {
            let xdp_rodata = open.maps.rodata_data.as_deref_mut().unwrap();
            xdp_rodata.land_nat_external_addr = u32::from_ne_bytes(WAN_IP.octets());
            xdp_rodata.dpi_enabled = false;
        }
        open.maps.napt_tcp_ports.reuse_fd(tc.maps.napt_tcp_ports.as_fd()).unwrap();
        open.maps.napt_ct.reuse_fd(tc.maps.napt_ct.as_fd()).unwrap();
        open.maps.napt_from_lan.reuse_fd(tc.maps.napt_from_lan.as_fd()).unwrap();
        open.maps.napt_from_wan.reuse_fd(tc.maps.napt_from_wan.as_fd()).unwrap();
        let xdp = open.load().unwrap();

        // 1. Dynamic LAN initial SYN through XDP must leave ct->dpi.word untouched.
        let dyn_key = ct_key(LAN_HOST, LAN_PORT, REMOTE_IP, DPI_TCP_PORT, PROTO_TCP);
        let (act, out) = run_xdp(&xdp.progs.egress_nat_v4_v4, &lan_seg(0x1122_3344, Seg::Syn, &[]));
        assert_eq!(act, XDP_PASS);
        assert_eq!(parse_tcp_ports(&out), (TCP_NAT_PORT, DPI_TCP_PORT));
        assert_eq!(ct_dpi_word(tc, &dyn_key), 0, "XDP SYN must not anchor ISN when DPI is off");

        let synack = tcp_seg(REMOTE_IP, WAN_IP, DPI_TCP_PORT, TCP_NAT_PORT, 7, Seg::SynAck, &[]);
        assert_eq!(run_xdp(&xdp.progs.ingress_nat_v4_v4, &synack).0, XDP_PASS);
        let hello = dpi_client_hello("disabled.example", 0);
        assert_eq!(
            run(&tc.progs.tc_v4_from_lan, &lan_seg(0x1122_3345, Seg::Data, &hello)).0,
            TC_ACT_UNSPEC
        );
        assert_eq!(ct_dpi_word(tc, &dyn_key), 0);
        assert!(drain_dpi_samples(tc).is_empty());

        // 2. RST -> LAN SYN reopen through XDP still reopens CT cleanly without touching DPI state.
        let rst = tcp_seg(REMOTE_IP, WAN_IP, DPI_TCP_PORT, TCP_NAT_PORT, 8, Seg::Rst, &[]);
        assert_eq!(run_xdp(&xdp.progs.ingress_nat_v4_v4, &rst).0, XDP_PASS);
        let (act, out) = run_xdp(&xdp.progs.egress_nat_v4_v4, &lan_seg(0x5566_7788, Seg::Syn, &[]));
        assert_eq!(act, XDP_PASS);
        assert_eq!(parse_tcp_ports(&out), (TCP_NAT_PORT, DPI_TCP_PORT));
        let raw = tc.maps.napt_ct.lookup(&dyn_key, MapFlags::ANY).unwrap().unwrap();
        let ct = read_unaligned::<napt_ct_value>(&raw);
        assert_eq!((ct.status, ct.tcp_flags), (CT_ACTIVE, LAN_SYN));
        assert_eq!(
            ct_dpi_word(tc, &dyn_key),
            0,
            "XDP reopen must not bump generation or anchor ISN when DPI is off"
        );

        // 3. Static WAN initial SYN through XDP also leaves ct->dpi.word untouched.
        let static_key = ct_key(LAN_HOST, STATIC_SRV, REMOTE_IP, TCP_REMOTE_PORT, PROTO_TCP);
        let wan_syn =
            tcp_seg(REMOTE_IP, WAN_IP, TCP_REMOTE_PORT, STATIC_EXT, 0x99aa_bbcc, Seg::Syn, &[]);
        let (act, out) = run_xdp(&xdp.progs.ingress_nat_v4_v4, &wan_syn);
        assert_eq!(act, XDP_PASS);
        assert_eq!(parse_tcp_ports(&out), (TCP_REMOTE_PORT, STATIC_SRV));
        assert_eq!(ct_dpi_word(tc, &static_key), 0);
    });
}

#[test]
fn xdp_dpi_enabled_anchors_initial_syn_for_tc_sampling() {
    use crate::skel::xdp_nat4_v4::XdpNat4V4SkelBuilder;
    use std::os::fd::AsFd;

    const XDP_PASS: i32 = 2;
    const DPI_CT_HAS_ISN: u64 = 1 << 32;
    const STATIC_SRV: u16 = 8443;
    const STATIC_EXT: u16 = 48443;

    with_skel_opts(true, &[], &[TCP_NAT_PORT], &[], |tc| {
        seed_static(tc, PROTO_TCP, LAN_HOST, STATIC_SRV, STATIC_EXT);

        let mut object = MaybeUninit::uninit();
        let mut open = XdpNat4V4SkelBuilder::default().open(&mut object).unwrap();
        {
            let xdp_rodata = open.maps.rodata_data.as_deref_mut().unwrap();
            xdp_rodata.land_nat_external_addr = u32::from_ne_bytes(WAN_IP.octets());
            xdp_rodata.dpi_enabled = true;
        }
        open.maps.napt_tcp_ports.reuse_fd(tc.maps.napt_tcp_ports.as_fd()).unwrap();
        open.maps.napt_ct.reuse_fd(tc.maps.napt_ct.as_fd()).unwrap();
        open.maps.napt_from_lan.reuse_fd(tc.maps.napt_from_lan.as_fd()).unwrap();
        open.maps.napt_from_wan.reuse_fd(tc.maps.napt_from_wan.as_fd()).unwrap();
        let xdp = open.load().unwrap();

        // 1. Dynamic LAN SYN via XDP anchors ISN so follow-up TC data starts at stream_off=0.
        let lan_isn = 0x1122_3344u32;
        let dyn_key = ct_key(LAN_HOST, LAN_PORT, REMOTE_IP, DPI_TCP_PORT, PROTO_TCP);
        let (act, out) = run_xdp(&xdp.progs.egress_nat_v4_v4, &lan_seg(lan_isn, Seg::Syn, &[]));
        assert_eq!(act, XDP_PASS);
        assert_eq!(parse_tcp_ports(&out), (TCP_NAT_PORT, DPI_TCP_PORT));
        assert_eq!(ct_dpi_word(tc, &dyn_key), DPI_CT_HAS_ISN | u64::from(lan_isn));

        let synack = tcp_seg(REMOTE_IP, WAN_IP, DPI_TCP_PORT, TCP_NAT_PORT, 7, Seg::SynAck, &[]);
        assert_eq!(run_xdp(&xdp.progs.ingress_nat_v4_v4, &synack).0, XDP_PASS);
        let hello = dpi_client_hello("xdp-lan.example", 0);
        assert_eq!(
            run(&tc.progs.tc_v4_from_lan, &lan_seg(lan_isn + 1, Seg::Data, &hello)).0,
            TC_ACT_UNSPEC
        );
        let samples = drain_dpi_samples(tc);
        assert_eq!(samples.len(), 1);
        assert_eq!((samples[0].stream_off, samples[0].key.generation), (Some(0), Some(0)));
        let verdicts = feed_all(samples);
        assert_eq!(verdicts[0].class.server_name.as_deref(), Some("xdp-lan.example"));

        // 2. Static WAN SYN via XDP anchors ISN so follow-up TC WAN data starts at stream_off=0.
        let wan_isn = 0x5566_7788u32;
        let static_key = ct_key(LAN_HOST, STATIC_SRV, REMOTE_IP, TCP_REMOTE_PORT, PROTO_TCP);
        let wan_syn =
            tcp_seg(REMOTE_IP, WAN_IP, TCP_REMOTE_PORT, STATIC_EXT, wan_isn, Seg::Syn, &[]);
        let (act, out) = run_xdp(&xdp.progs.ingress_nat_v4_v4, &wan_syn);
        assert_eq!(act, XDP_PASS);
        assert_eq!(parse_tcp_ports(&out), (TCP_REMOTE_PORT, STATIC_SRV));
        assert_eq!(ct_dpi_word(tc, &static_key), DPI_CT_HAS_ISN | u64::from(wan_isn));

        let req = b"GET / HTTP/1.1\r\nHost: xdp-wan.example\r\n\r\n";
        let wan_data =
            tcp_seg(REMOTE_IP, WAN_IP, TCP_REMOTE_PORT, STATIC_EXT, wan_isn + 1, Seg::Data, req);
        assert_eq!(run(&tc.progs.tc_v4_from_wan, &wan_data).0, TC_ACT_OK);
        let samples = drain_dpi_samples(tc);
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].dir, landscape_dpi::Direction::FromWan);
        assert_eq!((samples[0].stream_off, samples[0].key.generation), (Some(0), Some(0)));
        let verdicts = feed_all(samples);
        assert_eq!(verdicts[0].class.server_name.as_deref(), Some("xdp-wan.example"));
    });
}
