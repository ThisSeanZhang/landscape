use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd};

use etherparse::PacketBuilder;
use libbpf_rs::{
    MapCore, MapFlags, ProgramInput,
    skel::{OpenSkel, SkelBuilder as _},
};
use zerocopy::IntoBytes;

use crate::chain::wan_ctrl::VlanEncap;
use crate::skel::tc_firewall::TcFirewallSkelBuilder;
use crate::skel::tc_wan_egress_exit::TcWanEgressExitSkel;
use crate::skel::tc_wan_egress_root::TcWanEgressRootSkelBuilder;
use crate::skel::tc_wan_pppoe_exit::TcWanPppoeExitSkel;
use crate::skel::tc_wan_pppoe_exit::types::pppoe_egress_tmpl;
use crate::tests::TestSkb;
use crate::tests::helper::map::{skip_route_and_stage_mark, skip_route_mark};

const SESSION_ID: u16 = 0x2233;

fn default_tmpl(session_id: u16) -> pppoe_egress_tmpl {
    pppoe_egress_tmpl {
        dmac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        smac: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
        eth_proto: 0x8864u16.to_be(),
        ver_type: 0x11,
        code: 0x00,
        session_id: session_id.to_be(),
        ..Default::default()
    }
}

fn load_pppoe_exit_with_config(
    tmpl: pppoe_egress_tmpl,
    mtu: u16,
    vlan: VlanEncap,
) -> TcWanPppoeExitSkel<'static> {
    // The open object must outlive the loaded skeleton; leak it for the
    // test's lifetime.
    let object = Box::leak(Box::new(MaybeUninit::uninit()));
    let mut open =
        crate::skel::tc_wan_pppoe_exit::TcWanPppoeExitSkelBuilder::default().open(object).unwrap();
    let rodata = open.maps.rodata_data.as_deref_mut().unwrap();
    rodata.pppoe_tmpl = tmpl;
    rodata.pppoe_mtu = mtu;
    rodata.vlan_cfg.layers = vlan.layers();
    rodata.vlan_cfg.outer_tpid = vlan.outer_tpid_be();
    rodata.vlan_cfg.outer_tci = vlan.outer_tci_be();
    rodata.vlan_cfg.inner_tci = vlan.inner_tci_be();
    open.load().unwrap()
}

fn load_pppoe_exit_with_mtu(tmpl: pppoe_egress_tmpl, mtu: u16) -> TcWanPppoeExitSkel<'static> {
    load_pppoe_exit_with_config(tmpl, mtu, VlanEncap::None)
}

fn load_pppoe_exit(tmpl: pppoe_egress_tmpl) -> TcWanPppoeExitSkel<'static> {
    load_pppoe_exit_with_mtu(tmpl, 1492)
}

fn load_plain_exit() -> TcWanEgressExitSkel<'static> {
    let object = Box::leak(Box::new(MaybeUninit::uninit()));
    crate::skel::tc_wan_egress_exit::TcWanEgressExitSkelBuilder::default()
        .open(object)
        .unwrap()
        .load()
        .unwrap()
}

fn build_ipv4_packet_to(dst: [u8; 4]) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
    )
    .ipv4([10, 0, 0, 1], dst, 64)
    .tcp(12345, 443, 0x1000_0000, 8192)
    .syn();
    let payload = [0x11, 0x22, 0x33];
    let mut packet = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut packet, &payload).unwrap();
    packet
}

fn build_ipv4_packet() -> Vec<u8> {
    build_ipv4_packet_to([10, 0, 0, 2])
}

fn build_ipv6_packet() -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
    )
    .ipv6(
        [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        64,
    )
    .tcp(12345, 443, 0x1000_0000, 8192)
    .syn();
    let payload = [0x11, 0x22, 0x33];
    let mut packet = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut packet, &payload).unwrap();
    packet
}

fn build_ipv4_udp_packet(payload_len: usize) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
    )
    .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
    .udp(12345, 443);
    let payload = vec![0x5Au8; payload_len];
    let mut packet = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut packet, &payload).unwrap();
    packet
}

fn build_ipv6_udp_packet(payload_len: usize) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
    )
    .ipv6(
        [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        64,
    )
    .udp(12345, 443);
    let payload = vec![0xA5u8; payload_len];
    let mut packet = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut packet, &payload).unwrap();
    packet
}

const TEST_IPV6_SRC: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const TEST_IPV6_DST: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

fn ipv6_udp_checksum(
    src: [u8; 16],
    dst: [u8; 16],
    src_port: u16,
    dst_port: u16,
    udp_payload: &[u8],
) -> u16 {
    let udp_len = (8 + udp_payload.len()) as u16;
    let mut pseudo = [0u8; 40];
    pseudo[0..16].copy_from_slice(&src);
    pseudo[16..32].copy_from_slice(&dst);
    pseudo[32..36].copy_from_slice(&u32::from(udp_len).to_be_bytes());
    pseudo[39] = 17; // IPPROTO_UDP

    let mut udp_hdr = [0u8; 8];
    udp_hdr[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp_hdr[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp_hdr[4..6].copy_from_slice(&udp_len.to_be_bytes());

    let mut sum: u32 = 0;
    let mut carry: Option<u8> = None;
    for chunk in [&pseudo[..], &udp_hdr[..], udp_payload] {
        let mut idx = 0;
        if let Some(prev) = carry.take() {
            if let Some(&b) = chunk.first() {
                sum += u32::from(u16::from_be_bytes([prev, b]));
                idx = 1;
            } else {
                carry = Some(prev);
            }
        }
        while idx + 1 < chunk.len() {
            sum += u32::from(u16::from_be_bytes([chunk[idx], chunk[idx + 1]]));
            idx += 2;
        }
        if idx < chunk.len() {
            carry = Some(chunk[idx]);
        }
    }
    if let Some(last) = carry {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    // RFC 8200 §8.1: IPv6 UDP checksum 0x0000 is transmitted as 0xFFFF.
    if csum == 0 { 0xffff } else { csum }
}

fn build_ipv6_hopopts_udp_packet(payload_len: usize) -> Vec<u8> {
    let payload = vec![0x3Cu8; payload_len];
    let udp_len = (8 + payload_len) as u16;
    let udp_csum = ipv6_udp_checksum(TEST_IPV6_SRC, TEST_IPV6_DST, 12345, 443, &payload);
    let ip6_payload_len = (8 + udp_len as usize) as u16;
    let mut pkt = Vec::with_capacity(14 + 40 + 8 + 8 + payload_len);
    // Ethernet header: dst, src, EtherType 0x86DD
    pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    pkt.extend_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    pkt.extend_from_slice(&0x86DDu16.to_be_bytes());
    // IPv6 header: version=6, next_header=0 (Hop-by-Hop)
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&ip6_payload_len.to_be_bytes());
    pkt.push(0); // Hop-by-Hop Options
    pkt.push(64); // hop limit
    pkt.extend_from_slice(&TEST_IPV6_SRC);
    pkt.extend_from_slice(&TEST_IPV6_DST);
    // Hop-by-Hop extension header (8 bytes): next_header=17 (UDP), hdrlen=0 (8 bytes)
    pkt.extend_from_slice(&[17, 0, 1, 4, 0, 0, 0, 0]);
    // UDP header + payload
    pkt.extend_from_slice(&12345u16.to_be_bytes());
    pkt.extend_from_slice(&443u16.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&udp_csum.to_be_bytes());
    pkt.extend_from_slice(&payload);
    pkt
}

/// Build an RFC 8200 §4.1-compliant IPv6 extension-header chain (avoiding
/// RFC 5095-deprecated Routing Header Type 0):
/// IPv6 -> Hop-by-Hop (0) -> Destination Options (60) -> UDP (17).
fn build_ipv6_rfc8200_ext_chain_udp_packet(payload_len: usize) -> Vec<u8> {
    let payload = vec![0x6Au8; payload_len];
    let udp_len = (8 + payload_len) as u16;
    let udp_csum = ipv6_udp_checksum(TEST_IPV6_SRC, TEST_IPV6_DST, 12345, 443, &payload);
    let ip6_payload_len = (16 + udp_len as usize) as u16;
    let mut pkt = Vec::with_capacity(14 + 40 + 16 + 8 + payload_len);
    pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    pkt.extend_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    pkt.extend_from_slice(&0x86DDu16.to_be_bytes());
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&ip6_payload_len.to_be_bytes());
    pkt.push(0); // Hop-by-Hop Options
    pkt.push(64);
    pkt.extend_from_slice(&TEST_IPV6_SRC);
    pkt.extend_from_slice(&TEST_IPV6_DST);
    // Hop-by-Hop (8B): Next Header = 60 (Destination Options), PadN(4)
    pkt.extend_from_slice(&[60, 0, 1, 4, 0, 0, 0, 0]);
    // Destination Options (8B): Next Header = 17 (UDP), PadN(4)
    pkt.extend_from_slice(&[17, 0, 1, 4, 0, 0, 0, 0]);
    // UDP header + payload
    pkt.extend_from_slice(&12345u16.to_be_bytes());
    pkt.extend_from_slice(&443u16.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&udp_csum.to_be_bytes());
    pkt.extend_from_slice(&payload);
    pkt
}

/// Build an RFC 8200 §4.5-compliant non-overlapping 2-fragment IPv6 UDP datagram:
/// - First fragment (M=1, offset=0): 8B UDP hdr (full datagram len & valid non-zero checksum)
///   + `first_payload_len` bytes, with `(8 + first_payload_len) % 8 == 0`.
/// - Second fragment (M=0, offset=(8 + first_payload_len)/8): remaining `second_payload_len` bytes.
fn build_ipv6_rfc8200_udp_fragment_pair(
    first_payload_len: usize,
    second_payload_len: usize,
) -> (Vec<u8>, Vec<u8>) {
    let first_frag_body_len = 8 + first_payload_len;
    assert_eq!(
        first_frag_body_len % 8,
        0,
        "RFC 8200 §4.5 requires M=1 fragmentable payload ({first_frag_body_len}B) to be a multiple of 8"
    );
    let total_payload_len = first_payload_len + second_payload_len;
    let full_payload: Vec<u8> =
        (0..total_payload_len).map(|i| ((i * 5 + 3) & 0xff) as u8).collect();
    let full_udp_len = (8 + total_payload_len) as u16;
    let udp_csum = ipv6_udp_checksum(TEST_IPV6_SRC, TEST_IPV6_DST, 12345, 443, &full_payload);
    assert_ne!(udp_csum, 0, "RFC 8200 §8.1 forbids zero IPv6 UDP checksum");

    let build_frag = |frag_offset_units: u16, more_frags: bool, frag_body: &[u8]| -> Vec<u8> {
        let ip6_payload_len = (8 + frag_body.len()) as u16;
        let mut pkt = Vec::with_capacity(14 + 40 + 8 + frag_body.len());
        pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        pkt.extend_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        pkt.extend_from_slice(&0x86DDu16.to_be_bytes());
        pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        pkt.extend_from_slice(&ip6_payload_len.to_be_bytes());
        pkt.push(44); // Fragment header
        pkt.push(64);
        pkt.extend_from_slice(&TEST_IPV6_SRC);
        pkt.extend_from_slice(&TEST_IPV6_DST);
        let frag_off_field = (frag_offset_units << 3) | u16::from(more_frags);
        pkt.push(17); // Next Header = UDP
        pkt.push(0); // Reserved
        pkt.extend_from_slice(&frag_off_field.to_be_bytes());
        pkt.extend_from_slice(&0x1234_5678u32.to_be_bytes());
        pkt.extend_from_slice(frag_body);
        pkt
    };

    let mut frag1_body = Vec::with_capacity(first_frag_body_len);
    frag1_body.extend_from_slice(&12345u16.to_be_bytes());
    frag1_body.extend_from_slice(&443u16.to_be_bytes());
    frag1_body.extend_from_slice(&full_udp_len.to_be_bytes());
    frag1_body.extend_from_slice(&udp_csum.to_be_bytes());
    frag1_body.extend_from_slice(&full_payload[..first_payload_len]);

    let frag2_offset_units = (first_frag_body_len / 8) as u16;
    let frag1 = build_frag(0, true, &frag1_body);
    let frag2 = build_frag(frag2_offset_units, false, &full_payload[first_payload_len..]);
    (frag1, frag2)
}

fn build_ipv6_atomic_frag_udp_packet(payload_len: usize) -> Vec<u8> {
    let payload = vec![0x5Du8; payload_len];
    let udp_len = (8 + payload_len) as u16;
    let udp_csum = ipv6_udp_checksum(TEST_IPV6_SRC, TEST_IPV6_DST, 12345, 443, &payload);
    assert_ne!(udp_csum, 0, "RFC 8200 §8.1 forbids zero IPv6 UDP checksum");
    let ip6_payload_len = (8 + 8 + payload_len) as u16;
    let mut pkt = Vec::with_capacity(14 + 40 + 8 + 8 + payload_len);
    pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    pkt.extend_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    pkt.extend_from_slice(&0x86DDu16.to_be_bytes());
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&ip6_payload_len.to_be_bytes());
    pkt.push(44); // Fragment header
    pkt.push(64);
    pkt.extend_from_slice(&TEST_IPV6_SRC);
    pkt.extend_from_slice(&TEST_IPV6_DST);
    pkt.push(17); // Next Header = UDP
    pkt.push(0);
    pkt.extend_from_slice(&0u16.to_be_bytes()); // offset=0, M=0 (atomic fragment)
    pkt.extend_from_slice(&0x1234_5679u32.to_be_bytes());
    pkt.extend_from_slice(&12345u16.to_be_bytes());
    pkt.extend_from_slice(&443u16.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&udp_csum.to_be_bytes());
    pkt.extend_from_slice(&payload);
    pkt
}

fn run_prog(prog: &libbpf_rs::ProgramMut<'_>, pkt: &[u8]) -> (i32, Vec<u8>) {
    // Room for the +8 encap when PPPoE is enabled.
    let mut out = vec![0u8; pkt.len() + 8];
    let ret = prog
        .test_run(ProgramInput {
            data_in: Some(pkt),
            data_out: Some(&mut out),
            ..Default::default()
        })
        .expect("test_run TC chain exit")
        .return_value as i32;
    (ret, out)
}

fn build_ipv4_tcp_packet(payload_len: usize, with_timestamps: bool) -> Vec<u8> {
    let tcp_hdr_len = if with_timestamps { 32usize } else { 20usize };
    let ip_total_len = (20 + tcp_hdr_len + payload_len) as u16;
    let mut pkt = Vec::with_capacity(14 + ip_total_len as usize);
    // Ethernet header
    pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    pkt.extend_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    pkt.extend_from_slice(&0x0800u16.to_be_bytes());
    // IPv4 header
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&ip_total_len.to_be_bytes());
    pkt.extend_from_slice(&0x1234u16.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes()); // DF
    pkt.push(64);
    pkt.push(6); // IPPROTO_TCP
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&[10, 0, 0, 1]);
    pkt.extend_from_slice(&[10, 0, 0, 2]);
    // TCP header
    pkt.extend_from_slice(&12345u16.to_be_bytes());
    pkt.extend_from_slice(&443u16.to_be_bytes());
    pkt.extend_from_slice(&0x1000_0000u32.to_be_bytes());
    pkt.extend_from_slice(&0x2000_0000u32.to_be_bytes());
    let doff = (tcp_hdr_len / 4) as u8;
    pkt.push(doff << 4);
    pkt.push(0x18); // PSH | ACK
    pkt.extend_from_slice(&8192u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    if with_timestamps {
        // NOP, NOP, Timestamps (kind=8, len=10, 8 bytes tsval/tsecr)
        pkt.extend_from_slice(&[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2]);
    }
    pkt.resize(pkt.len() + payload_len, 0x7Eu8);
    pkt
}

fn run_prog_with_ctx_len(
    prog: &libbpf_rs::ProgramMut<'_>,
    pkt: &[u8],
    mut ctx: TestSkb,
) -> (i32, Vec<u8>, usize) {
    // Room for +8B PPPoE plus up to +8B VLAN tags.
    let mut out = vec![0u8; pkt.len() + 16];
    let output = prog
        .test_run(ProgramInput {
            data_in: Some(pkt),
            data_out: Some(&mut out),
            context_in: Some(ctx.as_mut_bytes()),
            ..Default::default()
        })
        .expect("test_run TC chain exit with ctx");
    let out_len = output.data.map_or(0, |d| d.len());
    (output.return_value as i32, out, out_len)
}

#[test]
fn pppoe_egress_ipv4_adds_pppoe_header() {
    let exit = load_pppoe_exit(default_tmpl(SESSION_ID));
    let plain_pkt = build_ipv4_packet();

    let (ret, output) = run_prog(&exit.progs.tc_wan_pppoe_exit_redirect, &plain_pkt);

    assert_eq!(ret, -1);
    assert_eq!(output[12], 0x88);
    assert_eq!(output[13], 0x64);
    assert_eq!(output[14], 0x11);
    assert_eq!(output[15], 0x00);
    assert_eq!(output[16], (SESSION_ID >> 8) as u8);
    assert_eq!(output[17], SESSION_ID as u8);
    assert_eq!(output[20], 0x00);
    assert_eq!(output[21], 0x21);
    assert_eq!(&output[22..plain_pkt.len() + 8], &plain_pkt[14..]);
}

#[test]
fn pppoe_egress_ipv6_adds_pppoe_header() {
    let exit = load_pppoe_exit(default_tmpl(SESSION_ID));
    let plain_pkt = build_ipv6_packet();

    let (ret, output) = run_prog(&exit.progs.tc_wan_pppoe_exit_redirect, &plain_pkt);

    assert_eq!(ret, -1);
    assert_eq!(output[12], 0x88);
    assert_eq!(output[13], 0x64);
    assert_eq!(output[14], 0x11);
    assert_eq!(output[15], 0x00);
    assert_eq!(output[16], (SESSION_ID >> 8) as u8);
    assert_eq!(output[17], SESSION_ID as u8);
    assert_eq!(output[20], 0x00);
    assert_eq!(output[21], 0x57);
    assert_eq!(&output[22..plain_pkt.len() + 8], &plain_pkt[14..]);
}

#[test]
fn pppoe_exit_does_not_encapsulate_non_ip() {
    let exit = load_pppoe_exit(default_tmpl(SESSION_ID));
    let arp_pkt = [
        0xFFu8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08, 0x06, 0x00,
        0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0xC0, 0xA8,
        0x01, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC0, 0xA8, 0x01, 0x02,
    ];

    let (ret, output) = run_prog(&exit.progs.tc_wan_pppoe_exit_redirect, &arp_pkt);

    assert_eq!(ret, -1);
    assert_eq!(&output[..arp_pkt.len()], &arp_pkt[..]);
}

#[test]
fn plain_exit_leaves_packets_untouched() {
    let exit = load_plain_exit();
    let pkt = build_ipv4_packet();

    let (ret, output) = run_prog(&exit.progs.tc_wan_egress_exit_redirect, &pkt);

    assert_eq!(ret, -1);
    assert_eq!(&output[..pkt.len()], &pkt[..]);
}

#[test]
fn chain_root_bypasses_non_ip_and_encapsulates_ip_on_the_exit() {
    let exit = load_pppoe_exit(default_tmpl(SESSION_ID));

    let root_builder = crate::skel::tc_wan_egress_root::TcWanEgressRootSkelBuilder::default();
    let mut root_object = MaybeUninit::uninit();
    let root = root_builder.open(&mut root_object).unwrap().load().unwrap();

    // Wire the root's v4 fork slot to the configured exit, like the chain's
    // tc relink does.
    let exit_v4_fd = exit.progs.tc_wan_pppoe_exit_redirect.as_fd().as_raw_fd();
    root.maps
        .tc_from_lan_exit_map
        .update(&0u32.to_ne_bytes(), &exit_v4_fd.to_ne_bytes(), MapFlags::ANY)
        .unwrap();

    // Non-IP (ARP): the root must not enter the chain, packet unchanged.
    let arp_pkt = [
        0xFFu8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08, 0x06, 0x00,
        0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0xC0, 0xA8,
        0x01, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC0, 0xA8, 0x01, 0x02,
    ];
    let mut arp_out = vec![0u8; arp_pkt.len() + 8];
    root.progs
        .tc_wan_egress_root
        .test_run(ProgramInput {
            data_in: Some(&arp_pkt),
            data_out: Some(&mut arp_out),
            ..Default::default()
        })
        .expect("test_run tc_wan_egress_root non-ip");
    assert_eq!(&arp_out[..arp_pkt.len()], &arp_pkt[..], "non-IP must bypass the chain");

    // IPv4: the root forks into slot 0 and the terminal encapsulates.
    let ip_pkt = build_ipv4_packet();
    let mut enc_out = vec![0u8; ip_pkt.len() + 8];
    root.progs
        .tc_wan_egress_root
        .test_run(ProgramInput {
            data_in: Some(&ip_pkt),
            data_out: Some(&mut enc_out),
            ..Default::default()
        })
        .expect("test_run tc_wan_egress_root ipv4");

    assert_eq!(enc_out[12], 0x88, "encapsulated ethertype 0x8864");
    assert_eq!(enc_out[13], 0x64);
    assert_eq!(&enc_out[22..ip_pkt.len() + 8], &ip_pkt[14..], "payload preserved");
}

fn assert_pppoe_frame(output: &[u8], plain: &[u8]) {
    assert_eq!(output[12], 0x88, "ethertype hi");
    assert_eq!(output[13], 0x64, "ethertype lo (PPPoE session)");
    assert_eq!(output[14], 0x11, "version/type");
    assert_eq!(output[16], (SESSION_ID >> 8) as u8, "session id hi");
    assert_eq!(output[17], SESSION_ID as u8, "session id lo");
    assert_eq!(output[20], 0x00, "PPP proto hi");
    assert_eq!(output[21], 0x21, "PPP proto lo (IPv4)");
    assert_eq!(&output[22..plain.len() + 8], &plain[14..], "L3 payload preserved");
}

#[test]
fn root_skip_route_bypasses_policy_but_keeps_pppoe_encap() {
    const BLOCKED: [u8; 4] = [203, 0, 113, 1];
    const ALLOWED: [u8; 4] = [198, 51, 100, 7];

    let exit = load_pppoe_exit(default_tmpl(SESSION_ID));
    let exit_fd = exit.progs.tc_wan_pppoe_exit_redirect.as_fd().as_raw_fd();

    let mut fw_object = MaybeUninit::zeroed();
    let fw = TcFirewallSkelBuilder::default().open(&mut fw_object).unwrap().load().unwrap();
    let mut key = [0u8; 8];
    key[0..4].copy_from_slice(&32u32.to_ne_bytes());
    key[4..8].copy_from_slice(&BLOCKED);
    fw.maps.firewall_block_ip4_map.update(&key, &[1u8, 0, 0, 0], MapFlags::ANY).unwrap();
    fw.maps
        .tc_from_lan_exit_map
        .update(&0u32.to_ne_bytes(), &exit_fd.to_ne_bytes(), MapFlags::ANY)
        .unwrap();

    let mut root_object = MaybeUninit::zeroed();
    let root =
        TcWanEgressRootSkelBuilder::default().open(&mut root_object).unwrap().load().unwrap();
    let fw_v4 = fw.progs.tc_firewall_wan_egress_v4.as_fd().as_raw_fd();
    root.maps
        .wan_egress_root_next_stage
        .update(&0u32.to_ne_bytes(), &fw_v4.to_ne_bytes(), MapFlags::ANY)
        .unwrap();
    root.maps
        .tc_from_lan_exit_map
        .update(&0u32.to_ne_bytes(), &exit_fd.to_ne_bytes(), MapFlags::ANY)
        .unwrap();

    let run = |pkt: &[u8], mark: u32| -> (i32, Vec<u8>) {
        let mut out = vec![0u8; pkt.len() + 8];
        let mut ctx = TestSkb { mark, ..Default::default() };
        let ret = root
            .progs
            .tc_wan_egress_root
            .test_run(ProgramInput {
                data_in: Some(pkt),
                data_out: Some(&mut out),
                context_in: Some(ctx.as_mut_bytes()),
                ..Default::default()
            })
            .expect("test_run tc_wan_egress_root")
            .return_value as i32;
        (ret, out)
    };

    let blocked = build_ipv4_packet_to(BLOCKED);
    assert_eq!(run(&blocked, skip_route_mark(1)).0, 2, "SkipRoute must run the firewall");

    let (ret, out) = run(&blocked, skip_route_and_stage_mark(1));
    assert_eq!(ret, -1, "SkipRouteAndStage must bypass the firewall");
    assert_pppoe_frame(&out, &blocked);

    let allowed = build_ipv4_packet_to(ALLOWED);
    let (ret, out) = run(&allowed, skip_route_mark(1));
    assert_eq!(ret, -1, "SkipRoute that survives policy still reaches the exit");
    assert_pppoe_frame(&out, &allowed);
}

#[test]
fn pppoe_egress_ipv4_and_ipv6_udp_encap_at_exact_mtu_boundary() {
    let exit = load_pppoe_exit(default_tmpl(SESSION_ID));

    // Exact 1492B IPv4 UDP packet: 14 (Eth) + 20 (IPv4) + 8 (UDP) + 1464 (payload) = 1506B
    let v4_pkt = build_ipv4_udp_packet(1464);
    assert_eq!(v4_pkt.len(), 14 + 1492);
    let (ret, out) = run_prog(&exit.progs.tc_wan_pppoe_exit_redirect, &v4_pkt);
    assert_eq!(ret, -1, "1492B IPv4 UDP must encapsulate and return TC_ACT_UNSPEC");
    assert_eq!(out[12..14], [0x88, 0x64]);
    assert_eq!(out[14..16], [0x11, 0x00]);
    assert_eq!(u16::from_be_bytes([out[16], out[17]]), SESSION_ID);
    assert_eq!(u16::from_be_bytes([out[18], out[19]]), 1492 + 2);
    assert_eq!(out[20..22], [0x00, 0x21]);
    assert_eq!(&out[22..v4_pkt.len() + 8], &v4_pkt[14..]);

    // Exact 1492B IPv6 UDP packet: 14 (Eth) + 40 (IPv6) + 8 (UDP) + 1444 (payload) = 1506B
    let v6_pkt = build_ipv6_udp_packet(1444);
    assert_eq!(v6_pkt.len(), 14 + 1492);
    let (ret, out) = run_prog(&exit.progs.tc_wan_pppoe_exit_redirect, &v6_pkt);
    assert_eq!(ret, -1, "1492B IPv6 UDP must encapsulate and return TC_ACT_UNSPEC");
    assert_eq!(out[12..14], [0x88, 0x64]);
    assert_eq!(u16::from_be_bytes([out[18], out[19]]), 1492 + 2);
    assert_eq!(out[20..22], [0x00, 0x57]);
    assert_eq!(&out[22..v6_pkt.len() + 8], &v6_pkt[14..]);

    // Exact 1492B IPv6 UDP with 8B Hop-by-Hop extension header: 14 + 40 + 8 + 8 + 1436 = 1506B
    let v6_ext = build_ipv6_hopopts_udp_packet(1436);
    assert_eq!(v6_ext.len(), 14 + 1492);
    let (ret, out) = run_prog(&exit.progs.tc_wan_pppoe_exit_redirect, &v6_ext);
    assert_eq!(ret, -1, "1492B IPv6+HopOpts UDP must encapsulate cleanly");
    assert_eq!(out[12..14], [0x88, 0x64]);
    assert_eq!(u16::from_be_bytes([out[18], out[19]]), 1492 + 2);
    assert_eq!(out[20..22], [0x00, 0x57]);
    assert_eq!(&out[22..v6_ext.len() + 8], &v6_ext[14..]);

    // Exact 1492B RFC 8200 §4.1 multi-extension-header chain:
    // IPv6 (40) + HopOpts (8) + DestOpts (8) + UDP (8) + payload (1428) = 1492B
    let v6_ext_chain = build_ipv6_rfc8200_ext_chain_udp_packet(1428);
    assert_eq!(v6_ext_chain.len(), 14 + 1492);
    let (ret, out) = run_prog(&exit.progs.tc_wan_pppoe_exit_redirect, &v6_ext_chain);
    assert_eq!(ret, -1, "1492B RFC 8200 multi-ext-header IPv6 UDP must encapsulate cleanly");
    assert_eq!(out[12..14], [0x88, 0x64]);
    assert_eq!(u16::from_be_bytes([out[18], out[19]]), 1492 + 2);
    assert_eq!(out[20..22], [0x00, 0x57]);
    assert_eq!(&out[22..v6_ext_chain.len() + 8], &v6_ext_chain[14..]);

    // RFC 8200 §4.5 valid non-GSO IPv6 Fragment packets (non-overlapping first +
    // second fragments with 8-byte aligned M=1 fragmentable length 1440B, plus
    // atomic fragment) within PPPoE MTU must encapsulate cleanly.
    let (frag1, frag2) = build_ipv6_rfc8200_udp_fragment_pair(1432, 16);
    assert_eq!(frag1.len(), 14 + 1488);
    assert_eq!(frag2.len(), 14 + 64);
    let atomic_frag = build_ipv6_atomic_frag_udp_packet(64);
    assert_eq!(atomic_frag.len(), 14 + 120);
    for (label, frag_pkt) in [
        ("RFC 8200 first fragment (1440B fragmentable, M=1)", frag1),
        ("RFC 8200 second fragment (offset=1440B, M=0)", frag2),
        ("RFC 8200 atomic fragment (offset=0, M=0)", atomic_frag),
    ] {
        let l3_len = (frag_pkt.len() - 14) as u16;
        let (ret, out) = run_prog(&exit.progs.tc_wan_pppoe_exit_redirect, &frag_pkt);
        assert_eq!(ret, -1, "IPv6 {label} within MTU must encapsulate cleanly");
        assert_eq!(out[12..14], [0x88, 0x64]);
        assert_eq!(u16::from_be_bytes([out[18], out[19]]), l3_len + 2);
        assert_eq!(out[20..22], [0x00, 0x57]);
        assert_eq!(&out[22..frag_pkt.len() + 8], &frag_pkt[14..]);
    }

    // Normal single-segment TCP skb carries gso_segs=1, gso_size=0 in Linux
    // tcp_write_xmit() and must NOT be misclassified as a GSO superpacket.
    let single_tcp = build_ipv4_tcp_packet(1440, true);
    assert_eq!(single_tcp.len(), 14 + 1492);
    let (ret, out, out_len) = run_prog_with_ctx_len(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &single_tcp,
        TestSkb { gso_segs: 1, gso_size: 0, ..Default::default() },
    );
    assert_eq!(ret, -1, "single-segment TCP (gso_segs=1, gso_size=0) must encapsulate cleanly");
    assert_eq!(out_len, single_tcp.len() + 8);
    assert_eq!(out[12..14], [0x88, 0x64]);
    assert_eq!(u16::from_be_bytes([out[18], out[19]]), 1492 + 2);
    assert_eq!(out[20..22], [0x00, 0x21]);
    assert_eq!(&out[22..single_tcp.len() + 8], &single_tcp[14..]);
}

#[test]
fn pppoe_egress_drops_oversize_non_gso_packets() {
    let exit = load_pppoe_exit(default_tmpl(SESSION_ID));

    // 1493B IPv4 UDP (1 byte above 1492B PPPoE inner MTU -> would become 1515B wire frame)
    let v4_oversize = build_ipv4_udp_packet(1465);
    assert_eq!(v4_oversize.len(), 14 + 1493);
    let (ret, out, out_len) = run_prog_with_ctx_len(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &v4_oversize,
        TestSkb::default(),
    );
    assert_eq!(ret, 2, "oversize non-GSO IPv4 must return TC_ACT_SHOT");
    assert_eq!(out_len, v4_oversize.len());
    assert_eq!(&out[..v4_oversize.len()], v4_oversize.as_slice());

    // 1493B IPv6 UDP
    let v6_oversize = build_ipv6_udp_packet(1445);
    assert_eq!(v6_oversize.len(), 14 + 1493);
    let (ret, out, out_len) = run_prog_with_ctx_len(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &v6_oversize,
        TestSkb::default(),
    );
    assert_eq!(ret, 2, "oversize non-GSO IPv6 must return TC_ACT_SHOT");
    assert_eq!(out_len, v6_oversize.len());
    assert_eq!(&out[..v6_oversize.len()], v6_oversize.as_slice());
}

#[test]
fn pppoe_egress_drops_truncated_and_malformed_ip_packets() {
    let exit = load_pppoe_exit(default_tmpl(SESSION_ID));

    // Malformed IPv4 with wrong IP version nibble (version=6 inside 0x0800)
    let mut bad_ver_v4 = build_ipv4_udp_packet(16);
    bad_ver_v4[14] = 0x65;
    let (ret, out, out_len) = run_prog_with_ctx_len(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &bad_ver_v4,
        TestSkb::default(),
    );
    assert_eq!(ret, 2, "IPv4 frame with version != 4 must return TC_ACT_SHOT");
    assert_eq!(out_len, bad_ver_v4.len());
    assert_eq!(&out[..bad_ver_v4.len()], bad_ver_v4.as_slice());

    // Malformed IPv4 with IHL < 5
    let mut bad_ihl_v4 = build_ipv4_udp_packet(16);
    bad_ihl_v4[14] = 0x44; // version=4, ihl=4
    let (ret, out, out_len) = run_prog_with_ctx_len(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &bad_ihl_v4,
        TestSkb::default(),
    );
    assert_eq!(ret, 2, "IPv4 with ihl < 5 must return TC_ACT_SHOT");
    assert_eq!(out_len, bad_ihl_v4.len());
    assert_eq!(&out[..bad_ihl_v4.len()], bad_ihl_v4.as_slice());

    // Malformed IPv4 with options extending beyond skb->len (ihl=15 => 60B, packet has 34B)
    let mut bad_opt_v4 = build_ipv4_udp_packet(0);
    bad_opt_v4.truncate(14 + 20);
    bad_opt_v4[14] = 0x4F; // version=4, ihl=15 (60 bytes)
    let (ret, out, out_len) = run_prog_with_ctx_len(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &bad_opt_v4,
        TestSkb::default(),
    );
    assert_eq!(ret, 2, "IPv4 options past skb->len must return TC_ACT_SHOT");
    assert_eq!(out_len, bad_opt_v4.len());
    assert_eq!(&out[..bad_opt_v4.len()], bad_opt_v4.as_slice());

    // Malformed IPv6 with wrong IP version nibble (version=4 inside 0x86DD)
    let mut bad_ver_v6 = build_ipv6_udp_packet(16);
    bad_ver_v6[14] = 0x40;
    let (ret, out, out_len) = run_prog_with_ctx_len(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &bad_ver_v6,
        TestSkb::default(),
    );
    assert_eq!(ret, 2, "IPv6 frame with version != 6 must return TC_ACT_SHOT");
    assert_eq!(out_len, bad_ver_v6.len());
    assert_eq!(&out[..bad_ver_v6.len()], bad_ver_v6.as_slice());
}

#[test]
fn pppoe_egress_opaquely_encapsulates_malformed_ipv6_ext_chain_within_mtu() {
    let exit = load_pppoe_exit(default_tmpl(SESSION_ID));

    // Deliberately non-RFC-8200 malformed chain (7 repeated Hop-by-Hop headers)
    // within PPPoE MTU: verifies the TC PPPoE exit treats the IPv6 payload
    // opaquely instead of running a duplicate extension-header walker.
    let mut malformed_ext_v6 = Vec::with_capacity(14 + 40 + 7 * 8 + 8);
    malformed_ext_v6.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    malformed_ext_v6.extend_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    malformed_ext_v6.extend_from_slice(&0x86DDu16.to_be_bytes());
    malformed_ext_v6.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    malformed_ext_v6.extend_from_slice(&((7 * 8 + 8) as u16).to_be_bytes());
    malformed_ext_v6.push(0); // Hop-by-Hop
    malformed_ext_v6.push(64);
    malformed_ext_v6.extend_from_slice(&TEST_IPV6_SRC);
    malformed_ext_v6.extend_from_slice(&TEST_IPV6_DST);
    for idx in 0..7 {
        let next = if idx == 6 { 17u8 } else { 0u8 };
        malformed_ext_v6.extend_from_slice(&[next, 0, 1, 4, 0, 0, 0, 0]);
    }
    malformed_ext_v6.extend_from_slice(&[0u8; 8]);
    let (ret, out) = run_prog(&exit.progs.tc_wan_pppoe_exit_redirect, &malformed_ext_v6);
    assert_eq!(
        ret, -1,
        "non-GSO IPv6 with repeated malformed ext headers within MTU must encapsulate opaquely"
    );
    assert_eq!(out[12..14], [0x88, 0x64]);
    assert_eq!(u16::from_be_bytes([out[18], out[19]]), (malformed_ext_v6.len() - 14 + 2) as u16);
    assert_eq!(out[20..22], [0x00, 0x57]);
    assert_eq!(&out[22..malformed_ext_v6.len() + 8], &malformed_ext_v6[14..]);
}

#[test]
fn pppoe_egress_respects_custom_negotiated_mtu() {
    let exit = load_pppoe_exit_with_mtu(default_tmpl(SESSION_ID), 1480);

    // 1480B IPv4 UDP fits exact negotiated MTU (14 + 20 + 8 + 1452 = 1494)
    let ok_pkt = build_ipv4_udp_packet(1452);
    assert_eq!(ok_pkt.len(), 14 + 1480);
    let (ret, out) = run_prog(&exit.progs.tc_wan_pppoe_exit_redirect, &ok_pkt);
    assert_eq!(ret, -1, "1480B IPv4 UDP must pass when pppoe_mtu=1480");
    assert_eq!(u16::from_be_bytes([out[18], out[19]]), 1480 + 2);

    // 1481B IPv4 UDP exceeds negotiated MTU 1480
    let over_pkt = build_ipv4_udp_packet(1453);
    assert_eq!(over_pkt.len(), 14 + 1481);
    let (ret, out, out_len) = run_prog_with_ctx_len(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &over_pkt,
        TestSkb::default(),
    );
    assert_eq!(ret, 2, "1481B IPv4 UDP must drop when pppoe_mtu=1480");
    assert_eq!(out_len, over_pkt.len());
    assert_eq!(&out[..over_pkt.len()], over_pkt.as_slice());

    // Below-MTU unsegmented GSO superpacket must drop fail-closed on custom MTU too.
    let gso_below_mtu = build_ipv4_udp_packet(1000);
    assert!(gso_below_mtu.len() < 14 + 1480);
    let (ret, out, out_len) = run_prog_with_ctx_len(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &gso_below_mtu,
        TestSkb { gso_segs: 2, gso_size: 500, ..Default::default() },
    );
    assert_eq!(ret, 2, "below-MTU UDP GSO must return TC_ACT_SHOT under custom pppoe_mtu");
    assert_eq!(out_len, gso_below_mtu.len());
    assert_eq!(&out[..gso_below_mtu.len()], gso_below_mtu.as_slice());
}

#[test]
fn pppoe_egress_drops_unsegmented_gso_superpackets_fail_closed() {
    let exit = load_pppoe_exit(default_tmpl(SESSION_ID));

    // Below-MTU packets (strictly < 1492B L3): proving rejection is enforced by
    // the explicit GSO guard (`gso_size != 0 || gso_segs > 1`) and cannot be
    // masked by the downstream MTU check.
    let v4_udp_small = build_ipv4_udp_packet(1000);
    let v6_udp_small = build_ipv6_udp_packet(1000);
    let v4_tcp_small = build_ipv4_tcp_packet(1000, false);
    let v6_tcp_small = build_ipv6_packet();
    for (label, pkt) in [
        ("IPv4 UDP below-MTU", &v4_udp_small),
        ("IPv6 UDP below-MTU", &v6_udp_small),
        ("IPv4 TCP below-MTU", &v4_tcp_small),
        ("IPv6 TCP below-MTU", &v6_tcp_small),
    ] {
        assert!(pkt.len() < 14 + 1492, "{label} must be strictly below 1492B inner MTU");
        for (ctx_label, ctx) in [
            ("non-GSO (0,0)", TestSkb::default()),
            ("single-seg (1,0)", TestSkb { gso_segs: 1, gso_size: 0, ..Default::default() }),
        ] {
            let (ret, out, out_len) =
                run_prog_with_ctx_len(&exit.progs.tc_wan_pppoe_exit_redirect, pkt, ctx);
            assert_eq!(ret, -1, "{label} {ctx_label} must pass MTU/L3 checks and encapsulate");
            assert_eq!(out_len, pkt.len() + 8);
            assert_eq!(&out[12..14], &[0x88, 0x64]);
        }
    }

    // Oversize packets (> 1492B L3) to ensure GSO short-circuits cleanly too.
    let v4_udp_gso = build_ipv4_udp_packet(2400);
    let v6_udp_gso = build_ipv6_udp_packet(2400);
    let v6_ext_gso = build_ipv6_hopopts_udp_packet(2400);
    let v4_tcp_gso = build_ipv4_tcp_packet(2400, false);
    let v4_tcp_ts_gso = build_ipv4_tcp_packet(2400, true);

    // Landscape's TC PPPoE egress does not hand off to `pppoe_gso_segment()` and
    // therefore rejects all unsegmented GSO superpackets (`gso_size != 0 ||
    // gso_segs > 1`) fail-closed with TC_ACT_SHOT without mutating the packet.
    //
    // Note on early-guard vs helper failure under BPF_PROG_TEST_RUN:
    // - On `(gso_segs=2, gso_size=0)`, `skb_is_gso(skb)` is false so
    //   `bpf_skb_adjust_room(..., flags=0)` would succeed (`TC_ACT_UNSPEC`);
    //   removing `gso_segs > 1` therefore fails this unit test directly.
    // - On `(gso_segs=1, gso_size=500)`, BPF_PROG_TEST_RUN leaves `gso_type=0`
    //   (non-TCP), so `bpf_skb_adjust_room(..., flags=0)` would also return
    //   `-ENOTSUPP` if `gso_size != 0` were removed; early guard short-circuiting
    //   (`bpf_skb_adjust_room` call count == 0 vs 1) is verified by ftrace
    //   mutation testing, while live-kernel TCP GSO (where `bpf_skb_adjust_room`
    //   with `flags=0` returns 0, NOT `-ENOTSUPP`) is verified via
    //   `PACKET_VNET_HDR` in `integration::tc_wan_pppoe_exit_drops_unsegmented_gso_without_raw_ip_leak`.
    let cases: [(&str, &[u8], u32, u32); 20] = [
        // Below-MTU cases exercising BOTH conditions together and each condition independently.
        ("IPv4 UDP below-MTU GSO (both)", &v4_udp_small, 2, 500),
        ("IPv4 UDP below-MTU GSO (gso_size!=0 only)", &v4_udp_small, 1, 500),
        ("IPv4 UDP below-MTU GSO (gso_segs>1 only)", &v4_udp_small, 2, 0),
        ("IPv6 UDP below-MTU GSO (both)", &v6_udp_small, 2, 500),
        ("IPv6 UDP below-MTU GSO (gso_size!=0 only)", &v6_udp_small, 1, 500),
        ("IPv6 UDP below-MTU GSO (gso_segs>1 only)", &v6_udp_small, 2, 0),
        ("IPv4 TCP below-MTU GSO (both)", &v4_tcp_small, 2, 500),
        ("IPv4 TCP below-MTU GSO (gso_size!=0 only)", &v4_tcp_small, 1, 500),
        ("IPv4 TCP below-MTU GSO (gso_segs>1 only)", &v4_tcp_small, 2, 0),
        ("IPv6 TCP below-MTU GSO (both)", &v6_tcp_small, 2, 500),
        ("IPv6 TCP below-MTU GSO (gso_size!=0 only)", &v6_tcp_small, 1, 500),
        ("IPv6 TCP below-MTU GSO (gso_segs>1 only)", &v6_tcp_small, 2, 0),
        // Oversize (> 1492B) GSO cases.
        ("IPv4 UDP oversize GSO in-bounds seg", &v4_udp_gso, 2, 1200),
        ("IPv4 UDP oversize GSO oversize seg", &v4_udp_gso, 2, 1465),
        ("IPv6 UDP oversize GSO in-bounds seg", &v6_udp_gso, 2, 1200),
        ("IPv6 UDP oversize GSO oversize seg", &v6_udp_gso, 2, 1445),
        ("IPv6+HopOpts UDP oversize GSO", &v6_ext_gso, 2, 1200),
        ("IPv4 TCP oversize GSO fit", &v4_tcp_gso, 2, 1452),
        ("IPv4 TCP oversize GSO +8B", &v4_tcp_gso, 2, 1460),
        ("IPv4 TCP+TS oversize GSO", &v4_tcp_ts_gso, 2, 1440),
    ];

    for (label, pkt, gso_segs, gso_size) in cases {
        let (ret, out, out_len) = run_prog_with_ctx_len(
            &exit.progs.tc_wan_pppoe_exit_redirect,
            pkt,
            TestSkb { gso_segs, gso_size, ..Default::default() },
        );
        assert_eq!(ret, 2, "{label}: must return TC_ACT_SHOT (2)");
        assert_eq!(out_len, pkt.len(), "{label}: dropped GSO skb length must remain unchanged");
        assert_eq!(
            &out[..pkt.len()],
            pkt,
            "{label}: dropped GSO skb bytes must remain completely unmutated"
        );
    }
}

#[test]
fn pppoe_egress_vlan_8021q_and_qinq_encap_and_fail_closed() {
    // Note on BPF_PROG_TEST_RUN (`net/bpf/test_run.c`):
    // The first `bpf_skb_vlan_push()` stores the outer tag in kernel skb hardware
    // offload metadata (`skb->vlan_tci`/`vlan_proto`), which `convert_skb_to___skb()`
    // does not copy back into `ctx_out`. The second push in QinQ pushes the inner
    // 802.1Q tag inline into `data_out[12..16]` (+4 bytes). Full outer-tag wire
    // verification (both 802.1Q and 802.1ad S-TAG via `PACKET_AUXDATA`) is covered
    // by `integration::tc_wan_pppoe_exit_vlan_qinq_presegmented_tcp_and_exact_mtu_wire_encap`.
    let single_vlan = VlanEncap::Single { vid: 100, pcp: 3 };
    let exit_single = load_pppoe_exit_with_config(default_tmpl(SESSION_ID), 1492, single_vlan);

    // 802.1Q + exact 1492B IPv4 UDP: PPPoE L3 bound and hdr.length stay 1492 / 1494,
    // unaffected by the outer 4-byte VLAN tag pushed afterwards.
    let v4_exact = build_ipv4_udp_packet(1464);
    assert_eq!(v4_exact.len(), 14 + 1492);
    let (ret, out, out_len) = run_prog_with_ctx_len(
        &exit_single.progs.tc_wan_pppoe_exit_redirect,
        &v4_exact,
        TestSkb::default(),
    );
    assert_eq!(ret, -1, "802.1Q + exact-MTU IPv4 UDP must pass");
    assert_eq!(out_len, v4_exact.len() + 8, "802.1Q outer tag stays in skb offload metadata");
    assert_eq!(out[12..14], [0x88, 0x64]);
    assert_eq!(out[14..16], [0x11, 0x00]);
    assert_eq!(u16::from_be_bytes([out[16], out[17]]), SESSION_ID);
    assert_eq!(u16::from_be_bytes([out[18], out[19]]), 1492 + 2);
    assert_eq!(out[20..22], [0x00, 0x21]);
    assert_eq!(&out[22..v4_exact.len() + 8], &v4_exact[14..]);

    // 802.1Q + normal IPv4 TCP
    let v4_tcp = build_ipv4_packet();
    let (ret, out, out_len) = run_prog_with_ctx_len(
        &exit_single.progs.tc_wan_pppoe_exit_redirect,
        &v4_tcp,
        TestSkb::default(),
    );
    assert_eq!(ret, -1, "802.1Q + IPv4 TCP must pass");
    assert_eq!(out_len, v4_tcp.len() + 8);
    assert_pppoe_frame(&out, &v4_tcp);

    // 802.1Q + exact 1492B IPv6 UDP
    let v6_exact = build_ipv6_udp_packet(1444);
    assert_eq!(v6_exact.len(), 14 + 1492);
    let (ret, out, out_len) = run_prog_with_ctx_len(
        &exit_single.progs.tc_wan_pppoe_exit_redirect,
        &v6_exact,
        TestSkb::default(),
    );
    assert_eq!(ret, -1, "802.1Q + exact-MTU IPv6 UDP must pass");
    assert_eq!(out_len, v6_exact.len() + 8);
    assert_eq!(out[12..14], [0x88, 0x64]);
    assert_eq!(u16::from_be_bytes([out[18], out[19]]), 1492 + 2);
    assert_eq!(out[20..22], [0x00, 0x57]);
    assert_eq!(&out[22..v6_exact.len() + 8], &v6_exact[14..]);

    // 802.1Q fail-closed short-circuit: oversize, malformed, or below-MTU GSO
    // must return TC_ACT_SHOT without modifying or forwarding the frame.
    let v4_oversize = build_ipv4_udp_packet(1465);
    let (ret, out, out_len) = run_prog_with_ctx_len(
        &exit_single.progs.tc_wan_pppoe_exit_redirect,
        &v4_oversize,
        TestSkb::default(),
    );
    assert_eq!(ret, 2, "802.1Q + oversize IPv4 must return TC_ACT_SHOT");
    assert_eq!(out_len, v4_oversize.len());
    assert_eq!(&out[..v4_oversize.len()], v4_oversize.as_slice());

    let mut bad_ver_v4 = build_ipv4_udp_packet(16);
    bad_ver_v4[14] = 0x65;
    let (ret, out, out_len) = run_prog_with_ctx_len(
        &exit_single.progs.tc_wan_pppoe_exit_redirect,
        &bad_ver_v4,
        TestSkb::default(),
    );
    assert_eq!(ret, 2, "802.1Q + malformed IPv4 must return TC_ACT_SHOT");
    assert_eq!(out_len, bad_ver_v4.len());
    assert_eq!(&out[..bad_ver_v4.len()], bad_ver_v4.as_slice());

    let v4_gso_small = build_ipv4_udp_packet(1000);
    assert!(v4_gso_small.len() < 14 + 1492);
    let (ret, out, out_len) = run_prog_with_ctx_len(
        &exit_single.progs.tc_wan_pppoe_exit_redirect,
        &v4_gso_small,
        TestSkb { gso_segs: 2, gso_size: 500, ..Default::default() },
    );
    assert_eq!(ret, 2, "802.1Q + below-MTU unsegmented GSO must return TC_ACT_SHOT");
    assert_eq!(out_len, v4_gso_small.len());
    assert_eq!(&out[..v4_gso_small.len()], v4_gso_small.as_slice());

    // 802.1ad QinQ (S-TAG 0x88a8 vid=200 pcp=2 + C-TAG 0x8100 vid=100 pcp=1)
    let qinq_vlan = VlanEncap::QinQ {
        outer_tpid: 0x88a8,
        s_vid: 200,
        s_pcp: 2,
        c_vid: 100,
        c_pcp: 1,
    };
    let expected_c_tci_be = ((1u16 << 13) | 100).to_be_bytes();
    let exit_qinq = load_pppoe_exit_with_config(default_tmpl(SESSION_ID), 1492, qinq_vlan);

    // QinQ + exact 1492B IPv4 UDP: inner C-TAG is pushed inline at [12..16] (+4B),
    // PPPoE (+8B) starts at [16..26] with length 1492 + 2 (total data_out = len + 12).
    let (ret, out, out_len) = run_prog_with_ctx_len(
        &exit_qinq.progs.tc_wan_pppoe_exit_redirect,
        &v4_exact,
        TestSkb::default(),
    );
    assert_eq!(ret, -1, "QinQ + exact-MTU IPv4 UDP must pass");
    assert_eq!(out_len, v4_exact.len() + 12, "QinQ adds +8B PPPoE and +4B inline inner C-TAG");
    assert_eq!(out[12..14], [0x81, 0x00], "QinQ inner C-TAG TPID must be inline");
    assert_eq!(out[14..16], expected_c_tci_be, "QinQ inner C-TAG TCI must match");
    assert_eq!(out[16..18], [0x88, 0x64]);
    assert_eq!(out[18..20], [0x11, 0x00]);
    assert_eq!(u16::from_be_bytes([out[20], out[21]]), SESSION_ID);
    assert_eq!(u16::from_be_bytes([out[22], out[23]]), 1492 + 2);
    assert_eq!(out[24..26], [0x00, 0x21]);
    assert_eq!(&out[26..v4_exact.len() + 12], &v4_exact[14..]);

    // QinQ + exact 1492B IPv6 UDP
    let (ret, out, out_len) = run_prog_with_ctx_len(
        &exit_qinq.progs.tc_wan_pppoe_exit_redirect,
        &v6_exact,
        TestSkb::default(),
    );
    assert_eq!(ret, -1, "QinQ + exact-MTU IPv6 UDP must pass");
    assert_eq!(out_len, v6_exact.len() + 12);
    assert_eq!(out[12..14], [0x81, 0x00]);
    assert_eq!(out[14..16], expected_c_tci_be);
    assert_eq!(out[16..18], [0x88, 0x64]);
    assert_eq!(u16::from_be_bytes([out[22], out[23]]), 1492 + 2);
    assert_eq!(out[24..26], [0x00, 0x57]);
    assert_eq!(&out[26..v6_exact.len() + 12], &v6_exact[14..]);

    // QinQ fail-closed short-circuit: if tc_vlan_encap() had run after PPPoE failure,
    // it would have inserted an inline 4B C-TAG (0x8100) into data_out[12..16].
    // Asserting out_len == pkt.len() and EtherType != 0x8100 proves tc_vlan_encap()
    // is never reached when tc_pppoe_encap() returns TC_ACT_SHOT.
    let v6_oversize = build_ipv6_udp_packet(1445);
    let (ret, out, out_len) = run_prog_with_ctx_len(
        &exit_qinq.progs.tc_wan_pppoe_exit_redirect,
        &v6_oversize,
        TestSkb::default(),
    );
    assert_eq!(ret, 2, "QinQ + oversize IPv6 must return TC_ACT_SHOT");
    assert_eq!(out_len, v6_oversize.len(), "QinQ tc_vlan_encap must not run after oversize drop");
    assert_eq!(
        &out[..v6_oversize.len()],
        v6_oversize.as_slice(),
        "frame bytes must remain completely untouched (no inline 0x8100)"
    );

    let (ret, out, out_len) = run_prog_with_ctx_len(
        &exit_qinq.progs.tc_wan_pppoe_exit_redirect,
        &v4_gso_small,
        TestSkb { gso_segs: 2, gso_size: 500, ..Default::default() },
    );
    assert_eq!(ret, 2, "QinQ + below-MTU unsegmented GSO must return TC_ACT_SHOT");
    assert_eq!(out_len, v4_gso_small.len(), "QinQ tc_vlan_encap must not run after GSO drop");
    assert_eq!(
        &out[..v4_gso_small.len()],
        v4_gso_small.as_slice(),
        "frame bytes must remain completely untouched (no inline 0x8100)"
    );
}

#[test]
fn pppoe_egress_stamps_cake_priority_and_chain_mark_only_on_accept() {
    const CHAIN_ID: u32 = 3;
    const HANDLE_HI: u32 = (0x100 + CHAIN_ID) << 16;

    let object = Box::leak(Box::new(MaybeUninit::uninit()));
    let mut open =
        crate::skel::tc_wan_pppoe_exit::TcWanPppoeExitSkelBuilder::default().open(object).unwrap();
    let rodata = open.maps.rodata_data.as_deref_mut().unwrap();
    rodata.current_chain = CHAIN_ID;
    rodata.pppoe_tmpl = default_tmpl(SESSION_ID);
    rodata.pppoe_mtu = 1492;
    let exit = open.load().unwrap();

    let run_ctx = |pkt: &[u8], mut ctx: TestSkb| -> (i32, Vec<u8>, usize, u32, u32) {
        let mut out = vec![0u8; pkt.len() + 16];
        let mut ctx_out = TestSkb::default();
        let output = exit
            .progs
            .tc_wan_pppoe_exit_redirect
            .test_run(ProgramInput {
                data_in: Some(pkt),
                data_out: Some(&mut out),
                context_in: Some(ctx.as_mut_bytes()),
                context_out: Some(ctx_out.as_mut_bytes()),
                ..Default::default()
            })
            .expect("test_run tc_wan_pppoe_exit with context_out");
        let out_len = output.data.map_or(0, |d| d.len());
        (output.return_value as i32, out, out_len, ctx_out.mark, ctx_out.priority)
    };

    let valid_v4 = build_ipv4_udp_packet(64);
    for (in_prio, expected_tin) in
        [(0u32, 2u32), (5, 2), (9, 2), (1, 1), (2, 2), (3, 3), (4, 4), (0x0200_0003, 3)]
    {
        let (ret, out, out_len, out_mark, out_prio) = run_ctx(
            &valid_v4,
            TestSkb {
                mark: 0x1234,
                priority: in_prio,
                ..Default::default()
            },
        );
        assert_eq!(ret, -1, "valid IPv4 with priority {in_prio:#x} must pass");
        assert_eq!(out_len, valid_v4.len() + 8);
        assert_eq!(&out[12..14], &[0x88, 0x64]);
        assert_eq!(
            out_prio,
            HANDLE_HI | expected_tin,
            "priority {in_prio:#x} must fold into CAKE tin {expected_tin}"
        );
        assert_eq!(out_mark, CHAIN_ID, "accepted frame must stamp current_chain into mark");
    }

    // Non-IP pass-through (ARP) matches upstream tc_wan_pppoe_exit: no PPPoE header, still stamped.
    let arp_pkt = [
        0xFFu8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08, 0x06, 0x00,
        0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0xC0, 0xA8,
        0x01, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC0, 0xA8, 0x01, 0x02,
    ];
    let (ret, out, out_len, out_mark, out_prio) =
        run_ctx(&arp_pkt, TestSkb { mark: 0x99, priority: 0, ..Default::default() });
    assert_eq!(ret, -1, "ARP pass-through must return TC_ACT_UNSPEC");
    assert_eq!(out_len, arp_pkt.len());
    assert_eq!(&out[..arp_pkt.len()], &arp_pkt[..]);
    assert_eq!(out_prio, HANDLE_HI | 2);
    assert_eq!(out_mark, CHAIN_ID);

    // Fail-closed drops must short-circuit before stamping skb->priority or skb->mark.
    let oversize_v4 = build_ipv4_udp_packet(1465);
    let (ret, out, out_len, out_mark, out_prio) = run_ctx(
        &oversize_v4,
        TestSkb {
            mark: 0x1234,
            priority: 0x5674,
            ..Default::default()
        },
    );
    assert_eq!(ret, 2, "oversize IPv4 must return TC_ACT_SHOT");
    assert_eq!(out_len, oversize_v4.len());
    assert_eq!(&out[..oversize_v4.len()], oversize_v4.as_slice());
    assert_eq!(out_mark, 0x1234, "dropped oversize skb must keep original mark");
    assert_eq!(out_prio, 0x5674, "dropped oversize skb must keep original priority");

    let gso_v4 = build_ipv4_udp_packet(1000);
    let (ret, out, out_len, out_mark, out_prio) = run_ctx(
        &gso_v4,
        TestSkb {
            mark: 0x1234,
            priority: 0x5674,
            gso_segs: 2,
            gso_size: 500,
            ..Default::default()
        },
    );
    assert_eq!(ret, 2, "below-MTU GSO IPv4 must return TC_ACT_SHOT");
    assert_eq!(out_len, gso_v4.len());
    assert_eq!(&out[..gso_v4.len()], gso_v4.as_slice());
    assert_eq!(out_mark, 0x1234, "dropped GSO skb must keep original mark");
    assert_eq!(out_prio, 0x5674, "dropped GSO skb must keep original priority");
}
