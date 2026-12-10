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

fn build_ipv6_hopopts_udp_packet(payload_len: usize) -> Vec<u8> {
    let udp_len = (8 + payload_len) as u16;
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
    pkt.extend_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    pkt.extend_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    // Hop-by-Hop extension header (8 bytes): next_header=17 (UDP), hdrlen=0 (8 bytes)
    pkt.extend_from_slice(&[17, 0, 1, 4, 0, 0, 0, 0]);
    // UDP header + payload
    pkt.extend_from_slice(&12345u16.to_be_bytes());
    pkt.extend_from_slice(&443u16.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.resize(pkt.len() + payload_len, 0x3Cu8);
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

fn run_prog_with_ctx(prog: &libbpf_rs::ProgramMut<'_>, pkt: &[u8], ctx: TestSkb) -> (i32, Vec<u8>) {
    let (ret, out, _) = run_prog_with_ctx_len(prog, pkt, ctx);
    (ret, out)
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
}

#[test]
fn pppoe_egress_drops_oversize_non_gso_packets() {
    let exit = load_pppoe_exit(default_tmpl(SESSION_ID));

    // 1493B IPv4 UDP (1 byte above 1492B PPPoE inner MTU -> would become 1515B wire frame)
    let v4_oversize = build_ipv4_udp_packet(1465);
    assert_eq!(v4_oversize.len(), 14 + 1493);
    let (ret, _) = run_prog(&exit.progs.tc_wan_pppoe_exit_redirect, &v4_oversize);
    assert_eq!(ret, 2, "oversize non-GSO IPv4 must return TC_ACT_SHOT");

    // 1493B IPv6 UDP
    let v6_oversize = build_ipv6_udp_packet(1445);
    assert_eq!(v6_oversize.len(), 14 + 1493);
    let (ret, _) = run_prog(&exit.progs.tc_wan_pppoe_exit_redirect, &v6_oversize);
    assert_eq!(ret, 2, "oversize non-GSO IPv6 must return TC_ACT_SHOT");
}

#[test]
fn pppoe_egress_drops_truncated_and_malformed_ip_packets() {
    let exit = load_pppoe_exit(default_tmpl(SESSION_ID));

    // Malformed IPv4 with wrong IP version nibble (version=6 inside 0x0800)
    let mut bad_ver_v4 = build_ipv4_udp_packet(16);
    bad_ver_v4[14] = 0x65;
    let (ret, _) = run_prog(&exit.progs.tc_wan_pppoe_exit_redirect, &bad_ver_v4);
    assert_eq!(ret, 2, "IPv4 frame with version != 4 must return TC_ACT_SHOT");

    // Malformed IPv4 with IHL < 5
    let mut bad_ihl_v4 = build_ipv4_udp_packet(16);
    bad_ihl_v4[14] = 0x44; // version=4, ihl=4
    let (ret, _) = run_prog(&exit.progs.tc_wan_pppoe_exit_redirect, &bad_ihl_v4);
    assert_eq!(ret, 2, "IPv4 with ihl < 5 must return TC_ACT_SHOT");

    // Malformed IPv4 with options extending beyond skb->len (ihl=15 => 60B, packet has 34B)
    let mut bad_opt_v4 = build_ipv4_udp_packet(0);
    bad_opt_v4.truncate(14 + 20);
    bad_opt_v4[14] = 0x4F; // version=4, ihl=15 (60 bytes)
    let (ret, _) = run_prog(&exit.progs.tc_wan_pppoe_exit_redirect, &bad_opt_v4);
    assert_eq!(ret, 2, "IPv4 options past skb->len must return TC_ACT_SHOT");

    // Truncated IPv6 Fragment extension header (58B >= 54B kernel test_run min, only 4B of 8B frag hdr)
    let mut trunc_frag_v6 = vec![0u8; 14 + 40 + 4];
    trunc_frag_v6[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());
    trunc_frag_v6[14] = 0x60;
    trunc_frag_v6[14 + 6] = 44; // Fragment header
    let (ret, _) = run_prog(&exit.progs.tc_wan_pppoe_exit_redirect, &trunc_frag_v6);
    assert_eq!(ret, 2, "truncated IPv6 fragment header must return TC_ACT_SHOT");

    // Malformed IPv6 with wrong IP version nibble (version=4 inside 0x86DD)
    let mut bad_ver_v6 = build_ipv6_udp_packet(16);
    bad_ver_v6[14] = 0x40;
    let (ret, _) = run_prog(&exit.progs.tc_wan_pppoe_exit_redirect, &bad_ver_v6);
    assert_eq!(ret, 2, "IPv6 frame with version != 6 must return TC_ACT_SHOT");

    // IPv6 with truncated Hop-by-Hop extension header (claims 40 bytes, only 8 bytes present)
    let mut trunc_ext_v6 = build_ipv6_hopopts_udp_packet(0);
    trunc_ext_v6.truncate(14 + 40 + 8);
    trunc_ext_v6[14 + 40 + 1] = 4; // hdrlen=4 => (4+1)*8 = 40 bytes
    let (ret, _) = run_prog(&exit.progs.tc_wan_pppoe_exit_redirect, &trunc_ext_v6);
    assert_eq!(ret, 2, "IPv6 truncated extension header must return TC_ACT_SHOT");

    // IPv6 with 7 chained Hop-by-Hop headers (exceeds 6-header walk limit)
    let mut deep_ext_v6 = Vec::with_capacity(14 + 40 + 7 * 8 + 8);
    deep_ext_v6.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    deep_ext_v6.extend_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    deep_ext_v6.extend_from_slice(&0x86DDu16.to_be_bytes());
    deep_ext_v6.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    deep_ext_v6.extend_from_slice(&((7 * 8 + 8) as u16).to_be_bytes());
    deep_ext_v6.push(0); // Hop-by-Hop
    deep_ext_v6.push(64);
    deep_ext_v6.extend_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    deep_ext_v6.extend_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    for idx in 0..7 {
        let next = if idx == 6 { 17u8 } else { 0u8 };
        deep_ext_v6.extend_from_slice(&[next, 0, 1, 4, 0, 0, 0, 0]);
    }
    deep_ext_v6.extend_from_slice(&[0u8; 8]);
    let (ret, _) = run_prog(&exit.progs.tc_wan_pppoe_exit_redirect, &deep_ext_v6);
    assert_eq!(ret, 2, "IPv6 exceeding extension header walk limit must return TC_ACT_SHOT");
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
    let (ret, _) = run_prog(&exit.progs.tc_wan_pppoe_exit_redirect, &over_pkt);
    assert_eq!(ret, 2, "1481B IPv4 UDP must drop when pppoe_mtu=1480");

    // IPv4 UDP GSO with gso_size=1453 exceeds negotiated MTU 1480 (14 + 20 + 8 + 1453 = 1495 > 1494)
    let gso_pkt = build_ipv4_udp_packet(2400);
    let (ret, _) = run_prog_with_ctx(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &gso_pkt,
        TestSkb { gso_segs: 2, gso_size: 1453, ..Default::default() },
    );
    assert_eq!(ret, 2, "UDP GSO segment exceeding custom pppoe_mtu=1480 must drop");
}

#[test]
fn pppoe_egress_drops_when_gso_encap_fails_or_exceeds_mtu() {
    let exit = load_pppoe_exit(default_tmpl(SESSION_ID));

    // Oversize IPv4 UDP GSO segment: 14 + 20 + 8 + 1465 = 1507 > 1506
    let v4_gso = build_ipv4_udp_packet(2400);
    let (ret, _) = run_prog_with_ctx(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &v4_gso,
        TestSkb { gso_segs: 2, gso_size: 1465, ..Default::default() },
    );
    assert_eq!(ret, 2, "oversize IPv4 UDP GSO segment must return TC_ACT_SHOT");

    // Oversize IPv6 UDP GSO segment: 14 + 40 + 8 + 1445 = 1507 > 1506
    let v6_gso = build_ipv6_udp_packet(2400);
    let (ret, _) = run_prog_with_ctx(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &v6_gso,
        TestSkb { gso_segs: 2, gso_size: 1445, ..Default::default() },
    );
    assert_eq!(ret, 2, "oversize IPv6 UDP GSO segment must return TC_ACT_SHOT");

    // Oversize IPv6+HopOpts UDP GSO segment: 14 + 40 + 8 + 8 + 1437 = 1507 > 1506
    let v6_ext_gso = build_ipv6_hopopts_udp_packet(2400);
    let (ret, _) = run_prog_with_ctx(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &v6_ext_gso,
        TestSkb { gso_segs: 2, gso_size: 1437, ..Default::default() },
    );
    assert_eq!(ret, 2, "oversize IPv6+HopOpts UDP GSO segment must return TC_ACT_SHOT");

    // Malformed GSO superpacket with gso_size == 0
    let (ret, _) = run_prog_with_ctx(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &v4_gso,
        TestSkb { gso_segs: 2, gso_size: 0, ..Default::default() },
    );
    assert_eq!(ret, 2, "GSO packet with zero gso_size must return TC_ACT_SHOT");

    // Fail-closed proof when bpf_skb_adjust_room fails (-ENOTSUPP on untyped TestSkb GSO):
    // must return TC_ACT_SHOT (2) instead of leaking unencapsulated raw IP with TC_ACT_UNSPEC (-1).
    let (ret_v4, _) = run_prog_with_ctx(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &v4_gso,
        TestSkb { gso_segs: 2, gso_size: 1200, ..Default::default() },
    );
    assert_eq!(ret_v4, 2, "IPv4 adjust_room failure must return TC_ACT_SHOT, never leak raw IP");

    let (ret_v6, _) = run_prog_with_ctx(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &v6_gso,
        TestSkb { gso_segs: 2, gso_size: 1200, ..Default::default() },
    );
    assert_eq!(ret_v6, 2, "IPv6 adjust_room failure must return TC_ACT_SHOT, never leak raw IP");
}

#[test]
fn pppoe_egress_tcp_gso_mtu_and_truncated_header_checks() {
    let exit = load_pppoe_exit(default_tmpl(SESSION_ID));

    // Malformed TCP header with doff < 5
    let mut bad_doff = build_ipv4_tcp_packet(2400, false);
    bad_doff[14 + 20 + 12] = 0x40; // doff = 4 (16B < 20B)
    let (ret, _) = run_prog_with_ctx(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &bad_doff,
        TestSkb { gso_segs: 2, gso_size: 1452, ..Default::default() },
    );
    assert_eq!(ret, 2, "TCP GSO with doff < 5 must return TC_ACT_SHOT");

    // Truncated TCP header (< 20B L4)
    let mut trunc_tcp = build_ipv4_tcp_packet(0, false);
    trunc_tcp.truncate(14 + 20 + 12);
    let (ret, _) = run_prog_with_ctx(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &trunc_tcp,
        TestSkb { gso_segs: 2, gso_size: 1200, ..Default::default() },
    );
    assert_eq!(ret, 2, "TCP GSO with truncated TCP header must return TC_ACT_SHOT");

    // TCP options claiming 60B (doff = 15) beyond skb->len
    let mut bad_tcp_opt = build_ipv4_tcp_packet(0, false);
    bad_tcp_opt[14 + 20 + 12] = 0xF0;
    let (ret, _) = run_prog_with_ctx(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &bad_tcp_opt,
        TestSkb { gso_segs: 2, gso_size: 1200, ..Default::default() },
    );
    assert_eq!(ret, 2, "TCP GSO with TCP options past skb->len must return TC_ACT_SHOT");

    // TCP GSO with zero gso_size
    let tcp_plain = build_ipv4_tcp_packet(2400, false);
    let (ret, _) = run_prog_with_ctx(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &tcp_plain,
        TestSkb { gso_segs: 2, gso_size: 0, ..Default::default() },
    );
    assert_eq!(ret, 2, "TCP GSO with zero gso_size must return TC_ACT_SHOT");

    // TCP GSO exceeding pppoe_mtu even after an 8-byte shrink:
    // 14 + 20 + 20 + 1461 = 1515 > 1506 + 8
    let (ret, _) = run_prog_with_ctx(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &tcp_plain,
        TestSkb { gso_segs: 2, gso_size: 1461, ..Default::default() },
    );
    assert_eq!(ret, 2, "TCP GSO exceeding pppoe_mtu + 8 must return TC_ACT_SHOT");

    // TCP GSO with 12B Timestamp options exceeding pppoe_mtu + 8:
    // 14 + 20 + 32 + 1449 = 1515 > 1506 + 8
    let tcp_ts = build_ipv4_tcp_packet(2400, true);
    let (ret, _) = run_prog_with_ctx(
        &exit.progs.tc_wan_pppoe_exit_redirect,
        &tcp_ts,
        TestSkb { gso_segs: 2, gso_size: 1449, ..Default::default() },
    );
    assert_eq!(ret, 2, "TCP+TS GSO exceeding pppoe_mtu + 8 must return TC_ACT_SHOT");

    // Fail-closed when bpf_skb_adjust_room fails on untyped TestSkb TCP GSO
    // both on the FIXED_GSO path (1452) and the -8B shrink path (1460).
    for gso_size in [1452u32, 1460u32] {
        let (ret, _) = run_prog_with_ctx(
            &exit.progs.tc_wan_pppoe_exit_redirect,
            &tcp_plain,
            TestSkb { gso_segs: 2, gso_size, ..Default::default() },
        );
        assert_eq!(
            ret, 2,
            "TCP GSO adjust_room failure (gso_size={gso_size}) must return TC_ACT_SHOT"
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
    // by `integration::tc_wan_pppoe_exit_vlan_qinq_and_udp_gso_encap`.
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

    // 802.1Q fail-closed short-circuit: oversize, malformed, or failed GSO adjust_room
    // must return TC_ACT_SHOT without modifying or forwarding the frame.
    let v4_oversize = build_ipv4_udp_packet(1465);
    let (ret, _, out_len) = run_prog_with_ctx_len(
        &exit_single.progs.tc_wan_pppoe_exit_redirect,
        &v4_oversize,
        TestSkb::default(),
    );
    assert_eq!(ret, 2, "802.1Q + oversize IPv4 must return TC_ACT_SHOT");
    assert_eq!(out_len, v4_oversize.len());

    let mut bad_ver_v4 = build_ipv4_udp_packet(16);
    bad_ver_v4[14] = 0x65;
    let (ret, _, out_len) = run_prog_with_ctx_len(
        &exit_single.progs.tc_wan_pppoe_exit_redirect,
        &bad_ver_v4,
        TestSkb::default(),
    );
    assert_eq!(ret, 2, "802.1Q + malformed IPv4 must return TC_ACT_SHOT");
    assert_eq!(out_len, bad_ver_v4.len());

    let v4_gso = build_ipv4_udp_packet(2400);
    let (ret, _, out_len) = run_prog_with_ctx_len(
        &exit_single.progs.tc_wan_pppoe_exit_redirect,
        &v4_gso,
        TestSkb { gso_segs: 2, gso_size: 1200, ..Default::default() },
    );
    assert_eq!(ret, 2, "802.1Q + failed GSO adjust_room must return TC_ACT_SHOT");
    assert_eq!(out_len, v4_gso.len());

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
        out[12..14],
        [0x86, 0xDD],
        "frame EtherType must remain untouched (no inline 0x8100)"
    );

    let (ret, out, out_len) = run_prog_with_ctx_len(
        &exit_qinq.progs.tc_wan_pppoe_exit_redirect,
        &v4_gso,
        TestSkb { gso_segs: 2, gso_size: 1200, ..Default::default() },
    );
    assert_eq!(ret, 2, "QinQ + failed GSO adjust_room must return TC_ACT_SHOT");
    assert_eq!(out_len, v4_gso.len(), "QinQ tc_vlan_encap must not run after adjust_room failure");
    assert_eq!(
        out[12..14],
        [0x08, 0x00],
        "frame EtherType must remain untouched (no inline 0x8100)"
    );
}
