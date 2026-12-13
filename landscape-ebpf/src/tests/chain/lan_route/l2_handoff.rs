//! XDP -> TC cold vs warm WAN L2 handoff comparison (off-link Ethernet v4/v6).
//!
//! The ingress neighbour entry (`NEIGH_MAC`, `NEIGH_DEV_MAC`) conflicts with the
//! WAN root's confirmed gateway MAC (`CONFIRMED_MAC`) and bound source MAC (`WAN_MAC`).
//!
//! A pure TC IPv6 control uses the same veth rig without attaching XDP. It
//! compares the slot path with cache hits both before and after deleting the
//! ingress gateway neighbour, while the WAN root's confirmed MAC stays valid.
//!
//! The XDP handoff cases run at two levels:
//!
//! 1. **Live veth end-to-end (`#[ignore]`, run with `--include-ignored`)**:
//!    Runs the full production chain on real veth pairs with zero simulated
//!    metadata or `skb->cb`:
//!    `xdp_lan_route` (XDP_PASS + real `data_meta`)
//!    -> `tc_lan_ingress_route` (`xdp_handoff_enabled = true`, `ls_lan_ingress_tails`
//!    cleared so missing metadata cannot fall back to normal TC routing)
//!    -> `tc_wan_egress_route` (`ls_wan_e_tails` cleared so only `tc_cb_forwarded`
//!    and matching `CHAIN` can enter `tc_wan_egress_roots[CHAIN]`)
//!    -> `tc_wan_egress_root` (reuses `ip_mac_v4` with conflicting `NEIGH_MAC`,
//!    configured with `CONFIRMED_MAC` + `WAN_MAC`)
//!    -> raw `AF_PACKET` capture bound strictly to the WAN peer veth.
//!
//! 2. **Two-stage `BPF_PROG_TEST_RUN` (runs by default)**:
//!    - **Measured (Stage 1)**: real `xdp_lan_route` via `BPF_PROG_TEST_RUN` (with
//!      `reuse_route_neighbours`), asserting `XDP_PASS`, inspecting the real
//!      `xdp_handoff_meta` written via `bpf_xdp_adjust_meta`, and asserting both
//!      cold and warm handoffs preserve the original Ethernet frame.
//!    - **Simulated bridge**: Linux `bpf_prog_test_run_skb` does not populate
//!      `skb->data_meta`, so `tc_lan_ingress_route::xdp_handoff_check` cannot be
//!      driven with XDP metadata under `test_run`. We translate the real
//!      `xdp_handoff_meta` observed from Stage 1 into the exact `TestSkb` that
//!      `tc_cb_mark_forwarded` stamps (`cb[0] = 1`, `cb[1] = chain << 16`).
//!    - **Measured (Stage 2)**: real `tc_wan_egress_route` (`ls_wan_e_tails`
//!      cleared) -> tail call -> real `tc_wan_egress_root` (reusing `ip_mac_v4`),
//!      fed both real post-XDP frames from Stage 1, asserting both produce the
//!      same `(CONFIRMED_MAC, WAN_MAC)` Ethernet header.

use std::io::{Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd};
use std::path::Path;
use std::time::{Duration, Instant};

use libbpf_rs::{
    MapCore, MapFlags, ProgramInput,
    skel::{OpenSkel, SkelBuilder as _},
};
use zerocopy::{FromBytes, Immutable, IntoBytes};

use super::l2_fixture::*;
use crate::LandscapeMapPath;
use crate::landscape::pin_and_reuse_map;
use crate::skel::tc_lan_ingress_route::TcLanIngressRouteSkelBuilder;
use crate::skel::tc_wan_egress_root::{TcWanEgressRootSkelBuilder, types::wan_egress_binding};
use crate::skel::tc_wan_egress_route::TcWanEgressRouteSkelBuilder;
use crate::skel::xdp_lan_route::XdpLanRouteSkelBuilder;
use crate::tests::TestSkb;
use crate::tests::helper::net::{NetNsGuard, TCAttach, VethPair, send_raw_packet};

const CHAIN: u16 = 9;
const XDP_PASS: u32 = 2;
const TC_ACT_UNSPEC: i32 = -1;
const TC_ACT_REDIRECT: i32 = 7;
const XDP_HANDOFF_TC_REDIRECT_MAGIC: u32 = 0x4C44_5443;

/// `struct xdp_md` mirror for `BPF_PROG_TEST_RUN`.
#[repr(C)]
#[derive(IntoBytes, FromBytes, Immutable, Default, Debug)]
struct HandoffXdpMd {
    data: u32,
    data_end: u32,
    data_meta: u32,
    ingress_ifindex: u32,
    rx_queue_index: u32,
    egress_ifindex: u32,
}

/// Mirror of `struct xdp_handoff_meta` for `XDP_HANDOFF_TC_REDIRECT_MAGIC`
/// (`chain/xdp_meta.h`).
#[repr(C)]
#[derive(FromBytes, Immutable, Debug, Clone, Copy)]
struct XdpTcRedirectMeta {
    magic: u32,
    mark: u32,
    target_ifindex: u32,
    link_chain_id: u16,
    qos: u8,
    _pad: u8,
    _reserved: [u8; 8],
}

#[test]
fn tc_redirect_qos_uses_existing_handoff_padding() {
    assert_eq!(std::mem::size_of::<XdpTcRedirectMeta>(), 24);
    assert_eq!(std::mem::offset_of!(XdpTcRedirectMeta, qos), 14);
}

fn mac_word(mac: [u8; 6]) -> u64 {
    let mut bytes = [0u8; 8];
    bytes[..6].copy_from_slice(&mac);
    u64::from_ne_bytes(bytes)
}

fn egress_binding_for(wan_ifindex: u32) -> wan_egress_binding {
    wan_egress_binding {
        ifindex: wan_ifindex,
        has_l2: 1,
        is_pppoe: 0,
        has_ipv4: 1,
        has_ipv6: 1,
        wan_ip4: u32::from_ne_bytes(WAN4.octets()),
        wan_mask4: u32::from_ne_bytes([255, 255, 255, 0]),
        gateway_ip4: u32::from_ne_bytes(GW4.octets()),
        source_mac: WAN_MAC,
        ..Default::default()
    }
}

fn load_wan_egress_root<'obj>(
    pin_root: &Path,
    wan_ifindex: u32,
    obj: &'obj mut MaybeUninit<libbpf_rs::OpenObject>,
) -> crate::skel::tc_wan_egress_root::TcWanEgressRootSkel<'obj> {
    let paths = LandscapeMapPath::from_root(pin_root);
    let mut builder = TcWanEgressRootSkelBuilder::default();
    builder.object_builder_mut().pin_root_path(pin_root).unwrap();
    let mut open = builder.open(obj).expect("open tc_wan_egress_root");
    // Reuse ip_mac_v4 so the conflicting NEIGH_MAC seeded by the fixture is
    // visible to the root and confirmed_gateway_mac must beat it.
    pin_and_reuse_map(&mut open.maps.ip_mac_v4, &paths.ip_mac_v4).unwrap();
    open.maps.rodata_data.as_deref_mut().unwrap().egress_binding = egress_binding_for(wan_ifindex);
    let mut skel = open.load().expect("load tc_wan_egress_root");
    let bss = skel.maps.bss_data.as_deref_mut().unwrap();
    bss.confirmed_gateway_mac = mac_word(CONFIRMED_MAC);
    bss.confirmed_gateway_mac6 = mac_word(CONFIRMED_MAC);
    skel
}

fn load_wan_egress_route<'obj>(
    pin_root: &Path,
    root_fd: i32,
    obj: &'obj mut MaybeUninit<libbpf_rs::OpenObject>,
) -> crate::skel::tc_wan_egress_route::TcWanEgressRouteSkel<'obj> {
    let paths = LandscapeMapPath::from_root(pin_root);
    let mut builder = TcWanEgressRouteSkelBuilder::default();
    builder.object_builder_mut().pin_root_path(pin_root).unwrap();
    let mut open = builder.open(obj).expect("open tc_wan_egress_route");
    pin_and_reuse_map(&mut open.maps.ip_mac_v4, &paths.ip_mac_v4).unwrap();
    pin_and_reuse_map(&mut open.maps.ip_mac_v6, &paths.ip_mac_v6).unwrap();
    let skel = open.load().expect("load tc_wan_egress_route");

    // Clear all normal egress route workers so tc_wan_egress_route can ONLY
    // succeed via the `tc_cb_forwarded(skb)` -> `tc_wan_egress_roots[CHAIN]`
    // fast path.
    for slot in 0u32..4 {
        let _ = skel.maps.ls_wan_e_tails.delete(&slot.to_ne_bytes());
    }
    skel.maps
        .tc_wan_egress_roots
        .update(&u32::from(CHAIN).to_ne_bytes(), &(root_fd as u32).to_ne_bytes(), MapFlags::ANY)
        .expect("register tc_wan_egress_root in tc_wan_egress_roots");
    skel
}

fn open_wan_capture(ifindex: u32) -> socket2::Socket {
    let sock = socket2::Socket::new(
        socket2::Domain::PACKET,
        socket2::Type::RAW,
        Some(i32::from((libc::ETH_P_ALL as u16).to_be()).into()),
    )
    .expect("create AF_PACKET capture socket");
    let addr = libc::sockaddr_ll {
        sll_family: libc::AF_PACKET as u16,
        sll_protocol: (libc::ETH_P_ALL as u16).to_be(),
        sll_ifindex: ifindex as i32,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0u8; 8],
    };
    let rc = unsafe {
        libc::bind(
            sock.as_raw_fd(),
            (&addr as *const libc::sockaddr_ll).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    assert_eq!(
        rc,
        0,
        "bind AF_PACKET capture to ifindex {ifindex}: {}",
        std::io::Error::last_os_error()
    );
    sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    sock
}

fn recv_matching_frame(capture: &mut socket2::Socket, orig_frame: &[u8], label: &str) -> Vec<u8> {
    let mut buf = [0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        match capture.read(&mut buf) {
            Ok(n) if n >= orig_frame.len() && buf[14..orig_frame.len()] == orig_frame[14..] => {
                return buf[..orig_frame.len()].to_vec();
            }
            Ok(_) => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => panic!("capture read failed for {label}: {e}"),
        }
    }
    panic!("timed out waiting for forwarded {label} frame on WAN peer");
}

fn assert_final_wan_l2(frame: &[u8], orig_frame: &[u8], label: &str) {
    assert_eq!(
        &frame[0..6],
        &CONFIRMED_MAC,
        "{label}: dst MAC must be confirmed gateway MAC (not conflicting NEIGH_MAC={NEIGH_MAC:02x?})"
    );
    assert_eq!(
        &frame[6..12],
        &WAN_MAC,
        "{label}: src MAC must be WAN root source MAC (not neighbour dev MAC {NEIGH_DEV_MAC:02x?})"
    );
    assert_eq!(&frame[12..], &orig_frame[12..], "{label}: L3/L4 payload must be preserved");
}

// ── 1. Live veth end-to-end production handoff ──

enum LanIngress {
    XdpHandoff(Family),
    TcV6,
    TcV6Tun,
}

enum LanDev {
    Veth(VethPair),
    Tun(std::fs::File, u32),
}

impl LanDev {
    fn ifindex(&self) -> u32 {
        match self {
            Self::Veth(pair) => pair.host_ifindex(),
            Self::Tun(_, ifindex) => *ifindex,
        }
    }

    fn inject(&mut self, peer_ns: &NetNsGuard, frame: &[u8]) {
        match self {
            Self::Veth(pair) => {
                let _peer = peer_ns.enter();
                send_raw_packet(pair.peer(), frame);
            }
            Self::Tun(tun, _) => {
                let raw_l3 = &frame[14..];
                assert_eq!(raw_l3[0] >> 4, 6, "TUN fixture payload must be bare IPv6");
                tun.write_all(raw_l3).expect("inject bare IPv6 packet into TUN");
            }
        }
    }
}

fn open_tun(name: &str) -> (std::fs::File, u32) {
    let tun = std::fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .expect("open /dev/net/tun");
    // SAFETY: ifreq is a plain C struct safe to zero-initialize.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in ifr.ifr_name.iter_mut().zip(name.bytes()) {
        *dst = src as libc::c_char;
    }
    ifr.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    // SAFETY: TUNSETIFF takes a writable ifreq for this open TUN fd.
    let rc = unsafe { libc::ioctl(tun.as_raw_fd(), libc::TUNSETIFF, &mut ifr) };
    assert_eq!(rc, 0, "TUNSETIFF {name}: {}", std::io::Error::last_os_error());
    let up = std::process::Command::new("ip")
        .args(["link", "set", "dev", name, "up"])
        .output()
        .expect("bring up TUN");
    assert!(up.status.success(), "ip link set {name} up: {}", String::from_utf8_lossy(&up.stderr));
    let ifindex = nix::net::if_::if_nametoindex(name).expect("TUN ifindex");
    (tun, ifindex)
}

fn run_live_veth(ingress: LanIngress) {
    let (family, tag, handoff, pure_l3) = match ingress {
        LanIngress::XdpHandoff(Family::V4) => (Family::V4, "v4", true, false),
        LanIngress::XdpHandoff(Family::V6) => (Family::V6, "v6", true, false),
        LanIngress::TcV6 => (Family::V6, "tcv6", false, false),
        LanIngress::TcV6Tun => (Family::V6, "l3v6", false, true),
    };
    let test_ns = NetNsGuard::create(&format!("l2h{tag}"));
    let peer_ns = NetNsGuard::create(&format!("l2p{tag}"));
    // TCAttach::drop also looks up the ifindex in the current netns. Keep the
    // router namespace and LAN device active for the full lifetime of both hooks.
    let _router_ns = test_ns.enter();
    let mut lan_dev = if pure_l3 {
        let (tun, ifindex) = open_tun(&format!("l3l{tag}"));
        LanDev::Tun(tun, ifindex)
    } else {
        LanDev::Veth(VethPair::create_with_netns(&format!("l2l{tag}"), &peer_ns))
    };
    let wan_pair = VethPair::create_with_netns(&format!("l2w{tag}"), &peer_ns);
    let lan_ifindex = lan_dev.ifindex();
    let wan_ifindex = wan_pair.host_ifindex();
    assert_ne!(lan_ifindex, wan_ifindex, "LAN and WAN ifindexes must differ");

    let pin_root = crate::tests::isolated_pin_root(&format!("l2-handoff-live-{tag}"));
    let paths = LandscapeMapPath::from_root(&pin_root);
    let case = seed_route(&pin_root, family, wan_ifindex, CHAIN);

    // Pure TC must run the real LAN family worker, with no XDP program attached.
    let _xdp_link = handoff.then(|| {
        let mut xobj = MaybeUninit::uninit();
        let mut xb = XdpLanRouteSkelBuilder::default();
        xb.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut xopen = xb.open(&mut xobj).expect("open xdp_lan_route");
        reuse_route_neighbours(&mut xopen, &pin_root);
        case.reuse_cache(&mut xopen.maps.rt_cache_ctrl_map, &mut xopen.maps.rt_cache_arena);
        pin_and_reuse_map(&mut xopen.maps.xdp_redirect_able, &paths.xdp_redirect_able).unwrap();
        let xskel = xopen.load().expect("load xdp_lan_route");
        xskel.progs.xdp_lan_route.attach_xdp(lan_ifindex as i32).unwrap()
    });

    let mut tobj = MaybeUninit::uninit();
    let mut tb = TcLanIngressRouteSkelBuilder::default();
    tb.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut topen = tb.open(&mut tobj).expect("open tc_lan_ingress_route");
    {
        let rodata = topen.maps.rodata_data.as_deref_mut().unwrap();
        rodata.xdp_handoff_enabled = handoff;
        if pure_l3 {
            rodata.current_l3_offset = 0;
        }
    }
    case.reuse_cache(&mut topen.maps.rt_cache_ctrl_map, &mut topen.maps.rt_cache_arena);
    pin_and_reuse_map(&mut topen.maps.ip_mac_v4, &paths.ip_mac_v4).unwrap();
    pin_and_reuse_map(&mut topen.maps.ip_mac_v6, &paths.ip_mac_v6).unwrap();
    pin_and_reuse_map(&mut topen.maps.xdp_redirect_able, &paths.xdp_redirect_able).unwrap();
    let tskel = topen.load().expect("load tc_lan_ingress_route");
    if handoff {
        // With XDP attached, a missing handoff must not be masked by ordinary TC routing.
        for slot in 0u32..2 {
            tskel.maps.ls_lan_ingress_tails.delete(&slot.to_ne_bytes()).unwrap();
        }
    }

    // WAN egress root + route (strictly gated on tc_cb_forwarded + CHAIN).
    let mut root_obj = MaybeUninit::uninit();
    let root_skel = load_wan_egress_root(&pin_root, wan_ifindex, &mut root_obj);
    let root_fd = root_skel.progs.tc_wan_egress_root.as_fd().as_raw_fd();
    let mut route_obj = MaybeUninit::uninit();
    let route_skel = load_wan_egress_route(&pin_root, root_fd, &mut route_obj);

    let _tc_in = TCAttach::attach_ingress(&tskel.progs.tc_lan_ingress_route, lan_ifindex as i32);
    let _tc_out =
        TCAttach::attach_egress(&route_skel.progs.tc_wan_egress_route, wan_ifindex as i32);

    let mut capture = {
        let _e = peer_ns.enter();
        open_wan_capture(wan_pair.peer_ifindex())
    };

    let mut check_wire = |label: &str| {
        lan_dev.inject(&peer_ns, &case.packet);
        let wire = recv_matching_frame(&mut capture, &case.packet, label);
        if pure_l3 {
            assert_eq!(
                &wire[12..14],
                &[0x86, 0xdd],
                "{label}: rebuilt Ethernet header must carry IPv6 EtherType 0x86dd"
            );
        }
        assert_final_wan_l2(&wire, &case.packet, label);
        wire
    };
    assert_eq!(case.cached_ifindex(), None);
    let cold = check_wire("cold slot");
    assert_eq!(case.cached_ifindex(), Some(wan_ifindex));
    case.remove_slot(); // No slow-path fallback can pass either warm check.
    assert_eq!(check_wire("cached, conflicting gateway neighbour"), cold);
    if !handoff {
        // Both helpers return TC_ACT_REDIRECT under TEST_RUN. Without a kernel
        // route/neighbour for this gateway, only direct redirect reaches the WAN
        // root and delivers the data frame on the isolated peer.
        tskel.maps.ip_mac_v6.delete(&GW6.octets()).unwrap();
        assert_eq!(check_wire("cached, absent gateway neighbour"), cold);
    }
    case.use_reverse_cache();
    assert_eq!(check_wire("reverse WAN cache, no LAN cache or route slot"), cold);
}

#[test]
#[ignore = "requires root and veth pairs; run with --include-ignored"]
fn xdp_to_tc_cold_vs_warm_live_veth_v4() {
    run_live_veth(LanIngress::XdpHandoff(Family::V4));
}

#[test]
#[ignore = "requires root and veth pairs; run with --include-ignored"]
fn xdp_to_tc_cold_vs_warm_live_veth_v6() {
    run_live_veth(LanIngress::XdpHandoff(Family::V6));
}

#[test]
#[ignore = "requires root and veth pairs; run with --include-ignored"]
fn tc_ipv6_lan_cache_leaves_l2_to_wan_root_live_veth() {
    run_live_veth(LanIngress::TcV6);
}

#[test]
#[ignore = "requires root, /dev/net/tun and network namespaces; run with --include-ignored"]
fn tc_ipv6_pure_l3_lan_to_eth_wan_cold_vs_warm_live_tun() {
    run_live_veth(LanIngress::TcV6Tun);
}

// ── 2. Two-stage BPF_PROG_TEST_RUN comparison (default non-ignored) ──

/// Pick an existing non-loopback interface in the current netns for
/// `BPF_PROG_TEST_RUN`'s `xdp_md.ingress_ifindex` so it differs from
/// `WAN_IFINDEX = 1` (host loopback, always valid for TC `test_run`).
fn find_non_lo_ifindex() -> u32 {
    let mut fallback = None;
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let Ok(raw) = std::fs::read_to_string(entry.path().join("ifindex")) else {
                continue;
            };
            let Ok(idx) = raw.trim().parse::<u32>() else {
                continue;
            };
            if idx == 3 {
                return idx;
            }
            if idx > 1 && fallback.is_none() {
                fallback = Some(idx);
            }
        }
    }
    fallback.unwrap_or(3)
}

fn run_xdp_stage(
    prog: &libbpf_rs::ProgramMut<'_>,
    pkt: &[u8],
    lan_ifindex: u32,
) -> (u32, XdpTcRedirectMeta, Vec<u8>) {
    let mut ctx_in = HandoffXdpMd {
        data: 0,
        data_end: pkt.len() as u32,
        data_meta: 0,
        ingress_ifindex: lan_ifindex,
        ..Default::default()
    };
    let mut ctx_out = HandoffXdpMd::default();
    let mut data_out = vec![0u8; pkt.len() + 64];
    let (ret, out) = {
        let res = prog
            .test_run(ProgramInput {
                data_in: Some(pkt),
                data_out: Some(&mut data_out),
                context_in: Some(ctx_in.as_mut_bytes()),
                context_out: Some(ctx_out.as_mut_bytes()),
                ..Default::default()
            })
            .expect("test_run xdp_lan_route");
        (res.return_value, res.data.expect("xdp data_out").to_vec())
    };
    let meta_len = ctx_out.data as usize;
    let end = ctx_out.data_end as usize;
    assert_eq!(
        meta_len,
        std::mem::size_of::<XdpTcRedirectMeta>(),
        "xdp_lan_route must prepend sizeof(struct xdp_handoff_meta) metadata bytes"
    );
    assert_eq!(end, out.len(), "xdp data_end must match output length");
    let meta = XdpTcRedirectMeta::read_from_bytes(&out[..meta_len])
        .expect("parse xdp_handoff_meta from XDP data_meta");
    let frame = out[meta_len..end].to_vec();
    (ret, meta, frame)
}

fn run_tc_egress_stage(
    prog: &libbpf_rs::ProgramMut<'_>,
    frame: &[u8],
    meta: XdpTcRedirectMeta,
) -> (i32, Vec<u8>, [u32; 5]) {
    // Simulated TC-intro handoff bridge: mirrors `tc_lan_ingress_route`'s
    // `xdp_handoff_check` (`skb->mark = meta.mark`, `tc_cb_mark_forwarded(skb,
    // meta.link_chain_id)`, `bpf_redirect(meta.target_ifindex, 0)`), because
    // `bpf_prog_test_run_skb` cannot carry `skb->data_meta`.
    let mut ctx_in = TestSkb {
        ifindex: meta.target_ifindex,
        mark: meta.mark,
        priority: u32::from(meta.qos),
        cb: [1, u32::from(meta.link_chain_id) << 16, 0, 0, 0],
        ..Default::default()
    };
    let mut ctx_out = TestSkb::default();
    let mut data_out = vec![0u8; frame.len()];
    let ret = prog
        .test_run(ProgramInput {
            data_in: Some(frame),
            data_out: Some(&mut data_out),
            context_in: Some(ctx_in.as_mut_bytes()),
            context_out: Some(ctx_out.as_mut_bytes()),
            ..Default::default()
        })
        .expect("test_run tc_wan_egress_route")
        .return_value as i32;
    (ret, data_out, ctx_out.cb)
}

fn run_staged_test_run(family: Family) {
    const WAN_IFINDEX: u32 = 1; // host loopback: always valid for TC test_run egress
    let lan_ifindex = find_non_lo_ifindex();
    assert_ne!(lan_ifindex, WAN_IFINDEX, "XDP ingress ifindex must differ from WAN_IFINDEX");

    let tag = match family {
        Family::V4 => "v4",
        Family::V6 => "v6",
    };
    let pin_root = crate::tests::isolated_pin_root(&format!("l2-handoff-staged-{tag}"));
    let paths = LandscapeMapPath::from_root(&pin_root);
    let case = seed_route(&pin_root, family, WAN_IFINDEX, CHAIN);

    // Stage 1 (REAL): xdp_lan_route with reused neighbour maps so conflicting
    // NEIGH_MAC is visible on the warm LAN-cache hit.
    let mut xobj = MaybeUninit::uninit();
    let mut xb = XdpLanRouteSkelBuilder::default();
    xb.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut xopen = xb.open(&mut xobj).expect("open xdp_lan_route");
    reuse_route_neighbours(&mut xopen, &pin_root);
    case.reuse_cache(&mut xopen.maps.rt_cache_ctrl_map, &mut xopen.maps.rt_cache_arena);
    pin_and_reuse_map(&mut xopen.maps.xdp_redirect_able, &paths.xdp_redirect_able).unwrap();
    let xskel = xopen.load().expect("load xdp_lan_route");

    // Packet 1 (COLD)
    let (cold_ret, cold_meta, cold_post_xdp) =
        run_xdp_stage(&xskel.progs.xdp_lan_route, &case.packet, lan_ifindex);
    assert_eq!(cold_ret, XDP_PASS, "{family:?} cold: xdp_lan_route must return XDP_PASS");
    assert_eq!(cold_meta.magic, XDP_HANDOFF_TC_REDIRECT_MAGIC);
    assert_eq!(cold_meta.target_ifindex, WAN_IFINDEX);
    assert_eq!(cold_meta.link_chain_id, CHAIN);
    assert_eq!(case.cached_ifindex(), Some(WAN_IFINDEX));
    assert_eq!(cold_post_xdp, case.packet, "cold TC handoff must keep the original frame");

    // Force Packet 2 to take the LAN-cache path.
    case.remove_slot();

    // Packet 2 (WARM)
    let (warm_ret, warm_meta, warm_post_xdp) =
        run_xdp_stage(&xskel.progs.xdp_lan_route, &case.packet, lan_ifindex);
    assert_eq!(warm_ret, XDP_PASS, "{family:?} warm: xdp_lan_route must return XDP_PASS via cache");
    assert_eq!(warm_meta.magic, XDP_HANDOFF_TC_REDIRECT_MAGIC);
    assert_eq!(warm_meta.target_ifindex, WAN_IFINDEX);
    assert_eq!(warm_meta.link_chain_id, CHAIN);
    assert_eq!(warm_post_xdp, case.packet, "cached TC handoff must leave L2 to WAN egress");

    // Stage 2 (REAL): tc_wan_egress_route -> tc_wan_egress_root (bridged from
    // Stage 1 via simulated TC-intro CB stamped from the real XDP meta).
    let mut root_obj = MaybeUninit::uninit();
    let root_skel = load_wan_egress_root(&pin_root, WAN_IFINDEX, &mut root_obj);
    let root_fd = root_skel.progs.tc_wan_egress_root.as_fd().as_raw_fd();
    let mut route_obj = MaybeUninit::uninit();
    let route_skel = load_wan_egress_route(&pin_root, root_fd, &mut route_obj);

    let (cold_tc_ret, cold_final, cold_cb) =
        run_tc_egress_stage(&route_skel.progs.tc_wan_egress_route, &cold_post_xdp, cold_meta);
    assert_eq!(cold_tc_ret, TC_ACT_UNSPEC, "{family:?} staged cold: root must run and exit");
    assert_eq!(cold_cb[2], 0, "{family:?} staged cold: must not fall back to neigh pending");
    assert_final_wan_l2(&cold_final, &case.packet, &format!("{family:?} staged cold"));

    let (warm_tc_ret, warm_final, warm_cb) =
        run_tc_egress_stage(&route_skel.progs.tc_wan_egress_route, &warm_post_xdp, warm_meta);
    assert_eq!(warm_tc_ret, TC_ACT_UNSPEC, "{family:?} staged warm: root must run and exit");
    assert_eq!(warm_cb[2], 0, "{family:?} staged warm: must not fall back to neigh pending");
    assert_final_wan_l2(&warm_final, &case.packet, &format!("{family:?} staged warm"));

    assert_eq!(warm_final, cold_final, "{family:?} staged: cold and warm final frames must match");
}

#[test]
fn xdp_to_tc_cold_vs_warm_staged_v4() {
    run_staged_test_run(Family::V4);
}

#[test]
fn xdp_to_tc_cold_vs_warm_staged_v6() {
    run_staged_test_run(Family::V6);
}

#[test]
fn shaped_chain_switch_replays_qos_from_warm_xdp_routes() {
    use crate::maps::flow_dns::{create_flow_dns_inner_map_v4, create_flow_dns_inner_map_v6};
    use crate::route_backbone::ShapedChains;
    use crate::skel::xdp_lan_exit::XdpLanExitSkelBuilder;
    use landscape_common::domain::flow::FlowMarkInfo;

    const WAN: u32 = 1;
    let lan = find_non_lo_ifindex();
    for family in [Family::V4, Family::V6] {
        let pin = crate::tests::isolated_pin_root("shaped-handoff");
        let case = seed_route(&pin, family, WAN, CHAIN);
        let shaped = ShapedChains::new().unwrap();
        let mut obj = MaybeUninit::uninit();
        let mut builder = XdpLanRouteSkelBuilder::default();
        builder.object_builder_mut().pin_root_path(&pin).unwrap();
        let mut open = builder.open(&mut obj).unwrap();
        case.reuse_cache(&mut open.maps.rt_cache_ctrl_map, &mut open.maps.rt_cache_arena);
        shaped.reuse(&mut open.maps.shaped_chains).unwrap();
        let route = open.load().unwrap();
        let mut exit_obj = MaybeUninit::uninit();
        let exit = XdpLanExitSkelBuilder::default().open(&mut exit_obj).unwrap().load().unwrap();
        route
            .maps
            .xdp_lan_pipe_root_progs
            .update(
                &u32::from(CHAIN).to_ne_bytes(),
                &exit.progs.xdp_lan_exit.as_fd().as_raw_fd().to_ne_bytes(),
                MapFlags::ANY,
            )
            .unwrap();
        route
            .maps
            .xdp_redirect_able
            .update(&WAN.to_ne_bytes(), &1u32.to_ne_bytes(), MapFlags::ANY)
            .unwrap();
        let rule = FlowMarkInfo {
            ip: match family {
                Family::V4 => "203.0.113.9",
                Family::V6 => "2001:db8:113::9",
            }
            .parse()
            .unwrap(),
            mark: 0x0300,
            priority: 100,
            qos: 4,
        };
        match family {
            Family::V4 => create_flow_dns_inner_map_v4(
                &route.maps.flow4_dns_map,
                0,
                std::slice::from_ref(&rule),
            ),
            Family::V6 => create_flow_dns_inner_map_v6(
                &route.maps.flow6_dns_map,
                0,
                std::slice::from_ref(&rule),
            ),
        }
        let prog = &route.progs.xdp_lan_route;
        let direct = || {
            let mut ctx = HandoffXdpMd {
                data_end: case.packet.len() as u32,
                ingress_ifindex: lan,
                ..Default::default()
            };
            let result = prog
                .test_run(ProgramInput {
                    data_in: Some(&case.packet),
                    context_in: Some(ctx.as_mut_bytes()),
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(result.return_value, 4, "XDP_REDIRECT");
        };
        shaped.set(CHAIN + 1, true).unwrap();
        assert_eq!(shaped.active_count(), 1);
        direct();
        assert_eq!(case.cached_ifindex(), Some(WAN));
        case.remove_slot();
        shaped.set(CHAIN, true).unwrap();
        assert_eq!(shaped.active_count(), 2);
        let (action, meta, frame) = run_xdp_stage(prog, &case.packet, lan);
        assert_eq!(action, XDP_PASS);
        assert_eq!(meta.magic, XDP_HANDOFF_TC_REDIRECT_MAGIC);
        assert_eq!(meta.mark, 0x0300);
        assert_eq!((meta.target_ifindex, meta.link_chain_id, meta.qos), (WAN, CHAIN, 4));
        assert_eq!(frame, case.packet);
        shaped.set(CHAIN, false).unwrap();
        assert_eq!(shaped.active_count(), 1);
        shaped.set(CHAIN + 1, false).unwrap();
        assert_eq!(shaped.active_count(), 0);
        direct();
    }
}

#[test]
fn p1_316_01_redirect_capability_change_takes_effect_via_cache_invalidation() {
    use crate::maps::flow_dns::{create_flow_dns_inner_map_v4, create_flow_dns_inner_map_v6};
    use crate::route_backbone::ShapedChains;
    use crate::skel::xdp_lan_exit::XdpLanExitSkelBuilder;
    use landscape_common::domain::flow::FlowMarkInfo;

    const WAN: u32 = 1;
    let lan = find_non_lo_ifindex();
    for family in [Family::V4, Family::V6] {
        let pin = crate::tests::isolated_pin_root("cap-change-inval");
        let case = seed_route(&pin, family, WAN, CHAIN);
        let shaped = ShapedChains::new().unwrap();
        let mut obj = MaybeUninit::uninit();
        let mut builder = XdpLanRouteSkelBuilder::default();
        builder.object_builder_mut().pin_root_path(&pin).unwrap();
        let mut open = builder.open(&mut obj).unwrap();
        case.reuse_cache(&mut open.maps.rt_cache_ctrl_map, &mut open.maps.rt_cache_arena);
        shaped.reuse(&mut open.maps.shaped_chains).unwrap();
        let route = open.load().unwrap();
        let mut exit_obj = MaybeUninit::uninit();
        let exit = XdpLanExitSkelBuilder::default().open(&mut exit_obj).unwrap().load().unwrap();
        route
            .maps
            .xdp_lan_pipe_root_progs
            .update(
                &u32::from(CHAIN).to_ne_bytes(),
                &exit.progs.xdp_lan_exit.as_fd().as_raw_fd().to_ne_bytes(),
                MapFlags::ANY,
            )
            .unwrap();
        route
            .maps
            .xdp_redirect_able
            .update(&WAN.to_ne_bytes(), &1u32.to_ne_bytes(), MapFlags::ANY)
            .unwrap();
        let rule = FlowMarkInfo {
            ip: match family {
                Family::V4 => "203.0.113.9",
                Family::V6 => "2001:db8:113::9",
            }
            .parse()
            .unwrap(),
            mark: 0x0300,
            priority: 100,
            qos: 4,
        };
        match family {
            Family::V4 => create_flow_dns_inner_map_v4(
                &route.maps.flow4_dns_map,
                0,
                std::slice::from_ref(&rule),
            ),
            Family::V6 => create_flow_dns_inner_map_v6(
                &route.maps.flow6_dns_map,
                0,
                std::slice::from_ref(&rule),
            ),
        }

        let prog = &route.progs.xdp_lan_route;
        let run_direct = || {
            let mut ctx = HandoffXdpMd {
                data_end: case.packet.len() as u32,
                ingress_ifindex: lan,
                ..Default::default()
            };
            prog.test_run(ProgramInput {
                data_in: Some(&case.packet),
                context_in: Some(ctx.as_mut_bytes()),
                ..Default::default()
            })
            .unwrap()
            .return_value
        };

        // 1) Warm path uses cached `target.xdp_redirect_able` (zero HASH lookup).
        assert_eq!(run_direct(), 4, "initial cold path uses XDP_REDIRECT");
        assert_eq!(run_direct(), 4, "warm path uses cached XDP_REDIRECT");

        // 2) Capability drops + control plane invalidates cache (mirroring
        //    EbpfWanRouteDataplane::del_redirect_able).
        route.maps.xdp_redirect_able.delete(&WAN.to_ne_bytes()).unwrap();
        case.clear_cache();
        let (action, meta, _) = run_xdp_stage(prog, &case.packet, lan);
        assert_eq!(action, XDP_PASS);
        assert_eq!(meta.magic, XDP_HANDOFF_TC_REDIRECT_MAGIC);
        assert_eq!((meta.target_ifindex, meta.qos), (WAN, 0));

        // 3) Online QoS update Voice (4) -> Bulk (1) + cache invalidation + shaper ON.
        let mut bulk_rule = rule;
        bulk_rule.qos = 1;
        match family {
            Family::V4 => create_flow_dns_inner_map_v4(
                &route.maps.flow4_dns_map,
                0,
                std::slice::from_ref(&bulk_rule),
            ),
            Family::V6 => create_flow_dns_inner_map_v6(
                &route.maps.flow6_dns_map,
                0,
                std::slice::from_ref(&bulk_rule),
            ),
        }
        route
            .maps
            .xdp_redirect_able
            .update(&WAN.to_ne_bytes(), &1u32.to_ne_bytes(), MapFlags::ANY)
            .unwrap();
        case.clear_cache();
        shaped.set(CHAIN, true).unwrap();
        let (action, meta, _) = run_xdp_stage(prog, &case.packet, lan);
        assert_eq!(action, XDP_PASS);
        assert_eq!((meta.target_ifindex, meta.link_chain_id, meta.qos), (WAN, CHAIN, 1));

        // 4) Disable shaper -> same warm entry immediately returns to XDP_REDIRECT.
        shaped.set(CHAIN, false).unwrap();
        assert_eq!(run_direct(), 4, "disabling shaper restores XDP_REDIRECT on warm cache hit");
    }
}

#[cfg(feature = "test-route")]
#[test]
fn p1_316_05_xdp_meta_adjust_failure_falls_back_to_xdp_pass_and_counts() {
    use crate::route_backbone::ShapedChains;
    use crate::tests::route::test_route::TestRouteSkelBuilder;

    const WAN: u32 = 1;
    let lan = find_non_lo_ifindex();
    for family in [Family::V4, Family::V6] {
        let tag = match family {
            Family::V4 => "v4",
            Family::V6 => "v6",
        };
        let pin_root = crate::tests::isolated_pin_root(&format!("meta-fail-pass-{tag}"));
        let paths = LandscapeMapPath::from_root(&pin_root);
        let case = seed_route(&pin_root, family, WAN, CHAIN);
        let shaped = ShapedChains::new().unwrap();
        shaped.set(CHAIN, true).unwrap();

        let mut xobj = MaybeUninit::uninit();
        let mut xb = XdpLanRouteSkelBuilder::default();
        xb.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut xopen = xb.open(&mut xobj).unwrap();
        reuse_route_neighbours(&mut xopen, &pin_root);
        case.reuse_cache(&mut xopen.maps.rt_cache_ctrl_map, &mut xopen.maps.rt_cache_arena);
        pin_and_reuse_map(&mut xopen.maps.xdp_redirect_able, &paths.xdp_redirect_able).unwrap();
        shaped.reuse(&mut xopen.maps.shaped_chains).unwrap();
        let xskel = xopen.load().unwrap();
        // Mark WAN XDP-redirect-able so `shaped_chains` is the sole reason XDP
        // requests TC handoff metadata.
        xskel
            .maps
            .xdp_redirect_able
            .update(&WAN.to_ne_bytes(), &1u32.to_ne_bytes(), MapFlags::ANY)
            .unwrap();

        // Load the test-only XDP harness that trims headroom to 16 B (< 24 B)
        // and tail-calls into the real unmodified `xdp_lan_route`.
        let mut harness_obj = MaybeUninit::uninit();
        let mut harness_builder = TestRouteSkelBuilder::default();
        harness_builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let harness = harness_builder.open(&mut harness_obj).unwrap().load().unwrap();
        harness
            .maps
            .test_xdp_tail_progs
            .update(
                &0u32.to_ne_bytes(),
                &xskel.progs.xdp_lan_route.as_fd().as_raw_fd().to_ne_bytes(),
                MapFlags::ANY,
            )
            .unwrap();

        let mut padded = case.packet.clone();
        assert!(padded.len() <= 96);
        padded.resize(96, 0);

        let run_exhausted = || -> (u32, Vec<u8>) {
            let mut ctx_in = HandoffXdpMd {
                data: 0,
                data_end: padded.len() as u32,
                data_meta: 0,
                ingress_ifindex: lan,
                ..Default::default()
            };
            let mut ctx_out = HandoffXdpMd::default();
            let mut data_out = vec![0u8; padded.len() + 64];
            let (ret, bytes) = {
                let res = harness
                    .progs
                    .test_xdp_exhaust_headroom_and_tailcall
                    .test_run(ProgramInput {
                        data_in: Some(&padded),
                        data_out: Some(&mut data_out),
                        context_in: Some(ctx_in.as_mut_bytes()),
                        context_out: Some(ctx_out.as_mut_bytes()),
                        ..Default::default()
                    })
                    .expect("test_run headroom-exhausted xdp_lan_route");
                (res.return_value, res.data.expect("data_out").to_vec())
            };
            let start = ctx_out.data as usize;
            let end = ctx_out.data_end as usize;
            (ret, bytes[start..end].to_vec())
        };

        let read_fail_cnt = || -> u64 {
            let per_cpu = xskel
                .maps
                .xdp_meta_fail_cnt
                .lookup_percpu(&0u32.to_ne_bytes(), MapFlags::ANY)
                .expect("lookup xdp_meta_fail_cnt")
                .expect("slot 0 exists");
            per_cpu.iter().map(|slot| u64::from_ne_bytes(slot[..8].try_into().unwrap())).sum()
        };

        // 1) Cold path: bpf_xdp_adjust_meta fails -> counter=1, returns XDP_PASS
        //    with frame bytes untouched so ordinary TC ingress can take over.
        let (cold_ret, cold_frame) = run_exhausted();
        assert_eq!(
            cold_ret, XDP_PASS,
            "{family:?}: cold meta adjust failure must return XDP_PASS, never XDP_DROP"
        );
        assert_eq!(cold_frame, padded, "{family:?}: cold frame must stay unmodified");
        assert_eq!(
            read_fail_cnt(),
            1,
            "{family:?}: cold meta adjust failure must increment xdp_meta_fail_cnt"
        );

        // 2) Warm cache hit (slot removed!): meta adjust fails again -> counter=2,
        //    still returns XDP_PASS with untouched frame bytes.
        case.remove_slot();
        let (warm_ret, warm_frame) = run_exhausted();
        assert_eq!(
            warm_ret, XDP_PASS,
            "{family:?}: warm meta adjust failure must return XDP_PASS, never XDP_DROP"
        );
        assert_eq!(warm_frame, padded, "{family:?}: warm frame must stay unmodified");
        assert_eq!(
            read_fail_cnt(),
            2,
            "{family:?}: warm meta adjust failure must increment xdp_meta_fail_cnt"
        );

        // 3) Verify the untouched `XDP_PASS` frame (with NO XDP metadata!) cleanly
        //    falls through `tc_lan_ingress_route` (`xdp_handoff_enabled = true`,
        //    intact TC worker tails) -> `TC_ACT_REDIRECT` with valid forwarded CB!
        let mut tobj = MaybeUninit::uninit();
        let mut tb = TcLanIngressRouteSkelBuilder::default();
        tb.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut topen = tb.open(&mut tobj).expect("open tc_lan_ingress_route");
        topen.maps.rodata_data.as_deref_mut().unwrap().xdp_handoff_enabled = true;
        case.reuse_cache(&mut topen.maps.rt_cache_ctrl_map, &mut topen.maps.rt_cache_arena);
        pin_and_reuse_map(&mut topen.maps.ip_mac_v4, &paths.ip_mac_v4).unwrap();
        pin_and_reuse_map(&mut topen.maps.ip_mac_v6, &paths.ip_mac_v6).unwrap();
        pin_and_reuse_map(&mut topen.maps.xdp_redirect_able, &paths.xdp_redirect_able).unwrap();
        let tskel = topen.load().expect("load tc_lan_ingress_route");

        let mut tc_in = TestSkb {
            ifindex: lan,
            ingress_ifindex: lan,
            ..Default::default()
        };
        let mut tc_out = TestSkb::default();
        let mut tc_data_out = vec![0u8; warm_frame.len()];
        let tc_res = tskel
            .progs
            .tc_lan_ingress_route
            .test_run(ProgramInput {
                data_in: Some(&warm_frame),
                data_out: Some(&mut tc_data_out),
                context_in: Some(tc_in.as_mut_bytes()),
                context_out: Some(tc_out.as_mut_bytes()),
                ..Default::default()
            })
            .expect("test_run tc_lan_ingress_route fallback");
        assert_eq!(
            tc_res.return_value as i32, TC_ACT_REDIRECT,
            "{family:?}: fallback TC ingress must classify & redirect untouched XDP_PASS frame"
        );
        let cb = tc_out.cb;
        assert_eq!(cb[0], 1, "{family:?}: fallback TC ingress must mark frame forwarded");
        assert_eq!(
            cb[1] >> 16,
            u32::from(CHAIN),
            "{family:?}: fallback TC ingress must preserve link_chain_id"
        );
    }
}

#[test]
fn redirect_able_update_preserves_wan_pin_and_flips_warm_xdp_path() {
    use crate::maps::route::cache::WAN_CACHE;
    use crate::maps::{Route4CacheValue, Route6CacheValue};
    use crate::route_backbone::ShapedChains;
    use crate::skel::xdp_lan_exit::XdpLanExitSkelBuilder;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const WAN_A: u32 = 1;
    const WAN_B: u32 = 2;
    const UNRELATED_LAN: u32 = 99;
    let lan = find_non_lo_ifindex();

    for family in [Family::V4, Family::V6] {
        let tag = match family {
            Family::V4 => "v4",
            Family::V6 => "v6",
        };
        let pin = crate::tests::isolated_pin_root(&format!("redirect-able-wan-pin-{tag}"));
        let case = seed_route(&pin, family, WAN_A, CHAIN);
        let shaped = ShapedChains::new().unwrap();

        let mut obj = MaybeUninit::uninit();
        let mut builder = XdpLanRouteSkelBuilder::default();
        builder.object_builder_mut().pin_root_path(&pin).unwrap();
        let mut open = builder.open(&mut obj).unwrap();
        case.reuse_cache(&mut open.maps.rt_cache_ctrl_map, &mut open.maps.rt_cache_arena);
        shaped.reuse(&mut open.maps.shaped_chains).unwrap();
        let route = open.load().unwrap();

        let mut exit_obj = MaybeUninit::uninit();
        let exit = XdpLanExitSkelBuilder::default().open(&mut exit_obj).unwrap().load().unwrap();
        route
            .maps
            .xdp_lan_pipe_root_progs
            .update(
                &u32::from(CHAIN).to_ne_bytes(),
                &exit.progs.xdp_lan_exit.as_fd().as_raw_fd().to_ne_bytes(),
                MapFlags::ANY,
            )
            .unwrap();
        route
            .maps
            .xdp_redirect_able
            .update(&WAN_A.to_ne_bytes(), &1u32.to_ne_bytes(), MapFlags::ANY)
            .unwrap();

        // Seed dual-WAN WAN_PIN return-path bindings in the shared RouteCache.
        let src4 = Ipv4Addr::new(192, 168, 1, 10);
        let dst4_a = Ipv4Addr::new(198, 51, 100, 10);
        let dst4_b = Ipv4Addr::new(198, 51, 100, 20);
        let src6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x10);
        let dst6_a = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x10);
        let dst6_b = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0x20);
        case.route_cache.put_v4_l2(
            WAN_CACHE,
            src4,
            dst4_a,
            8080,
            51000,
            6,
            Route4CacheValue {
                ifindex: WAN_A,
                link_chain_id: CHAIN,
                xdp_redirect_able: 1,
                has_mac: 1,
                ..Default::default()
            },
        );
        case.route_cache.put_v4_l2(
            WAN_CACHE,
            src4,
            dst4_b,
            8080,
            52000,
            6,
            Route4CacheValue {
                ifindex: WAN_B,
                link_chain_id: CHAIN + 1,
                xdp_redirect_able: 1,
                has_mac: 1,
                ..Default::default()
            },
        );
        case.route_cache.put_v6_l2(
            WAN_CACHE,
            src6,
            dst6_a,
            8080,
            53000,
            6,
            Route6CacheValue {
                ifindex: WAN_A,
                link_chain_id: CHAIN,
                xdp_redirect_able: 1,
                has_mac: 1,
                ..Default::default()
            },
        );
        case.route_cache.put_v6_l2(
            WAN_CACHE,
            src6,
            dst6_b,
            8080,
            54000,
            6,
            Route6CacheValue {
                ifindex: WAN_B,
                link_chain_id: CHAIN + 1,
                xdp_redirect_able: 1,
                has_mac: 1,
                ..Default::default()
            },
        );

        let prog = &route.progs.xdp_lan_route;
        let run_direct = || -> u32 {
            let mut ctx = HandoffXdpMd {
                data_end: case.packet.len() as u32,
                ingress_ifindex: lan,
                ..Default::default()
            };
            prog.test_run(ProgramInput {
                data_in: Some(&case.packet),
                context_in: Some(ctx.as_mut_bytes()),
                ..Default::default()
            })
            .unwrap()
            .return_value
        };

        // Warm cache on WAN_A (unshaped, redirect_able=1) -> XDP_REDIRECT (4).
        assert_eq!(run_direct(), 4);
        case.remove_slot();
        assert_eq!(run_direct(), 4);

        let wg0 = case.route_cache.wan_gen_for_test();

        // 1) Unrelated LAN interface toggles redirect_able -> wan_gen unchanged,
        //    all V4 & V6 WAN_PIN return bindings survive 100%, warm XDP stays XDP_REDIRECT!
        case.route_cache.update_xdp_redirect_able_for_ifindex(UNRELATED_LAN, false);
        assert_eq!(case.route_cache.wan_gen_for_test(), wg0);
        assert_eq!(
            case.route_cache
                .lookup_v4_l2(Some(WAN_CACHE), src4, dst4_a, 8080, 51000, 6)
                .unwrap()
                .ifindex,
            WAN_A
        );
        assert_eq!(
            case.route_cache
                .lookup_v4_l2(Some(WAN_CACHE), src4, dst4_b, 8080, 52000, 6)
                .unwrap()
                .ifindex,
            WAN_B
        );
        assert_eq!(
            case.route_cache
                .lookup_v6_l2(Some(WAN_CACHE), src6, dst6_a, 8080, 53000, 6)
                .unwrap()
                .ifindex,
            WAN_A
        );
        assert_eq!(
            case.route_cache
                .lookup_v6_l2(Some(WAN_CACHE), src6, dst6_b, 8080, 54000, 6)
                .unwrap()
                .ifindex,
            WAN_B
        );
        assert_eq!(run_direct(), 4);

        // 2) WAN_A loses redirect capability -> wan_gen STILL unchanged, WAN_A & WAN_B
        //    WAN_PIN return bindings stay pinned, AND warm XDP immediately switches to XDP_PASS!
        route
            .maps
            .xdp_redirect_able
            .update(&WAN_A.to_ne_bytes(), &0u32.to_ne_bytes(), MapFlags::ANY)
            .unwrap();
        case.route_cache.update_xdp_redirect_able_for_ifindex(WAN_A, false);
        assert_eq!(case.route_cache.wan_gen_for_test(), wg0);
        let (action, meta, _) = run_xdp_stage(prog, &case.packet, lan);
        assert_eq!(action, XDP_PASS);
        assert_eq!((meta.target_ifindex, meta.link_chain_id), (WAN_A, CHAIN));
        assert_eq!(
            case.route_cache
                .lookup_v4_l2(Some(WAN_CACHE), src4, dst4_a, 8080, 51000, 6)
                .unwrap()
                .xdp_redirect_able,
            0
        );
        assert_eq!(
            case.route_cache
                .lookup_v4_l2(Some(WAN_CACHE), src4, dst4_b, 8080, 52000, 6)
                .unwrap()
                .xdp_redirect_able,
            1
        );

        // 3) Re-enable WAN_A -> warm XDP immediately resumes XDP_REDIRECT!
        route
            .maps
            .xdp_redirect_able
            .update(&WAN_A.to_ne_bytes(), &1u32.to_ne_bytes(), MapFlags::ANY)
            .unwrap();
        case.route_cache.update_xdp_redirect_able_for_ifindex(WAN_A, true);
        assert_eq!(case.route_cache.wan_gen_for_test(), wg0);
        assert_eq!(run_direct(), 4);
    }
}

#[test]
#[ignore = "requires root, veth pairs, and real kernel tc/cake; run with --include-ignored"]
fn xdp_warm_cache_live_veth_real_cake_tin_e2e_v4() {
    use crate::maps::flow_dns::create_flow_dns_inner_map_v4;
    use crate::route_backbone::ShapedChains;
    use crate::skel::tc_wan_egress_exit::TcWanEgressExitSkelBuilder;
    use landscape_common::domain::flow::FlowMarkInfo;

    let test_ns = NetNsGuard::create("l2cake");
    let peer_ns = NetNsGuard::create("l2cakep");
    let _router_ns = test_ns.enter();
    let mut lan_dev = LanDev::Veth(VethPair::create_with_netns("l2cl", &peer_ns));
    let wan_pair = VethPair::create_with_netns("l2cw", &peer_ns);
    let lan_ifindex = lan_dev.ifindex();
    let wan_ifindex = wan_pair.host_ifindex();

    // Install real HTB + CAKE diffserv4 on WAN host veth matching production layout.
    let run_tc = |args: &[&str]| {
        let out = std::process::Command::new("tc").args(args).output().expect("spawn tc");
        assert!(
            out.status.success(),
            "tc {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let wan_name = wan_pair.host();
    let cid = format!("1:{CHAIN:x}");
    let leaf = format!("{:x}:", 0x100u16 + CHAIN);
    let chain_dec = CHAIN.to_string();
    run_tc(&[
        "qdisc", "replace", "dev", wan_name, "root", "handle", "1:", "htb", "default", "0xfff",
    ]);
    run_tc(&[
        "class",
        "replace",
        "dev",
        wan_name,
        "parent",
        "1:",
        "classid",
        "1:fff",
        "htb",
        "rate",
        "100000kbit",
        "ceil",
        "100000kbit",
    ]);
    run_tc(&[
        "class",
        "replace",
        "dev",
        wan_name,
        "parent",
        "1:",
        "classid",
        &cid,
        "htb",
        "rate",
        "100000kbit",
        "ceil",
        "100000kbit",
    ]);
    run_tc(&[
        "qdisc",
        "replace",
        "dev",
        wan_name,
        "parent",
        &cid,
        "handle",
        &leaf,
        "cake",
        "bandwidth",
        "50000kbit",
        "diffserv4",
    ]);
    run_tc(&[
        "filter", "replace", "dev", wan_name, "parent", "1:", "protocol", "all", "pref",
        &chain_dec, "handle", &chain_dec, "fw", "flowid", &cid,
    ]);

    let pin_root = crate::tests::isolated_pin_root("l2-handoff-live-cake");
    let paths = LandscapeMapPath::from_root(&pin_root);
    let case = seed_route(&pin_root, Family::V4, wan_ifindex, CHAIN);
    let shaped = ShapedChains::new().unwrap();
    shaped.set(CHAIN, true).unwrap();

    // Load XDP LAN route.
    let mut xobj = MaybeUninit::uninit();
    let mut xb = XdpLanRouteSkelBuilder::default();
    xb.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut xopen = xb.open(&mut xobj).unwrap();
    reuse_route_neighbours(&mut xopen, &pin_root);
    case.reuse_cache(&mut xopen.maps.rt_cache_ctrl_map, &mut xopen.maps.rt_cache_arena);
    pin_and_reuse_map(&mut xopen.maps.xdp_redirect_able, &paths.xdp_redirect_able).unwrap();
    shaped.reuse(&mut xopen.maps.shaped_chains).unwrap();
    let xskel = xopen.load().unwrap();

    // Seed Voice (4) DNS rule for 203.0.113.9.
    let mut rule = FlowMarkInfo {
        ip: "203.0.113.9".parse().unwrap(),
        mark: 0x0000,
        priority: 100,
        qos: 4,
    };
    create_flow_dns_inner_map_v4(&xskel.maps.flow4_dns_map, 0, std::slice::from_ref(&rule));
    // Mark WAN XDP-redirect-able so ONLY `shaped_chains` forces TC handoff!
    xskel
        .maps
        .xdp_redirect_able
        .update(&wan_ifindex.to_ne_bytes(), &1u32.to_ne_bytes(), MapFlags::ANY)
        .unwrap();

    // Load TC LAN ingress consumer (tails cleared -> ONLY real xdp_handoff_check can forward).
    let mut tobj = MaybeUninit::uninit();
    let mut tb = TcLanIngressRouteSkelBuilder::default();
    tb.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut topen = tb.open(&mut tobj).unwrap();
    topen.maps.rodata_data.as_deref_mut().unwrap().xdp_handoff_enabled = true;
    case.reuse_cache(&mut topen.maps.rt_cache_ctrl_map, &mut topen.maps.rt_cache_arena);
    pin_and_reuse_map(&mut topen.maps.ip_mac_v4, &paths.ip_mac_v4).unwrap();
    pin_and_reuse_map(&mut topen.maps.ip_mac_v6, &paths.ip_mac_v6).unwrap();
    pin_and_reuse_map(&mut topen.maps.xdp_redirect_able, &paths.xdp_redirect_able).unwrap();
    let tskel = topen.load().unwrap();
    for slot in 0u32..2 {
        tskel.maps.ls_lan_ingress_tails.delete(&slot.to_ne_bytes()).unwrap();
    }

    // Load WAN egress exit + root + route so skb->priority folds into ((0x100+CHAIN)<<16)|qos.
    let mut exit_obj = MaybeUninit::uninit();
    let mut exit_open = TcWanEgressExitSkelBuilder::default().open(&mut exit_obj).unwrap();
    exit_open.maps.rodata_data.as_deref_mut().unwrap().current_chain = u32::from(CHAIN);
    let exit_skel = exit_open.load().unwrap();
    let exit_fd = exit_skel.progs.tc_wan_egress_exit_redirect.as_fd().as_raw_fd();

    let mut root_obj = MaybeUninit::uninit();
    let root_skel = load_wan_egress_root(&pin_root, wan_ifindex, &mut root_obj);
    root_skel
        .maps
        .tc_from_lan_exit_map
        .update(&0u32.to_ne_bytes(), &(exit_fd as u32).to_ne_bytes(), MapFlags::ANY)
        .unwrap();
    let root_fd = root_skel.progs.tc_wan_egress_root.as_fd().as_raw_fd();
    let mut route_obj = MaybeUninit::uninit();
    let route_skel = load_wan_egress_route(&pin_root, root_fd, &mut route_obj);

    // Attach TC consumer BEFORE XDP producer!
    let _tc_in = TCAttach::attach_ingress(&tskel.progs.tc_lan_ingress_route, lan_ifindex as i32);
    let _tc_out =
        TCAttach::attach_egress(&route_skel.progs.tc_wan_egress_route, wan_ifindex as i32);
    let _xdp_link = xskel.progs.xdp_lan_route.attach_xdp(lan_ifindex as i32).unwrap();

    let mut capture = {
        let _e = peer_ns.enter();
        open_wan_capture(wan_pair.peer_ifindex())
    };

    let read_cake_tin_pkts = || -> [u64; 4] {
        let out = std::process::Command::new("tc")
            .args(["-j", "-s", "qdisc", "show", "dev", wan_name])
            .output()
            .unwrap();
        assert!(out.status.success());
        let rows: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout).unwrap();
        let cake = rows.iter().find(|r| r["kind"] == "cake").expect("cake stats row");
        let tins = cake["tins"].as_array().expect("cake tins array");
        assert_eq!(tins.len(), 4, "diffserv4 must expose 4 tins");
        [
            tins[0]["sent_packets"].as_u64().unwrap_or(0),
            tins[1]["sent_packets"].as_u64().unwrap_or(0),
            tins[2]["sent_packets"].as_u64().unwrap_or(0),
            tins[3]["sent_packets"].as_u64().unwrap_or(0),
        ]
    };

    // 1) Cold packet classified Voice -> CAKE tin[3] (Voice) increments!
    let before = read_cake_tin_pkts();
    lan_dev.inject(&peer_ns, &case.packet);
    let wire1 = recv_matching_frame(&mut capture, &case.packet, "cold Voice");
    assert_final_wan_l2(&wire1, &case.packet, "cold Voice");
    let after1 = read_cake_tin_pkts();
    assert!(
        after1[3] > before[3],
        "cold Voice packet must increment CAKE tin[3]: before={before:?}, after={after1:?}"
    );

    // 2) Warm cache hit (slot removed!) MUST still traverse real xdp_handoff_check -> CAKE tin[3]!
    case.remove_slot();
    lan_dev.inject(&peer_ns, &case.packet);
    let wire2 = recv_matching_frame(&mut capture, &case.packet, "warm Voice");
    assert_final_wan_l2(&wire2, &case.packet, "warm Voice");
    let after2 = read_cake_tin_pkts();
    assert!(
        after2[3] > after1[3],
        "warm Voice hit must increment CAKE tin[3]: before={after1:?}, after={after2:?}"
    );

    // 3) Online QoS change Voice (4) -> Bulk (1) + cache invalidation -> CAKE tin[0] (Bulk)!
    {
        use landscape_common::net::MacAddr;
        use landscape_common::route::{RouteTargetInfo, WanRouteTarget};
        let mut info = RouteTargetInfo::dummy(
            wan_ifindex,
            "",
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        );
        info.mac = Some(MacAddr::from(NEIGH_MAC));
        let target = WanRouteTarget::link(CHAIN, info);
        crate::maps::route::seed_flow_targets_v4(
            &xskel.maps.rt4_flow_target_map,
            0,
            &[(target, 1)],
        );
    }
    rule.qos = 1;
    create_flow_dns_inner_map_v4(&xskel.maps.flow4_dns_map, 0, std::slice::from_ref(&rule));
    case.clear_cache();
    lan_dev.inject(&peer_ns, &case.packet);
    let wire3 = recv_matching_frame(&mut capture, &case.packet, "reclassified Bulk");
    assert_final_wan_l2(&wire3, &case.packet, "reclassified Bulk");
    let after3 = read_cake_tin_pkts();
    assert!(
        after3[0] > after2[0],
        "reclassified Bulk packet must increment CAKE tin[0]: before={after2:?}, after={after3:?}"
    );
}

#[test]
#[ignore = "microbenchmark for KVM BPF_PROG_TEST_RUN warm-path comparison"]
fn bench_xdp_warm_cache_unshaped_vs_shaped() {
    use crate::maps::flow_dns::{create_flow_dns_inner_map_v4, create_flow_dns_inner_map_v6};
    use crate::route_backbone::ShapedChains;
    use crate::skel::xdp_lan_exit::XdpLanExitSkelBuilder;
    use landscape_common::domain::flow::FlowMarkInfo;

    const WAN: u32 = 1;
    const REPEAT: u32 = 10_000;
    const BATCHES: usize = 15;
    let lan = find_non_lo_ifindex();

    for family in [Family::V4, Family::V6] {
        let pin = crate::tests::isolated_pin_root("bench-xdp-warm");
        let case = seed_route(&pin, family, WAN, CHAIN);
        let shaped = ShapedChains::new().unwrap();
        let mut obj = MaybeUninit::uninit();
        let mut builder = XdpLanRouteSkelBuilder::default();
        builder.object_builder_mut().pin_root_path(&pin).unwrap();
        let mut open = builder.open(&mut obj).unwrap();
        case.reuse_cache(&mut open.maps.rt_cache_ctrl_map, &mut open.maps.rt_cache_arena);
        shaped.reuse(&mut open.maps.shaped_chains).unwrap();
        let route = open.load().unwrap();
        let mut exit_obj = MaybeUninit::uninit();
        let exit = XdpLanExitSkelBuilder::default().open(&mut exit_obj).unwrap().load().unwrap();
        route
            .maps
            .xdp_lan_pipe_root_progs
            .update(
                &u32::from(CHAIN).to_ne_bytes(),
                &exit.progs.xdp_lan_exit.as_fd().as_raw_fd().to_ne_bytes(),
                MapFlags::ANY,
            )
            .unwrap();
        route
            .maps
            .xdp_redirect_able
            .update(&WAN.to_ne_bytes(), &1u32.to_ne_bytes(), MapFlags::ANY)
            .unwrap();
        let rule = FlowMarkInfo {
            ip: match family {
                Family::V4 => "203.0.113.9",
                Family::V6 => "2001:db8:113::9",
            }
            .parse()
            .unwrap(),
            mark: 0x0300,
            priority: 100,
            qos: 4,
        };
        match family {
            Family::V4 => create_flow_dns_inner_map_v4(
                &route.maps.flow4_dns_map,
                0,
                std::slice::from_ref(&rule),
            ),
            Family::V6 => create_flow_dns_inner_map_v6(
                &route.maps.flow6_dns_map,
                0,
                std::slice::from_ref(&rule),
            ),
        }
        let prog = &route.progs.xdp_lan_route;

        // Warm up the route cache.
        let mut ctx = HandoffXdpMd {
            data_end: case.packet.len() as u32,
            ingress_ifindex: lan,
            ..Default::default()
        };
        let warm_init = prog
            .test_run(ProgramInput {
                data_in: Some(&case.packet),
                context_in: Some(ctx.as_mut_bytes()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(warm_init.return_value, 4);
        case.remove_slot();

        let measure = |label: &str, expect_ret: u32| {
            let mut samples = Vec::with_capacity(BATCHES);
            for i in 0..(BATCHES + 3) {
                let mut c = HandoffXdpMd {
                    data_end: case.packet.len() as u32,
                    ingress_ifindex: lan,
                    ..Default::default()
                };
                let r = prog
                    .test_run(ProgramInput {
                        data_in: Some(&case.packet),
                        context_in: Some(c.as_mut_bytes()),
                        repeat: REPEAT,
                        ..Default::default()
                    })
                    .unwrap();
                assert_eq!(r.return_value, expect_ret, "{label} return value mismatch");
                if i >= 3 {
                    samples.push(r.duration.as_nanos() as u64);
                }
            }
            samples.sort_unstable();
            let med = samples[samples.len() / 2];
            let min = samples[0];
            println!("BENCH_XDP_WARM family={family:?} mode={label} med_ns={med} min_ns={min}");
        };

        shaped.set(CHAIN, false).unwrap();
        shaped.set(CHAIN + 1, false).unwrap();
        measure("unshaped_global_off", 4);

        shaped.set(CHAIN + 1, true).unwrap();
        measure("unshaped_other_chain_on", 4);

        shaped.set(CHAIN, true).unwrap();
        measure("shaped_this_chain_on", XDP_PASS);
    }
}

#[test]
fn shaped_chain_defaults_unclassified_warm_xdp_route_to_best_effort() {
    use crate::maps::flow_dns::{create_flow_dns_inner_map_v4, create_flow_dns_inner_map_v6};
    use crate::route_backbone::ShapedChains;
    use crate::skel::xdp_lan_exit::XdpLanExitSkelBuilder;
    use landscape_common::domain::flow::{FlowMarkInfo, QOS_UNSET};

    const WAN: u32 = 1;
    let lan = find_non_lo_ifindex();
    for family in [Family::V4, Family::V6] {
        let pin = crate::tests::isolated_pin_root("shaped-handoff-be");
        let case = seed_route(&pin, family, WAN, CHAIN);
        let shaped = ShapedChains::new().unwrap();
        let mut obj = MaybeUninit::uninit();
        let mut builder = XdpLanRouteSkelBuilder::default();
        builder.object_builder_mut().pin_root_path(&pin).unwrap();
        let mut open = builder.open(&mut obj).unwrap();
        case.reuse_cache(&mut open.maps.rt_cache_ctrl_map, &mut open.maps.rt_cache_arena);
        shaped.reuse(&mut open.maps.shaped_chains).unwrap();
        let route = open.load().unwrap();
        let mut exit_obj = MaybeUninit::uninit();
        let exit = XdpLanExitSkelBuilder::default().open(&mut exit_obj).unwrap().load().unwrap();
        route
            .maps
            .xdp_lan_pipe_root_progs
            .update(
                &u32::from(CHAIN).to_ne_bytes(),
                &exit.progs.xdp_lan_exit.as_fd().as_raw_fd().to_ne_bytes(),
                MapFlags::ANY,
            )
            .unwrap();
        route
            .maps
            .xdp_redirect_able
            .update(&WAN.to_ne_bytes(), &1u32.to_ne_bytes(), MapFlags::ANY)
            .unwrap();
        let rule = FlowMarkInfo {
            ip: match family {
                Family::V4 => "203.0.113.9",
                Family::V6 => "2001:db8:113::9",
            }
            .parse()
            .unwrap(),
            mark: 0x0300,
            priority: 100,
            qos: QOS_UNSET,
        };
        match family {
            Family::V4 => create_flow_dns_inner_map_v4(
                &route.maps.flow4_dns_map,
                0,
                std::slice::from_ref(&rule),
            ),
            Family::V6 => create_flow_dns_inner_map_v6(
                &route.maps.flow6_dns_map,
                0,
                std::slice::from_ref(&rule),
            ),
        }
        let prog = &route.progs.xdp_lan_route;
        let mut ctx = HandoffXdpMd {
            data_end: case.packet.len() as u32,
            ingress_ifindex: lan,
            ..Default::default()
        };
        let cold = prog
            .test_run(ProgramInput {
                data_in: Some(&case.packet),
                context_in: Some(ctx.as_mut_bytes()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(cold.return_value, 4, "unshaped cold path uses XDP_REDIRECT");
        assert_eq!(case.cached_ifindex(), Some(WAN));

        // Force warm cache hit and enable shaping: unclassified route must land in Best Effort (2).
        case.remove_slot();
        shaped.set(CHAIN, true).unwrap();
        let (action, meta, frame) = run_xdp_stage(prog, &case.packet, lan);
        assert_eq!(action, XDP_PASS);
        assert_eq!(meta.magic, XDP_HANDOFF_TC_REDIRECT_MAGIC);
        assert_eq!(meta.mark, 0x0300);
        assert_eq!((meta.target_ifindex, meta.link_chain_id, meta.qos), (WAN, CHAIN, 2));
        assert_eq!(frame, case.packet);
    }
}

#[test]
fn p1_316_06_fail_safe_handoff_diverts_unshaped_warm_xdp_to_tc_and_restores() {
    use crate::maps::flow_dns::{create_flow_dns_inner_map_v4, create_flow_dns_inner_map_v6};
    use crate::route_backbone::ShapedChains;
    use crate::skel::xdp_lan_exit::XdpLanExitSkelBuilder;
    use landscape_common::domain::flow::FlowMarkInfo;

    const WAN: u32 = 1;
    let lan = find_non_lo_ifindex();
    for family in [Family::V4, Family::V6] {
        let pin = crate::tests::isolated_pin_root("fail-safe-handoff");
        let case = seed_route(&pin, family, WAN, CHAIN);
        let shaped = ShapedChains::new().unwrap();
        let mut obj = MaybeUninit::uninit();
        let mut builder = XdpLanRouteSkelBuilder::default();
        builder.object_builder_mut().pin_root_path(&pin).unwrap();
        let mut open = builder.open(&mut obj).unwrap();
        case.reuse_cache(&mut open.maps.rt_cache_ctrl_map, &mut open.maps.rt_cache_arena);
        shaped.reuse(&mut open.maps.shaped_chains).unwrap();
        let route = open.load().unwrap();
        let mut exit_obj = MaybeUninit::uninit();
        let exit = XdpLanExitSkelBuilder::default().open(&mut exit_obj).unwrap().load().unwrap();
        route
            .maps
            .xdp_lan_pipe_root_progs
            .update(
                &u32::from(CHAIN).to_ne_bytes(),
                &exit.progs.xdp_lan_exit.as_fd().as_raw_fd().to_ne_bytes(),
                MapFlags::ANY,
            )
            .unwrap();
        route
            .maps
            .xdp_redirect_able
            .update(&WAN.to_ne_bytes(), &1u32.to_ne_bytes(), MapFlags::ANY)
            .unwrap();
        let rule = FlowMarkInfo {
            ip: match family {
                Family::V4 => "203.0.113.9",
                Family::V6 => "2001:db8:113::9",
            }
            .parse()
            .unwrap(),
            mark: 0x0300,
            priority: 100,
            qos: 4,
        };
        match family {
            Family::V4 => create_flow_dns_inner_map_v4(
                &route.maps.flow4_dns_map,
                0,
                std::slice::from_ref(&rule),
            ),
            Family::V6 => create_flow_dns_inner_map_v6(
                &route.maps.flow6_dns_map,
                0,
                std::slice::from_ref(&rule),
            ),
        }
        let prog = &route.progs.xdp_lan_route;

        // Warm the route cache while unshaped -> XDP_REDIRECT (4).
        let mut ctx = HandoffXdpMd {
            data_end: case.packet.len() as u32,
            ingress_ifindex: lan,
            ..Default::default()
        };
        let cold = prog
            .test_run(ProgramInput {
                data_in: Some(&case.packet),
                context_in: Some(ctx.as_mut_bytes()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(cold.return_value, 4, "unshaped cold path uses XDP_REDIRECT");
        case.remove_slot();

        // Arm fail-safe mode with NO individual chain bit set -> warm XDP must
        // divert to TC handoff with cached QoS (4) instead of bypassing!
        assert!(!shaped.is_enabled(CHAIN));
        shaped.set_fail_safe_all(true);
        assert!(shaped.is_fail_safe_all());
        assert!(shaped.active_count() >= 1);
        let (action, meta, frame) = run_xdp_stage(prog, &case.packet, lan);
        assert_eq!(action, XDP_PASS, "fail-safe must divert warm hit to TC");
        assert_eq!(meta.magic, XDP_HANDOFF_TC_REDIRECT_MAGIC);
        assert_eq!((meta.target_ifindex, meta.link_chain_id, meta.qos), (WAN, CHAIN, 4));
        assert_eq!(frame, case.packet);

        // Clearing fail-safe with no shaped chains restores zero-overhead XDP_REDIRECT.
        shaped.set_fail_safe_all(false);
        assert!(!shaped.is_fail_safe_all());
        assert_eq!(shaped.active_count(), 0);
        let mut ctx2 = HandoffXdpMd {
            data_end: case.packet.len() as u32,
            ingress_ifindex: lan,
            ..Default::default()
        };
        let warm_after = prog
            .test_run(ProgramInput {
                data_in: Some(&case.packet),
                context_in: Some(ctx2.as_mut_bytes()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(warm_after.return_value, 4, "clearing fail-safe must restore XDP_REDIRECT");
    }
}
