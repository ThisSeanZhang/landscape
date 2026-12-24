//! Live datapath checks for host-injected native container Flow edges.
//!
//! These tests create a container-shaped netns whose `eth0` is a veth peer of
//! a sender netns, attach the production `attach_native_flow_edge` hook inside
//! the target netns, and push a real 802.1Q frame via the test-only VLAN push
//! program. They require root, iproute2 and bpffs:
//!
//! ```text
//! cargo test -p landscape-ebpf --features test-misc native_flow_edge -- --ignored --nocapture
//! ```

use std::{
    mem::MaybeUninit,
    net::{Ipv4Addr, UdpSocket},
    path::PathBuf,
    process::Command,
    time::Duration,
};

use etherparse::PacketBuilder;
use libbpf_rs::skel::{OpenSkel, SkelBuilder as _};

use crate::{
    native_flow_edge::{NativeFlowEdgeHandle, attach_native_flow_edge},
    tests::{
        helper::net::{NetNsGuard, TCAttach, send_raw_packet},
        test_tproxy_packet::TestTproxyPacketSkelBuilder,
    },
};

const TARGET_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const TARGET_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const REMOTE_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const CLIENT_PORT: u16 = 40000;
const REMOTE_PORT: u16 = 53;
// `test_tproxy_vlan_push` pushes VLAN ID 0x0c23, whose low byte is flow 35.
const TEST_FLOW_ID: u16 = 0x23;

struct NativeEdgeEnv {
    target: NetNsGuard,
    peer: NetNsGuard,
    peer_if: String,
}

impl NativeEdgeEnv {
    fn new(tag: &str) -> Self {
        let target = NetNsGuard::create(&format!("{tag}t"));
        let peer = NetNsGuard::create(&format!("{tag}p"));
        let peer_if = format!("{tag}i{}", std::process::id());
        Self { target, peer, peer_if }.setup()
    }

    fn setup(self) -> Self {
        let target_ip = TARGET_IP.to_string();
        let peer_ip = PEER_IP.to_string();
        {
            let _e = self.target.enter();
            run_checked(&[
                "ip",
                "link",
                "add",
                "eth0",
                "type",
                "veth",
                "peer",
                "name",
                &self.peer_if,
                "netns",
                self.peer.name(),
            ]);
            run_checked(&["ip", "link", "set", "dev", "lo", "up"]);
            run_checked(&["ip", "link", "set", "dev", "eth0", "address", "02:00:00:00:00:01"]);
            run_checked(&["ip", "addr", "add", &format!("{target_ip}/24"), "dev", "eth0"]);
            run_checked(&["ip", "link", "set", "dev", "eth0", "up"]);
        }
        {
            let _e = self.peer.enter();
            run_checked(&[
                "ip",
                "link",
                "set",
                "dev",
                &self.peer_if,
                "address",
                "02:00:00:00:00:02",
            ]);
            run_checked(&["ip", "addr", "add", &format!("{peer_ip}/24"), "dev", &self.peer_if]);
            run_checked(&["ip", "link", "set", "dev", &self.peer_if, "up"]);
        }
        self
    }

    fn netns_path(&self) -> PathBuf {
        PathBuf::from("/run/netns").join(self.target.name())
    }

    fn bind_udp_in_target(&self, bind_ip: Ipv4Addr, port: u16) -> UdpSocket {
        let _e = self.target.enter();
        let socket = UdpSocket::bind((bind_ip, port)).expect("bind test socket");
        socket.set_read_timeout(Some(Duration::from_secs(5))).expect("set read timeout");
        socket
    }

    fn send_tagged_udp(&self, dst_ip: Ipv4Addr, src_port: u16, dst_port: u16, payload: &[u8]) {
        let builder = PacketBuilder::ethernet2(PEER_MAC, TARGET_MAC)
            .ipv4(PEER_IP.octets(), dst_ip.octets(), 64)
            .udp(src_port, dst_port);
        let mut frame = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut frame, payload).expect("build UDP frame");
        let _e = self.peer.enter();
        send_raw_packet(&self.peer_if, &frame);
    }

    fn ingress_filter(&self) -> String {
        let output = Command::new("tc")
            .args(["-n", self.target.name(), "filter", "show", "dev", "eth0", "ingress"])
            .output()
            .expect("tc filter show");
        assert!(
            output.status.success(),
            "tc filter show failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }
}

fn run_checked(args: &[&str]) {
    let output = Command::new(args[0]).args(&args[1..]).output().expect("run command");
    assert!(
        output.status.success(),
        "{args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn attach_edge(
    env: &NativeEdgeEnv,
    config: landscape_common::system::container::ContainerFlowEdgeConfig,
) -> NativeFlowEdgeHandle {
    attach_native_flow_edge(env.netns_path(), config).await.expect("attach native flow edge")
}

// Keep the push program (and its attached egress hook) alive for the test.
macro_rules! attach_vlan_push {
    ($env:expr, $push_object:ident, $push_skel:ident, $hook:ident) => {
        let pin_root = crate::tests::isolated_pin_root("nfe");
        let mut push_builder = TestTproxyPacketSkelBuilder::default();
        push_builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut $push_object = MaybeUninit::uninit();
        let $push_skel = push_builder.open(&mut $push_object).unwrap().load().unwrap();
        let peer_ifindex = {
            let _e = $env.peer.enter();
            nix::net::if_::if_nametoindex($env.peer_if.as_str()).expect("peer ifindex")
        };
        let $hook = {
            let _e = $env.peer.enter();
            TCAttach::attach_egress(&$push_skel.progs.test_tproxy_vlan_push, peer_ifindex as i32)
        };
    };
}

#[tokio::test]
#[ignore = "requires root, iproute2 and bpffs; run with --features test-misc -- --ignored"]
async fn tproxy_edge_assigns_tagged_udp_to_container_socket() {
    use landscape_common::system::container::{ContainerFlowEdgeConfig, ContainerFlowEdgeMode};

    let env = NativeEdgeEnv::new("nfet");
    let server = env.bind_udp_in_target(Ipv4Addr::UNSPECIFIED, 0);
    let proxy_port = server.local_addr().expect("local addr").port();

    let config = ContainerFlowEdgeConfig {
        enable: true,
        mode: ContainerFlowEdgeMode::Tproxy,
        server_addr: Ipv4Addr::UNSPECIFIED,
        server_port: proxy_port,
        ..Default::default()
    };
    let handle = attach_edge(&env, config).await;
    assert!(env.ingress_filter().contains("tproxy_ingress"));

    attach_vlan_push!(env, push_object, push_skel, _push_hook);

    let payload = [0xaa, 0xbb, 0xcc, 0xdd];
    env.send_tagged_udp(REMOTE_IP, CLIENT_PORT, REMOTE_PORT, &payload);

    let mut buf = [0u8; 64];
    let (len, src) = server.recv_from(&mut buf).expect("tagged UDP packet did not reach socket");
    assert_eq!(&buf[..len], &payload);
    assert_eq!(src.ip(), PEER_IP);
    assert_eq!(src.port(), CLIENT_PORT);

    handle.detach().await.expect("detach native flow edge");
    assert!(!env.ingress_filter().contains("tproxy_ingress"));
}

#[tokio::test]
#[ignore = "requires root, iproute2 and bpffs; run with --features test-misc -- --ignored"]
async fn multiple_tproxy_edge_uses_flow_id_port() {
    use landscape_common::system::container::{ContainerFlowEdgeConfig, ContainerFlowEdgeMode};

    let env = NativeEdgeEnv::new("nfem");
    let server = env.bind_udp_in_target(Ipv4Addr::UNSPECIFIED, 12000 + TEST_FLOW_ID);

    let config = ContainerFlowEdgeConfig {
        enable: true,
        mode: ContainerFlowEdgeMode::MultipleTproxy,
        server_addr: Ipv4Addr::UNSPECIFIED,
        server_port: 0,
        ..Default::default()
    };
    let handle = attach_edge(&env, config).await;

    attach_vlan_push!(env, push_object, push_skel, _push_hook);

    let payload = [0x11, 0x22, 0x33, 0x44];
    env.send_tagged_udp(REMOTE_IP, CLIENT_PORT + 1, REMOTE_PORT + 1, &payload);

    let mut buf = [0u8; 64];
    let (len, src) =
        server.recv_from(&mut buf).expect("multiple tproxy packet did not reach flow port");
    assert_eq!(&buf[..len], &payload);
    assert_eq!(src.ip(), PEER_IP);
    assert_eq!(src.port(), CLIENT_PORT + 1);

    handle.detach().await.expect("detach native flow edge");
}

#[tokio::test]
#[ignore = "requires root, iproute2 and bpffs; run with --features test-misc -- --ignored"]
async fn route_edge_strips_tag_and_delivers_to_container_stack() {
    use landscape_common::system::container::{ContainerFlowEdgeConfig, ContainerFlowEdgeMode};

    let env = NativeEdgeEnv::new("nfer");
    let server = env.bind_udp_in_target(TARGET_IP, 5353);
    let config = ContainerFlowEdgeConfig {
        enable: true,
        mode: ContainerFlowEdgeMode::Route,
        ..Default::default()
    };
    let handle = attach_edge(&env, config).await;
    assert!(env.ingress_filter().contains("route_mode_ingr"));

    attach_vlan_push!(env, push_object, push_skel, _push_hook);

    let payload = [0x55, 0x66, 0x77, 0x88];
    env.send_tagged_udp(TARGET_IP, CLIENT_PORT + 2, 5353, &payload);

    let mut buf = [0u8; 64];
    let (len, src) = server.recv_from(&mut buf).expect("route-mode packet did not reach stack");
    assert_eq!(&buf[..len], &payload);
    assert_eq!(src.ip(), PEER_IP);
    assert_eq!(src.port(), CLIENT_PORT + 2);

    handle.detach().await.expect("detach native flow edge");
    assert!(!env.ingress_filter().contains("route_mode_ingr"));
}
