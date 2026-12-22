//! Verify traffic across a PPPoE link between two network namespaces.
//! The peer has no IP address on Ethernet, so both directions require encapsulation.
use super::cmd::{cmd_output, enter_netns};
use super::env::{EnvConfig, PPPoETestEnv};
use super::runner::{ClientSpec, start_client, wait_for_running};
use super::{MapSpaceCleanup, require_root};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::{Child, Command};
use std::thread;
use std::time::Duration;

const CLIENT: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
const SERVER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const TIMEOUT: Duration = Duration::from_secs(30);

struct Peer(Child);

impl Peer {
    fn start(env: &PPPoETestEnv) -> Self {
        // Isolate hooks, test credentials, PID files and child processes
        // in disposable mount and PID namespaces.
        // Kernel PPPoE keeps veth checksum offload metadata intact. A
        // userspace relay can pass unfinished TCP checksums to the peer.
        let script = r#"
            mount -t tmpfs tmpfs /etc/ppp
            mount -t tmpfs tmpfs /run
            umask 077
            touch /etc/ppp/options
            printf '%s\n' 'pppoe-user * pppoe-pass *' >/etc/ppp/chap-secrets
            printf '%s\n' require-chap refuse-eap refuse-pap refuse-mschap \
                refuse-mschap-v2 nobsdcomp nodeflate +ipv6 >/etc/ppp/ac-options
            exec pppoe-server -F -k -g pppoe.so -I "$1" -L "$2" -R "$3" \
                -N 1 -O /etc/ppp/ac-options
        "#;
        let child = Command::new("ip")
            .args(["netns", "exec", env.server_ns()])
            .args(["unshare", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc"])
            .args(["sh", "-ec", script, "pppoe-test", env.server_iface()])
            .arg(SERVER.to_string())
            .arg(CLIENT.to_string())
            .spawn()
            .expect("start isolated pppoe-server");
        Self(child)
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn ping(ns: &str, ip: Ipv4Addr, size: &str) {
    cmd_output(
        "ip",
        &[
            "netns",
            "exec",
            ns,
            "ping",
            "-n",
            "-c",
            "2",
            "-w",
            "5",
            "-M",
            "dont",
            "-s",
            size,
            &ip.to_string(),
        ],
    )
    .expect("ping over PPPoE");
}

fn transfer(env: &PPPoETestEnv) {
    // Bind each socket on a dedicated thread so setns never moves the
    // test runtime. Sockets retain their namespace after the thread exits.
    let client = env.client_ns().to_owned();
    let listener = thread::spawn(move || {
        enter_netns(&client).unwrap();
        TcpListener::bind((CLIENT, 0)).unwrap()
    })
    .join()
    .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = env.server_ns().to_owned();
    let mut sender = thread::spawn(move || {
        enter_netns(&server).unwrap();
        TcpStream::connect_timeout(&addr, TIMEOUT).unwrap()
    })
    .join()
    .unwrap();
    let (mut receiver, peer) = listener.accept().unwrap();
    assert_eq!(peer.ip(), SERVER);
    receiver.set_read_timeout(Some(TIMEOUT)).unwrap();
    sender.set_write_timeout(Some(TIMEOUT)).unwrap();
    let tx = thread::spawn(move || {
        let mut bytes = vec![0u8; 2 * 1024 * 1024];
        rand::fill(&mut bytes[..]);
        sender.write_all(&bytes).unwrap();
        bytes
    });
    let mut received = Vec::new();
    receiver.read_to_end(&mut received).unwrap();
    assert!(received == tx.join().unwrap(), "TCP data changed on the PPP link");
}

async fn run(scenario: &str, mtu: u16) {
    require_root();
    let _cleanup = MapSpaceCleanup::new(scenario);
    let cfg = EnvConfig::default();
    let env = PPPoETestEnv::up(&cfg).unwrap();
    let _peer = Peer::start(&env);
    let spec = ClientSpec {
        username: cfg.username,
        password: cfg.password,
        mtu,
        echo_interval_secs: None,
        redial_backoff_base_secs: Some(1),
    };
    let client = start_client(env.client_ns(), scenario, env.client_info(), &spec);
    wait_for_running(&client.status, TIMEOUT).await.unwrap();
    let session = client.link.snapshot().session;
    let iface = session.iface().unwrap();
    assert_eq!(iface.mtu, Some(mtu));
    assert_eq!(iface.ipcp.unwrap().local, CLIENT);
    assert_eq!(iface.ipcp.unwrap().peer, SERVER);
    for (ns, device, local, peer) in [
        (env.client_ns(), env.client_info().name.as_str(), CLIENT, SERVER),
        (env.server_ns(), "ppp0", SERVER, CLIENT),
    ] {
        let addresses =
            cmd_output("ip", &["-n", ns, "-o", "-4", "addr", "show", "dev", device]).unwrap();
        assert!(addresses.contains(&format!("inet {local} peer {peer}/32")), "{addresses}");
    }
    let link = cmd_output("ip", &["-n", env.server_ns(), "-o", "link", "show", "ppp0"]).unwrap();
    assert!(link.contains(&format!(" mtu {mtu} ")), "peer MTU: {link}");
    ping(env.client_ns(), SERVER, "56");
    ping(env.server_ns(), CLIENT, "56");
    if mtu == 512 {
        assert!(iface.v6_linklocal.is_none());
        ping(env.server_ns(), CLIENT, "1000");
    } else {
        transfer(&env);
    }
    let state = client.link.clone();
    client.stop_and_join(TIMEOUT).unwrap();
    assert!(!state.snapshot().session.is_up());
    let remaining = cmd_output(
        "ip",
        &["-n", env.client_ns(), "-o", "-4", "addr", "show", "dev", &env.client_info().name],
    )
    .unwrap();
    assert!(!remaining.contains(&CLIENT.to_string()), "{remaining}");
}

#[tokio::test]
#[ignore = "requires root, eBPF, /dev/ppp, pppd, rp-pppoe, unshare and ping"]
async fn link_carries_bidirectional_pings_and_preserves_tcp_payload() {
    run("tcp-transfer", 1492).await;
}

#[tokio::test]
#[ignore = "requires root, eBPF, /dev/ppp, pppd, rp-pppoe, unshare and ping"]
async fn small_mru_allows_fragmented_ping() {
    run("small-mru", 512).await;
}
