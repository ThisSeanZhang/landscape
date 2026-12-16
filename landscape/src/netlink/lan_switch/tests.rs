use std::process::Command;

use netlink_packet_route::link::{AfSpecBridge, BridgeVlanInfo};

use super::{PortMode::*, *};

const MAC: MacAddr = MacAddr(2, 0, 0, 0, 1, 1);
const CUSTOM: MacAddr = MacAddr(2, 0, 0, 0, 2, 2);

fn plan() -> LanSwitchPlan {
    LanSwitchPlan {
        bridge_mac: MAC,
        vlans: BTreeMap::from([(1, None), (20, Some(CUSTOM)), (21, None), (22, None)]),
        ports: BTreeMap::from([
            ("access".into(), BTreeMap::from([(1, Untagged)])),
            ("trunk".into(), BTreeMap::from([(20, Tagged), (21, Tagged), (22, Tagged)])),
        ]),
    }
}

#[test]
fn reject_invalid_switch_plans_before_opening_netlink() {
    for vid in [0, 4095] {
        let mut p = plan();
        p.vlans.insert(vid, None);
        assert!(p.validate().is_err());
    }
    for addr in [MacAddr::zero(), MacAddr::broadcast()] {
        let mut p = plan();
        p.bridge_mac = addr;
        assert!(p.validate().is_err());
        let mut p = plan();
        p.vlans.insert(1, Some(addr));
        assert!(p.validate().is_err());
    }
    let mut p = plan();
    p.ports.get_mut("access").unwrap().insert(20, Untagged);
    assert!(p.validate().is_err());
    p.ports.get_mut("access").unwrap().insert(20, Tagged);
    p.validate().unwrap();
    p.vlans.remove(&20);
    assert!(p.validate().is_err());
    let mut p = plan();
    p.ports.insert("ld_sw.1".into(), BTreeMap::from([(20, Tagged)]));
    assert!(p.validate().is_err());
}

#[test]
fn switch_plan_allows_eight_tags_plus_a_native_lan_per_port() {
    let mut p = plan();
    p.vlans = (1..=10).map(|vid| (vid, None)).collect();
    p.ports.insert("trunk".into(), (1..=8).map(|vid| (vid, Tagged)).collect());
    p.ports.get_mut("trunk").unwrap().insert(9, Untagged);
    p.validate().unwrap();
    p.ports.get_mut("trunk").unwrap().insert(10, Tagged);
    assert!(p.validate().is_err());
}

#[test]
fn decode_compressed_vlan_ranges_and_independent_pvid_flags() {
    let vlan = |vid, flags| AfSpecBridge::VlanInfo(BridgeVlanInfo { vid, flags });
    let input = [
        vlan(1, Flags::Pvid),
        vlan(2, Flags::Untagged),
        vlan(20, Flags::RangeBegin),
        vlan(22, Flags::RangeEnd),
    ];
    let table = state::decode_vlans(&input).unwrap();
    assert_eq!(table.len(), 5);
    assert_eq!(table[&1], Flags::Pvid);
    assert_eq!(table[&2], Flags::Untagged);
    assert_eq!(table[&21], Flags::empty());
    assert!(state::decode_vlans(&input[..3]).is_err());
    assert!(state::decode_vlans(&input[3..]).is_err());
    assert!(state::decode_vlans(&[input[2].clone(), vlan(10, Flags::RangeEnd)]).is_err());
}

fn isolate() {
    // Each test runs on its own OS thread with a current-thread Tokio runtime.
    // Fail before sending any netlink request if the namespace cannot be created.
    assert_eq!(
        unsafe { libc::unshare(libc::CLONE_NEWNET) },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
}

fn run(command: &str) -> String {
    let mut args = command.split_ascii_whitespace();
    let output = Command::new(args.next().unwrap()).args(args).output().unwrap();
    assert!(output.status.success(), "{command}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap()
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires a private Linux network namespace, CAP_NET_ADMIN and iproute2"]
async fn kernel_switch_lifecycle() -> Result<()> {
    isolate();
    let mut p = plan();
    run("ip link add access address 02:00:00:00:00:01 type dummy");
    assert!(snapshot().await?.is_none());
    let update = reconcile(&p).await?;
    assert!(update.changed);
    assert_eq!(update.missing_ifaces, BTreeSet::from(["trunk".to_owned()]));
    let initial = update.state;
    assert_eq!(initial.bridge.mac, MAC);
    assert!(initial.bridge.up && initial.vlan_filtering);
    assert_eq!(initial.default_pvid, 0);
    assert_eq!(initial.self_vlans.len(), 4);
    assert!(initial.self_vlans.values().all(Flags::is_empty));
    assert_eq!(initial.interfaces[&20].mac, CUSTOM);
    assert_eq!(initial.interfaces[&1].mac, MAC);
    assert!(initial.interfaces.values().all(|link| link.up));
    assert!(initial.ports["access"].link.up);
    assert_eq!(initial.ports["access"].vlans, BTreeMap::from([(1, Flags::Pvid | Flags::Untagged)]));
    assert_eq!(snapshot().await?, Some(initial.clone()));
    assert!(!reconcile(&p).await?.changed);

    run("ip link add trunk type dummy");
    let update = reconcile(&p).await?;
    assert!(update.missing_ifaces.is_empty());
    assert_eq!(
        update.state.ports["trunk"].vlans,
        BTreeMap::from([(20, Flags::empty()), (21, Flags::empty()), (22, Flags::empty()),])
    );
    assert_eq!(update.state.interfaces, initial.interfaces);
    assert!(!reconcile(&p).await?.changed);

    // Force drift from outside Landscape, including an accidental PVID on a trunk.
    run("bridge vlan add dev trunk vid 1 pvid untagged");
    run("bridge vlan del dev ld_sw vid 20 self");
    run("ip link set ld_sw.1 down");
    run("ip link set access down");
    let repaired = reconcile(&p).await?;
    assert!(repaired.changed);
    assert_eq!(repaired.state, update.state);
    assert!(!reconcile(&p).await?.changed);

    // Changing the default PVID implicitly rewrites the kernel's port VLAN tables.
    run("ip link set ld_sw type bridge vlan_default_pvid 99");
    run("ip link set ld_sw address 02:00:00:00:ff:ee");
    assert_eq!(reconcile(&p).await?.state, update.state);
    assert!(!reconcile(&p).await?.changed);

    p.ports.insert("access".into(), BTreeMap::from([(1, Tagged), (20, Untagged)]));
    p.ports.remove("trunk");
    p.vlans.remove(&21);
    p.vlans.insert(20, None);
    let moved = reconcile(&p).await?.state;
    assert_eq!(moved.ports["access"].vlans[&1], Flags::empty());
    assert_eq!(moved.ports["access"].vlans[&20], Flags::Pvid | Flags::Untagged);
    assert_eq!(moved.interfaces[&20].index, initial.interfaces[&20].index);
    assert_eq!(moved.interfaces[&20].mac, MAC);
    assert!(!moved.interfaces.contains_key(&21));
    assert!(!moved.self_vlans.contains_key(&21));
    assert!(!run("ip link show trunk").contains("master"));
    assert!(!reconcile(&p).await?.changed);

    p.ports.clear();
    p.vlans.clear();
    let empty = reconcile(&p).await?.state;
    assert_eq!(empty.bridge, initial.bridge);
    assert!(empty.ports.is_empty() && empty.interfaces.is_empty() && empty.self_vlans.is_empty());
    assert!(!reconcile(&p).await?.changed);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires a private Linux network namespace, CAP_NET_ADMIN and iproute2"]
async fn kernel_preserves_unowned_links_and_existing_vlan_devices() -> Result<()> {
    isolate();
    let mut p = plan();
    run("ip link add ld_sw type bridge");
    assert!(reconcile(&p).await.is_err());
    run("ip link del ld_sw");
    run("ip link add other type bridge");
    run("ip link add access type dummy");
    run("ip link set access master other");
    assert!(reconcile(&p).await.is_err());
    assert!(run("ip link show access").contains("master other"));
    assert!(snapshot().await?.is_none());
    run("ip link set access nomaster");
    run("ip link add ld_sw.20 type dummy");
    assert!(reconcile(&p).await.is_err());
    assert!(snapshot().await?.is_none());
    run("ip link del ld_sw.20");
    run("ip link add eth0 type dummy");
    run("ip link set eth0 up");
    run("ip link add link eth0 name eth0.10 type vlan id 10");
    p.ports.insert("eth0.10".into(), BTreeMap::from([(20, Tagged)]));
    assert!(reconcile(&p).await.is_err());
    p.ports.insert("eth0.10".into(), BTreeMap::from([(20, Untagged)]));
    let state = reconcile(&p).await?.state;
    assert_eq!(state.ports["eth0.10"].vlans[&20], Flags::Pvid | Flags::Untagged);
    assert!(run("ip -d link show eth0.10").contains("id 10"));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires private Linux network namespaces, CAP_NET_ADMIN and iproute2"]
async fn handover_distinguishes_remote_veth_peer_from_local_vlan_parent() -> Result<()> {
    isolate();
    run("ip link add old_lan type bridge");
    let handle = create_handle()?;
    let index = state::links(&handle).await?["old_lan"].index;
    let local_tid = unsafe { libc::gettid() };
    // Keep the peer's namespace alive with an fd. Its ifindex intentionally
    // matches the old bridge's ifindex in the test thread's namespace.
    let _peer_ns = std::thread::spawn(move || {
        isolate();
        run(&format!("ip link add peer index {index} type veth peer name extra netns {local_tid}"));
        std::fs::File::open("/proc/thread-self/ns/net")
    })
    .join()
    .unwrap()?;
    run("ip link set extra master old_lan");
    run("ip link add access type dummy");
    run("ip link set access master old_lan");
    let bridges = BTreeMap::from([("old_lan".into(), BTreeSet::from(["access".into()]))]);
    let gateways = BTreeMap::new();
    let plan = plan();
    run("ip link add link old_lan name old_lan.9 type vlan id 9");
    assert!(handover(&plan, &bridges, &gateways).await.is_err());
    assert!(snapshot().await?.is_none());
    assert!(run("ip link show access").contains("master old_lan"));
    run("ip link del old_lan.9");
    let update = handover(&plan, &bridges, &gateways).await?;
    assert!(update.state.ports.contains_key("access"));
    let live = state::links(&handle).await?;
    assert!(!live.contains_key("old_lan"));
    assert!(live["extra"].controller.is_none());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires a private Linux network namespace, CAP_NET_ADMIN and iproute2"]
async fn handover_resumes_two_bridges_with_a_vlan_member() -> Result<()> {
    isolate();
    for name in ["home", "iot"] {
        run(&format!("ip link add {name} type bridge"));
        run(&format!("ip link set {name} up"));
    }
    run("ip link add eth0 type dummy");
    run("ip link add link eth0 name eth0.10 type vlan id 10");
    run("ip link set eth0 master home up");
    run("ip link set eth0.10 master iot up");
    run("ip addr add 10.1.0.1/24 dev home");
    run("ip addr add 10.2.0.1/24 dev iot");
    let handle = create_handle()?;
    let before = state::links(&handle).await?;
    let bridges = BTreeMap::from([
        ("home".into(), BTreeSet::from(["eth0".into()])),
        ("iot".into(), BTreeSet::from(["eth0.10".into()])),
    ]);
    let gateways = BTreeMap::from([
        ("home".into(), (1, "10.1.0.1".parse()?, 24)),
        ("iot".into(), (2, "10.2.0.1".parse()?, 24)),
    ]);
    let mut plan = LanSwitchPlan {
        bridge_mac: MAC,
        vlans: BTreeMap::from([(1, None), (2, None)]),
        ports: BTreeMap::from([
            ("eth0".into(), BTreeMap::from([(1, Untagged)])),
            ("eth0.10".into(), BTreeMap::from([(2, Untagged)])),
        ]),
    };

    // A child on the second bridge must stop the entire move before touching the first.
    run("ip link add link iot name child type vlan id 99");
    assert!(handover(&plan, &bridges, &gateways).await.is_err());
    assert!(snapshot().await?.is_none());
    assert!(run("ip link show eth0").contains("master home"));
    assert!(run("ip link show eth0.10").contains("master iot"));
    run("ip link del child");

    // Simulate a restart after only the first port moved, before its PVID was set.
    let ports = std::mem::take(&mut plan.ports);
    let initial = reconcile(&plan).await?.state;
    plan.ports = ports;
    run("ip link set eth0 master ld_sw");
    let update = handover(&plan, &bridges, &gateways).await?;
    let live = state::links(&handle).await?;
    assert!(!live.contains_key("home") && !live.contains_key("iot"));
    assert_eq!(initial.interfaces, update.state.interfaces);
    for (name, vid) in [("eth0", 1), ("eth0.10", 2)] {
        assert_eq!(live[name].index, before[name].index);
        assert_eq!(update.state.ports[name].vlans, BTreeMap::from([(vid, Untagged.flags())]));
        assert!(run(&format!("ip -4 addr show ld_sw.{vid}")).contains(&format!("10.{vid}.0.1/24")));
    }
    assert!(run("ip -d link show eth0.10").contains("id 10"));
    // A restart between deleting the old bridges and committing completion is harmless.
    assert!(!handover(&plan, &bridges, &gateways).await?.changed);
    Ok(())
}
