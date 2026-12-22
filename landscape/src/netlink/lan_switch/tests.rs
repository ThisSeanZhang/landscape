use std::process::Command;

use netlink_packet_route::link::{AfSpecBridge, BridgeVlanInfo};

use super::{PortMode::*, *};

const MAC: MacAddr = MacAddr(2, 0, 0, 0, 1, 1);
const CUSTOM: MacAddr = MacAddr(2, 0, 0, 0, 2, 2);

#[test]
fn lan_gateway_requires_ethernet_and_a_nonzero_unicast_mac() {
    assert_eq!(lan_gateway_mac(&DeviceType::Ethernet, Some(MAC)), Some(MAC));
    for mac in [None, Some(MacAddr::zero()), Some(MacAddr(1, 0, 0, 0, 0, 1))] {
        assert_eq!(lan_gateway_mac(&DeviceType::Ethernet, mac), None);
    }
    for kind in [DeviceType::Tunnel, DeviceType::Ppp, DeviceType::UnSupport] {
        assert_eq!(lan_gateway_mac(&kind, Some(MAC)), None);
    }
}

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
    run("ip link add foreign type dummy");
    run("ip link set foreign master ld_sw");
    assert!(reconcile(&p).await.is_err());
    assert!(run("ip link show foreign").contains("master ld_sw"));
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
