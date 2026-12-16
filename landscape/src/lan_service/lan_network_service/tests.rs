use std::collections::BTreeMap;

use landscape_common::domain::iface::{CreateDevType, IfaceZoneType, NetworkIfaceConfig};
use serde_json::json;

use super::*;

const MAC: MacAddr = MacAddr(2, 0, 0, 0, 0, 1);

fn network(vid: u16) -> CreateLanNetworkConfig {
    serde_json::from_value(json!({"vid": vid, "name": format!("LAN {vid}")})).unwrap()
}

async fn setup() -> LanNetworkService {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let mut port = NetworkIfaceConfig::crate_bridge("p0".into(), Some(IfaceZoneType::Lan));
    port.create_dev_type = CreateDevType::NoNeedToCreate;
    db.iface_store().checked_upsert(port).await.unwrap();
    LanNetworkService::new(&db)
}

#[tokio::test]
async fn plan_tracks_network_ids_and_keeps_empty_lans() -> Result<()> {
    let service = setup().await;
    let mut native = service.create(network(20)).await?;
    let tagged = service.create(network(10)).await?;
    let mut empty = network(30);
    empty.mac = Some(MacAddr(2, 0, 0, 0, 0, 2));
    let empty = service.create(empty).await?;
    service.save_member(native.id, "p0".into(), false, None).await?;
    service.save_member(tagged.id, "p0".into(), true, None).await?;
    assert!(service.save_member(empty.id, "p0".into(), false, None).await.is_err());
    assert!(service.members(empty.id).await?.is_empty());
    let old = native.clone();
    native.vid = 25;
    native.name = "renamed".into();
    service.update(native).await?;
    assert!(matches!(service.update(old.clone()).await, Err(DbError::Conflict)));
    let plan = service.switch_plan(MAC).await?;
    assert_eq!(plan.vlans, BTreeMap::from([(10, None), (25, None), (30, empty.mac)]));
    assert_eq!(
        plan.ports["p0"],
        BTreeMap::from([(10, PortMode::Tagged), (25, PortMode::Untagged)])
    );
    let deleted = service.delete(old.id).await?;
    assert_eq!(deleted.iface_name, "ld_sw.25");
    assert!(service.update(old).await.is_err());
    assert_eq!(service.list().await?, vec![tagged, empty]);
    assert_eq!(
        service.switch_plan(MAC).await?.ports["p0"],
        BTreeMap::from([(10, PortMode::Tagged)])
    );
    Ok(())
}

#[tokio::test]
async fn stale_member_edits_cannot_overwrite_or_recreate() -> Result<()> {
    let service = setup().await;
    let id = service.create(network(1)).await?.id;
    let first = service.save_member(id, "p0".into(), false, None).await?;
    let edited = service.save_member(id, "p0".into(), true, Some(first.update_at)).await?;
    for version in [None, Some(first.update_at)] {
        assert!(matches!(
            service.save_member(id, "p0".into(), false, version).await,
            Err(DbError::Conflict)
        ));
    }
    assert_eq!(service.members(id).await?, vec![edited.clone()]);
    service.remove_member(id, "p0".into()).await?;
    assert!(matches!(
        service.save_member(id, "p0".into(), false, Some(edited.update_at)).await,
        Err(DbError::Conflict)
    ));
    assert!(service.members(id).await?.is_empty());
    assert!(service.switch_plan(MAC).await?.ports.is_empty());
    Ok(())
}

#[test]
fn inconsistent_snapshots_fail_before_applying_anything() {
    let lan: LanNetworkConfig = network(1).into();
    let other: LanNetworkConfig = network(2).into();
    let member = |id| LanNetworkMemberConfig {
        lan_network_id: id,
        iface_name: "p0".into(),
        tagged: false,
        update_at: 0.0,
    };
    for members in [
        vec![member(Uuid::new_v4())],
        vec![member(lan.id), member(lan.id)],
        vec![member(lan.id), member(other.id)],
    ] {
        let snapshot = LanTopology {
            networks: vec![lan.clone(), other.clone()],
            members,
        };
        assert!(build_plan(snapshot, MAC).is_err());
    }
    let snapshot = LanTopology {
        networks: vec![lan, network(1).into()],
        members: vec![],
    };
    assert!(build_plan(snapshot, MAC).is_err());
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires a private Linux network namespace, CAP_NET_ADMIN and iproute2"]
async fn reconcile_database_in_private_netns() -> Result<()> {
    assert_eq!(
        unsafe { libc::unshare(libc::CLONE_NEWNET) },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
    let service = setup().await;
    let mut network = service.create(network(10)).await?;
    service.save_member(network.id, "p0".into(), false, None).await?;
    assert!(lan_switch::snapshot().await?.is_none());
    assert!(service.reconcile(MAC).await?.missing_ports.contains("p0"));
    assert!(
        std::process::Command::new("ip")
            .args(["link", "add", "p0", "type", "dummy"])
            .status()?
            .success()
    );
    let other = service.clone();
    let (a, b) = tokio::try_join!(service.reconcile(MAC), other.reconcile(MAC))?;
    assert_ne!(a.changed, b.changed);
    assert_eq!(a.state, b.state);
    assert!(a.state.ports["p0"].vlans.contains_key(&10));
    network.vid = 11;
    let id = network.id;
    service.update(network).await?;
    let updated = service.reconcile(MAC).await?;
    assert!(updated.state.ports["p0"].vlans.contains_key(&11));
    assert!(!updated.state.interfaces.contains_key(&10));
    service.delete(id).await?;
    let empty = service.reconcile(MAC).await?;
    assert!(empty.state.interfaces.is_empty() && empty.state.ports.is_empty());
    assert!(!service.reconcile(MAC).await?.changed);
    Ok(())
}
