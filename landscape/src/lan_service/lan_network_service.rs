//! LAN configuration and switch lifecycle.
mod member;
pub use member::{LanMemberManager, build_member_configs};
mod startup;
use landscape_common::domain::lan::route::RouteLanServiceConfig;
pub use startup::bridge_mac;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use landscape_common::database::{
    error::DbError, store::ConfigStore, validator::ValidatableConfig,
};
use landscape_common::domain::lan::network::{
    CreateLanNetworkConfig, LanNetworkConfig, LanNetworkMemberConfig, LanTopologySnapshot,
    OrphanLanService, ReplaceLanTopology, error::LanNetworkConfigError,
};
use landscape_common::net::MacAddr;
use landscape_database::lan_network::{
    AssignedService, DeletedLanNetwork, LanTopology,
    repository::{LanInterface, LanNetworkMemberRepository, LanNetworkRepository},
};
use landscape_database::provider::LandscapeDBServiceProvider;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::netlink::lan_switch::{self, LanSwitchPlan, PortMode, SwitchUpdate};

#[derive(Clone)]
pub struct LanNetworkService {
    db: LandscapeDBServiceProvider,
    ifaces: landscape_database::iface::repository::NetIfaceRepository,
    networks: LanNetworkRepository,
    members: LanNetworkMemberRepository,
    // Serialize the entire read/apply sequence with topology edits across clones.
    topology_lock: Arc<Mutex<()>>,
}

impl LanNetworkService {
    pub fn new(db: &LandscapeDBServiceProvider) -> Self {
        Self {
            db: db.clone(),
            ifaces: db.iface_store(),
            networks: db.lan_network_store(),
            members: db.lan_network_member_store(),
            topology_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Only explicit legacy records are persisted. In their absence an address
    /// service owns the lifetime of the SVI route and the member ingress hooks.
    pub async fn effective_routes(&self) -> Result<Vec<RouteLanServiceConfig>, DbError> {
        let mut routes: BTreeMap<_, _> = self
            .db
            .route_lan_service_store()
            .list()
            .await?
            .into_iter()
            .map(|r| (r.lan_network_id, r))
            .collect();
        let dhcp = self.db.dhcp_v4_server_store().list().await?;
        let ipv6 = self.db.lan_ipv6_v2_service_store().list().await?;
        let v4 = dhcp.into_iter().filter(|c| c.enable).map(|c| c.lan_network_id);
        let v6 = ipv6.into_iter().filter(|c| c.enable).map(|c| c.lan_network_id);
        for lan_network_id in v4.chain(v6) {
            // Explicit opt-outs and static routes take precedence, even on dual-stack LANs.
            routes.entry(lan_network_id).or_insert(RouteLanServiceConfig {
                lan_network_id,
                enable: true,
                update_at: 0.0,
                static_routes: None,
            });
        }
        Ok(routes.into_values().collect())
    }

    pub async fn topology_snapshot(&self) -> Result<LanTopologySnapshot, DbError> {
        self.networks.topology_snapshot().await
    }

    pub async fn validate_replacement(&self, request: &ReplaceLanTopology) -> Result<(), DbError> {
        self.networks.validate_replacement(request).await
    }

    pub async fn replace_topology(
        &self,
        request: &ReplaceLanTopology,
    ) -> Result<(LanTopologySnapshot, Vec<DeletedLanNetwork>), DbError> {
        let _guard = self.topology_lock.lock().await;
        self.networks.replace_topology(request).await
    }

    pub async fn list(&self) -> Result<Vec<LanNetworkConfig>, DbError> {
        let mut networks = self.networks.list().await?;
        networks.sort_by_key(|n| n.vid);
        Ok(networks)
    }

    pub async fn get(&self, id: Uuid) -> Result<LanNetworkConfig, DbError> {
        self.networks
            .find_by_id(id)
            .await?
            .ok_or_else(|| DbError::Validation(LanNetworkConfigError::UnknownNetwork { id }.into()))
    }

    pub async fn create(
        &self,
        config: CreateLanNetworkConfig,
    ) -> Result<LanNetworkConfig, DbError> {
        let _guard = self.topology_lock.lock().await;
        Ok(self.networks.checked_upsert(config.into()).await?.new)
    }

    pub async fn update(&self, config: LanNetworkConfig) -> Result<LanNetworkConfig, DbError> {
        let _guard = self.topology_lock.lock().await;
        self.networks.update_network(config).await
    }

    pub async fn delete(&self, id: Uuid) -> Result<DeletedLanNetwork, DbError> {
        let _guard = self.topology_lock.lock().await;
        self.networks.delete_network(id).await
    }

    pub async fn members(&self, id: Uuid) -> Result<Vec<LanNetworkMemberConfig>, DbError> {
        self.members.members(id).await
    }

    pub async fn save_member(
        &self,
        id: Uuid,
        iface_name: String,
        tagged: bool,
        update_at: Option<f64>,
    ) -> Result<LanNetworkMemberConfig, DbError> {
        let _guard = self.topology_lock.lock().await;
        self.members.save_member(id, iface_name, tagged, update_at).await
    }

    pub async fn remove_member(&self, id: Uuid, iface_name: String) -> Result<(), DbError> {
        let _guard = self.topology_lock.lock().await;
        self.members.delete_and_get((id, iface_name)).await?;
        Ok(())
    }

    pub async fn iface_memberships(
        &self,
        name: &str,
    ) -> Result<Vec<LanNetworkMemberConfig>, DbError> {
        self.members.iface_memberships(name).await
    }

    pub async fn replace_iface_memberships(
        &self,
        name: &str,
        versions: &std::collections::BTreeMap<Uuid, f64>,
        tagged: &std::collections::BTreeMap<Uuid, bool>,
    ) -> Result<Vec<LanNetworkMemberConfig>, DbError> {
        let _guard = self.topology_lock.lock().await;
        self.members.replace_iface_memberships(name, versions, tagged).await
    }

    pub async fn interfaces(&self) -> Result<Vec<LanInterface>, DbError> {
        self.networks.interfaces().await
    }

    pub async fn list_orphans(&self) -> Result<Vec<OrphanLanService>, DbError> {
        self.networks.list_orphans().await
    }

    pub async fn assign_orphan(&self, id: Uuid, network: Uuid) -> Result<AssignedService, DbError> {
        self.networks.assign_orphan(id, network).await
    }

    pub async fn delete_orphan(&self, id: Uuid) -> Result<(), DbError> {
        self.networks.delete_orphan(id).await
    }

    pub async fn switch_plan(&self, bridge_mac: MacAddr) -> Result<LanSwitchPlan> {
        build_plan(self.networks.topology().await?, bridge_mac)
    }

    /// Call only after stopping consumers of retiring interfaces. Always read
    /// a fresh plan after acquiring the lock, including on hotplug and retries.
    pub async fn reconcile_live(
        &self,
        bridge_mac: MacAddr,
        rt: &landscape_ebpf::runtime::EbpfRuntime,
        members: &mut LanMemberManager,
        current: Option<&lan_switch::LanSwitchState>,
    ) -> Result<SwitchUpdate> {
        let _guard = self.topology_lock.lock().await;
        let plan = self.switch_plan(bridge_mac).await?;
        members.prepare_switch(rt, current, &plan)?;
        let update = self.apply_plan(&plan).await?;
        rt.set_vmac_topology(update.state.vmac_topology())?;
        Ok(update)
    }

    pub async fn reconcile(&self, bridge_mac: MacAddr) -> Result<SwitchUpdate> {
        let _guard = self.topology_lock.lock().await;
        let plan = self.switch_plan(bridge_mac).await?;
        self.apply_plan(&plan).await
    }

    async fn apply_plan(&self, plan: &LanSwitchPlan) -> Result<SwitchUpdate> {
        self.restore_missing_vlans(plan).await?;
        lan_switch::reconcile(plan).await
    }
}

fn build_plan(snapshot: LanTopology, bridge_mac: MacAddr) -> Result<LanSwitchPlan> {
    let mut plan = LanSwitchPlan {
        bridge_mac,
        vlans: Default::default(),
        ports: Default::default(),
    };
    let mut vids = HashMap::with_capacity(snapshot.networks.len());
    for network in snapshot.networks {
        network.validate()?;
        let vid = network.vid;
        ensure!(vids.insert(network.id, vid).is_none(), "duplicate LAN {}", network.id);
        ensure!(plan.vlans.insert(vid, network.mac).is_none(), "duplicate LAN VID {vid}");
    }

    for member in snapshot.members {
        member.validate()?;
        let name = member.iface_name;
        let &vid = vids
            .get(&member.lan_network_id)
            .with_context(|| format!("unknown LAN {} for {name}", member.lan_network_id))?;
        let mode = if member.tagged { PortMode::Tagged } else { PortMode::Untagged };
        let port = plan.ports.entry(name.clone()).or_default();
        ensure!(port.insert(vid, mode).is_none(), "duplicate membership for {name} VID {vid}");
    }
    plan.validate()?;
    Ok(plan)
}

#[cfg(test)]
mod tests;
