//! LAN configuration and switch lifecycle.
mod member;
pub use member::{LanMemberManager, build_member_configs};
mod startup;
use landscape_common::domain::lan::route::StaticRouteConfig;
pub use startup::bridge_mac;
use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use landscape_common::database::{
    error::DbError, store::ConfigStore, validator::ValidatableConfig,
};
use landscape_common::domain::lan::network::{
    CreateLanNetworkConfig, LanNetworkConfig, LanNetworkMemberConfig, LanNetworkMode,
    LanNetworkSource, OrphanLanService, error::LanNetworkConfigError,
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

    pub async fn static_routes(&self) -> Result<Vec<StaticRouteConfig>, DbError> {
        self.db.static_route_store().list().await
    }

    pub async fn topology(&self) -> Result<LanTopology, DbError> {
        self.networks.topology().await
    }

    pub async fn list(&self) -> Result<Vec<LanNetworkConfig>, DbError> {
        let mut networks = self.networks.list().await?;
        networks.sort_by_key(|n| (n.vid(), n.iface_name()));
        Ok(networks)
    }

    pub async fn get(&self, id: Uuid) -> Result<LanNetworkConfig, DbError> {
        self.networks
            .find_by_id(id)
            .await?
            .ok_or_else(|| DbError::Validation(LanNetworkConfigError::UnknownNetwork { id }.into()))
    }

    async fn check_binding(&self, mode: &LanNetworkMode) -> Result<(), DbError> {
        use landscape_common::domain::iface::DeviceKind;
        let LanNetworkMode::Interface { iface_name, create_bridge } = mode else {
            return Ok(());
        };
        // Offline interfaces may be configured before they appear.
        let Some(iface) = crate::get_iface_by_name(iface_name).await else {
            return Ok(());
        };
        if *create_bridge {
            if !matches!(iface.dev_kind, DeviceKind::Bridge) || iface.controller_id.is_some() {
                return Err(DbError::Validation(
                    LanNetworkConfigError::IfaceInUse { iface_name: iface_name.clone() }.into(),
                ));
            }
            return Ok(());
        }
        if lan_switch::lan_gateway_mac(&iface.dev_type, iface.mac).is_none() {
            return Err(DbError::Validation(
                LanNetworkConfigError::UnsupportedInterface { iface_name: iface_name.clone() }
                    .into(),
            ));
        }
        if matches!(iface.dev_kind, DeviceKind::Vlan) {
            crate::config_service::iface_service::validate_external_vlan(
                &self.ifaces,
                &iface,
                &crate::get_all_devices().await,
            )
            .await?;
        }
        Ok(())
    }

    pub async fn create(
        &self,
        mut config: CreateLanNetworkConfig,
    ) -> Result<LanNetworkConfig, DbError> {
        let _guard = self.topology_lock.lock().await;
        config.source = LanNetworkSource::Manual;
        self.check_binding(&config.mode).await?;
        Ok(self.networks.insert(config.into()).await?.new)
    }

    pub async fn create_container_network_lan(
        &self,
        mut config: CreateLanNetworkConfig,
    ) -> Result<LanNetworkConfig, DbError> {
        let _guard = self.topology_lock.lock().await;
        config.source = LanNetworkSource::Container;
        self.check_binding(&config.mode).await?;
        Ok(self.networks.insert(config.into()).await?.new)
    }

    async fn check_retiring_bridge(
        &self,
        old: &LanNetworkConfig,
        next: Option<&LanNetworkMode>,
    ) -> Result<(), DbError> {
        let LanNetworkMode::Interface { iface_name, create_bridge: true } = &old.mode else {
            return Ok(());
        };
        // Switching the same bridge to direct binding releases it without deleting it.
        if matches!(next, Some(LanNetworkMode::Interface { iface_name: name, .. }) if name == iface_name)
        {
            return Ok(());
        }
        let members = self.members(old.id).await?.into_iter().map(|m| m.iface_name).collect();
        lan_switch::check_bridge_ports(iface_name, Some(&members)).await
    }

    pub async fn update(&self, mut config: LanNetworkConfig) -> Result<LanNetworkConfig, DbError> {
        let _guard = self.topology_lock.lock().await;
        let old = self.get(config.id).await?;
        if old.source == LanNetworkSource::Container {
            return Err(DbError::Validation(
                LanNetworkConfigError::ManagedByContainer { id: config.id }.into(),
            ));
        }
        config.source = LanNetworkSource::Manual;
        self.check_binding(&config.mode).await?;
        self.check_retiring_bridge(&old, Some(&config.mode)).await?;
        self.networks.update_network(config).await
    }

    pub async fn update_container_network_lan(
        &self,
        mut config: LanNetworkConfig,
    ) -> Result<LanNetworkConfig, DbError> {
        let _guard = self.topology_lock.lock().await;
        let old = self.get(config.id).await?;
        config.source = LanNetworkSource::Container;
        self.check_binding(&config.mode).await?;
        self.check_retiring_bridge(&old, Some(&config.mode)).await?;
        self.networks.update_network(config).await
    }

    pub async fn delete(&self, id: Uuid) -> Result<DeletedLanNetwork, DbError> {
        let _guard = self.topology_lock.lock().await;
        let old = self.get(id).await?;
        if old.source == LanNetworkSource::Container {
            return Err(DbError::Validation(
                LanNetworkConfigError::ManagedByContainer { id }.into(),
            ));
        }
        self.check_retiring_bridge(&old, None).await?;
        self.networks.delete_network(id).await
    }

    pub async fn delete_container_network_lan(
        &self,
        id: Uuid,
    ) -> Result<DeletedLanNetwork, DbError> {
        let _guard = self.topology_lock.lock().await;
        self.check_retiring_bridge(&self.get(id).await?, None).await?;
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
        build_plan(&self.networks.topology().await?, bridge_mac)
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
        let topology = self.topology().await?;
        let plan = build_plan(&topology, bridge_mac)?;
        members.prepare_switch(rt, current, &plan)?;
        let update = self.apply_plan(&plan, &topology).await?;
        rt.set_vmac_topology(update.state.vmac_topology())?;
        Ok(update)
    }

    pub async fn reconcile(&self, bridge_mac: MacAddr) -> Result<SwitchUpdate> {
        let _guard = self.topology_lock.lock().await;
        let topology = self.topology().await?;
        let plan = build_plan(&topology, bridge_mac)?;
        self.apply_plan(&plan, &topology).await
    }

    async fn apply_plan(
        &self,
        plan: &LanSwitchPlan,
        topology: &LanTopology,
    ) -> Result<SwitchUpdate> {
        self.restore_missing_vlans(topology).await?;
        let mut detached = false;
        for (bridge, port, source_id) in self.networks.pending_detaches().await? {
            let current = topology.networks.iter().find(|n| {
                matches!(&n.mode, LanNetworkMode::Interface { iface_name, .. } if *iface_name == bridge)
            });
            let owner = current
                .filter(|n| matches!(n.mode, LanNetworkMode::Interface { create_bridge: true, .. }))
                .map(|n| n.id);
            let wanted = topology
                .members
                .iter()
                .any(|m| Some(m.lan_network_id) == owner && m.iface_name == port);
            if !wanted {
                // A committed membership authorizes releasing that port, even
                // on a reused bridge. Do not extend it to a new binding.
                let same_binding = owner == Some(source_id)
                    || (current.is_none()
                        && self.ifaces.find_by_id(bridge.clone()).await?.is_none());
                detached |= lan_switch::detach_member(&bridge, &port, same_binding).await?;
            }
            self.networks.finish_detach(bridge, port).await?;
        }
        let mut update = lan_switch::reconcile_lans(plan, topology).await?;
        update.changed |= detached;
        Ok(update)
    }
}

fn build_plan(snapshot: &LanTopology, bridge_mac: MacAddr) -> Result<LanSwitchPlan> {
    let mut plan = LanSwitchPlan {
        bridge_mac,
        vlans: Default::default(),
        ports: Default::default(),
    };
    let mut vids = HashMap::with_capacity(snapshot.networks.len());
    for network in &snapshot.networks {
        network.validate()?;
        let vid = network.vid();
        ensure!(vids.insert(network.id, vid).is_none(), "duplicate LAN {}", network.id);
        let Some(vid) = vid else {
            continue;
        };
        ensure!(plan.vlans.insert(vid, network.mac).is_none(), "duplicate LAN VID {vid}");
    }

    for member in &snapshot.members {
        member.validate()?;
        let name = &member.iface_name;
        let &vid = vids
            .get(&member.lan_network_id)
            .with_context(|| format!("unknown LAN {} for {name}", member.lan_network_id))?;
        let Some(vid) = vid else {
            continue;
        };
        let mode = if member.tagged { PortMode::Tagged } else { PortMode::Untagged };
        let port = plan.ports.entry(name.clone()).or_default();
        ensure!(port.insert(vid, mode).is_none(), "duplicate membership for {name} VID {vid}");
    }
    plan.validate()?;
    Ok(plan)
}

#[cfg(test)]
mod tests;
