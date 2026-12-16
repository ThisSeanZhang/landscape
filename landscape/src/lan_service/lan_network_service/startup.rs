use std::io::Write;
use std::path::Path;

use super::*;
use landscape_common::domain::iface::CreateDevType;

/// A locally administered address independent of member order and LAN edits.
/// Persist it next to the runtime configuration, including across cold boots.
pub fn bridge_mac(home: &Path) -> Result<MacAddr> {
    let path = home.join("lan-bridge.mac");
    match std::fs::File::create_new(&path) {
        Ok(mut file) => {
            let mut bytes: [u8; 6] = rand::random();
            bytes[0] = (bytes[0] | 2) & !1;
            let mac = MacAddr::from(bytes);
            writeln!(file, "{mac}")?;
            file.sync_all()?;
            Ok(mac)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let text = std::fs::read_to_string(&path)?;
            MacAddr::from_str(text.trim())
                .filter(|m| m.is_unicast() && !m.is_zero())
                .with_context(|| format!("invalid LAN bridge address in {}", path.display()))
        }
        Err(e) => Err(e.into()),
    }
}

impl LanNetworkService {
    /// Runs before starting any per-LAN consumer or exposing write APIs.
    pub async fn initialize(&self, mac: MacAddr) -> Result<Option<SwitchUpdate>> {
        let _guard = self.topology_lock.lock().await;
        let plan = self.switch_plan(mac).await?;
        crate::init_devs(self.ifaces.list().await?).await;
        if plan.vlans.is_empty() && lan_switch::snapshot().await?.is_none() {
            return Ok(None);
        }
        let update = if let Some(pending) = self.networks.pending_handover().await? {
            let update = lan_switch::handover(&plan, &pending.bridges, &pending.gateways).await?;
            self.networks.complete_handover().await?;
            update
        } else {
            lan_switch::reconcile(&plan).await?
        };
        if !update.missing_ifaces.is_empty() {
            tracing::warn!(ifaces = ?update.missing_ifaces, "waiting for LAN members");
        }
        Ok(Some(update))
    }

    /// A VLAN device cannot be created at boot if its parent has not appeared yet.
    pub(super) async fn restore_missing_vlans(&self, plan: &LanSwitchPlan) -> Result<()> {
        let ports = self.ifaces.list().await?;
        for port in ports {
            if plan.ports.contains_key(&port.name)
                && let CreateDevType::Vlan { parent_iface_name, vlan_id } = &port.create_dev_type
                && crate::get_iface_by_name(&port.name).await.is_none()
                && let Some(parent) = crate::get_iface_by_name(parent_iface_name).await
            {
                ensure!(
                    crate::create_vlan(port.name.clone(), parent.index, *vlan_id).await
                        || crate::get_iface_by_name(&port.name).await.is_some(),
                    "could not restore {}",
                    port.name
                );
            }
        }
        Ok(())
    }
}
