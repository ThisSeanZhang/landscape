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
        let topology = self.topology().await?;
        let plan = build_plan(&topology, mac)?;
        crate::init_devs(self.ifaces.list().await?).await;
        let update = self.apply_plan(&plan, &topology).await?;
        // Retire old adoption grants for compatibility with previous releases.
        if !self.networks.pending_legacy_bridges().await?.is_empty() {
            self.networks.finish_legacy_adoption().await?;
        }
        if update.state.bridge.index == 0
            && update.state.ports.is_empty()
            && update.state.unsupported_ifaces.is_empty()
            && update.missing_ifaces.is_empty()
        {
            return Ok(None);
        }
        if !update.missing_ifaces.is_empty() {
            tracing::warn!(ifaces = ?update.missing_ifaces, "waiting for LAN members");
        }
        if !update.state.unsupported_ifaces.is_empty() {
            tracing::warn!(ifaces = ?update.state.unsupported_ifaces, "skipping LAN interfaces without a valid Ethernet MAC");
        }
        Ok(Some(update))
    }

    /// A VLAN device cannot be created at boot if its parent has not appeared yet.
    pub(super) async fn restore_missing_vlans(&self, topology: &LanTopology) -> Result<()> {
        let ports = self.ifaces.list().await?;
        for port in ports {
            if (topology.members.iter().any(|m| m.iface_name == port.name)
                || topology.networks.iter().any(|n| n.iface_name() == port.name))
                && port.lifecycle == landscape_common::domain::iface::IfaceLifecycle::Landscape
                && let CreateDevType::Vlan { parent_iface_name, vlan_id } = &port.create_dev_type
                && crate::get_iface_by_name(&port.name).await.is_none()
                && let Some(parent) = crate::get_iface_by_name(parent_iface_name).await
            {
                if let Err(err) =
                    crate::config_service::iface_service::validate_live_vlan_parent(&parent).await
                {
                    tracing::warn!("cannot restore VLAN '{}': {err}", port.name);
                    continue;
                }
                if let Err(err) = crate::netlink::link::create_vlan_with_state(
                    &port.name,
                    parent.index,
                    *vlan_id,
                    port.enable_in_boot,
                )
                .await
                    && crate::get_iface_by_name(&port.name).await.is_none()
                {
                    return Err(err).with_context(|| format!("could not restore {}", port.name));
                }
            }
        }
        Ok(())
    }
}
