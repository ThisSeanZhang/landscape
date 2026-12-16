//! Direct L3 interfaces and traditional bridges have no switch VID.
//! A dedicated link group distinguishes managed bridges from external ones.
use super::*;
use landscape_common::domain::lan::network::{LanNetworkConfig, LanNetworkMode, LanTopology};

pub(super) const BRIDGE_GROUP: u32 = u32::from_be_bytes(*b"LDLB");

impl LanSwitchState {
    fn without_switch() -> Self {
        Self {
            bridge: SwitchLink { index: 0, mac: MacAddr::zero(), up: false },
            vlan_filtering: false,
            default_pvid: 0,
            self_vlans: Default::default(),
            interfaces: Default::default(),
            ports: Default::default(),
        }
    }

    pub fn gateway(&self, network: &LanNetworkConfig) -> Option<&SwitchLink> {
        match &network.mode {
            LanNetworkMode::Interface { iface_name, .. } => {
                self.ports.get(iface_name).filter(|p| p.vlans.is_empty()).map(|p| &p.link)
            }
            LanNetworkMode::VlanFiltering { vid, .. } => self.interfaces.get(vid),
        }
    }

    // An empty VLAN table denotes an ingress hook on the L3 device itself.
    fn add_direct(&mut self, networks: &[LanNetworkConfig], links: &state::Links) -> Result<()> {
        for network in networks {
            if let LanNetworkMode::Interface { iface_name, .. } = &network.mode
                && let Some(link) = links.get(iface_name)
                && link.controller.is_none()
            {
                self.ports.insert(
                    iface_name.clone(),
                    SwitchPort {
                        is_vlan_device: link.kind == Some(InfoKind::Vlan),
                        link: link.state()?,
                        vlans: Default::default(),
                    },
                );
            }
        }
        Ok(())
    }
}

pub async fn live_lans(networks: &[LanNetworkConfig]) -> Result<Option<LanSwitchState>> {
    let handle = create_handle()?;
    let links = state::links(&handle).await?;
    let mut current = state::read(&handle, &links).await?;
    if networks.iter().any(|n| n.vid().is_none()) {
        current.get_or_insert_with(LanSwitchState::without_switch).add_direct(networks, &links)?;
    }
    Ok(current)
}

pub(crate) async fn reconcile_lans(
    plan: &LanSwitchPlan,
    topology: &LanTopology,
    legacy: &std::collections::HashMap<uuid::Uuid, String>,
) -> Result<SwitchUpdate> {
    let handle = create_handle()?;
    let links = state::links(&handle).await?;
    let mut changed = false;
    let mut missing = BTreeSet::new();
    let mut bridges = BTreeMap::new();
    let mut wanted = BTreeMap::new();
    let mut external = BTreeSet::new();
    for network in &topology.networks {
        if let LanNetworkMode::Interface { iface_name, create_bridge } = &network.mode {
            if !create_bridge {
                external.insert(iface_name);
                continue;
            }
            if let Some(old) = links.get(iface_name) {
                ensure!(
                    old.kind == Some(InfoKind::Bridge)
                        && !old.owned
                        && old.controller.is_none()
                        && (old.managed_bridge || legacy.get(&network.id) == Some(iface_name)),
                    "unmanaged interface at LAN bridge {iface_name}"
                );
            }
            bridges.insert(iface_name, network.mac);
            for member in topology.members.iter().filter(|m| m.lan_network_id == network.id) {
                wanted.insert(&member.iface_name, iface_name);
            }
        }
    }
    for (name, link) in &links {
        if link.managed_bridge && link.kind == Some(InfoKind::Bridge) && !bridges.contains_key(name)
        {
            if external.contains(name) {
                handle
                    .link()
                    .change(LinkUnspec::new_with_index(link.index).link_group(0).build())
                    .execute()
                    .await?;
            } else {
                handle.link().del(link.index).execute().await?;
            }
            changed = true;
        }
    }
    for (&name, &mac) in &bridges {
        let mut bridge = LinkBridge::new(name).link_group(BRIDGE_GROUP).up();
        if let Some(mac) = mac {
            bridge = bridge.address(mac.octets().to_vec());
        }
        if let Some(old) = links.get(name) {
            if !old.managed_bridge || !old.up || mac.is_some() && mac != old.mac {
                handle.link().change(bridge.index(old.index).build()).execute().await?;
                changed = true;
            }
            for (port, link) in &links {
                if link.controller == Some(old.index) && wanted.get(port) != Some(&name) {
                    handle
                        .link()
                        .change(LinkUnspec::new_with_index(link.index).nocontroller().build())
                        .execute()
                        .await?;
                    changed = true;
                }
            }
        } else {
            handle.link().add(bridge.build()).execute().await?;
            changed = true;
        }
    }
    // Release obsolete ld_sw memberships before installing traditional ones.
    let mut update = if plan.vlans.is_empty() && !links.contains_key(BRIDGE_NAME) {
        SwitchUpdate {
            state: LanSwitchState::without_switch(),
            changed: false,
            missing_ifaces: BTreeSet::new(),
        }
    } else {
        reconcile(plan).await?
    };
    let links = state::links(&handle).await?;
    for (name, master) in wanted {
        let Some(port) = links.get(name) else {
            missing.insert(name.clone());
            continue;
        };
        let index = links.get(master).context("LAN bridge disappeared")?.index;
        ensure!(
            port.controller.is_none() || port.controller == Some(index),
            "{name} belongs to another controller"
        );
        if port.controller.is_none() || !port.up {
            handle
                .link()
                .change(LinkUnspec::new_with_index(port.index).controller(index).up().build())
                .execute()
                .await?;
            changed = true;
        }
    }
    let links = if changed { state::links(&handle).await? } else { links };
    for name in external {
        if !links.get(name).is_some_and(|l| l.controller.is_none()) {
            missing.insert(name.clone());
        }
    }
    update.state.add_direct(&topology.networks, &links)?;
    update.missing_ifaces.extend(missing);
    update.changed |= changed;
    Ok(update)
}
