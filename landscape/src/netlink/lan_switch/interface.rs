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
            unsupported_ifaces: Default::default(),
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

    /// A reused bridge follows its live MAC. Comparing it to a configured
    /// override would restart DHCP and IPv6 on every reconciliation.
    pub fn gateway_mac_matches(&self, network: &LanNetworkConfig, default_mac: MacAddr) -> bool {
        let Some(link) = self.gateway(network) else { return false };
        match &network.mode {
            LanNetworkMode::Interface { iface_name, .. } => {
                !self.ports[iface_name].managed_bridge
                    || network.mac.is_none_or(|mac| mac == link.mac)
            }
            LanNetworkMode::VlanFiltering { .. } => network.mac.unwrap_or(default_mac) == link.mac,
        }
    }

    // An empty VLAN table denotes an ingress hook on the L3 device itself.
    fn add_direct(&mut self, networks: &[LanNetworkConfig], links: &state::Links) -> Result<()> {
        for network in networks {
            if let LanNetworkMode::Interface { iface_name, create_bridge } = &network.mode
                && let Some(link) = links.get(iface_name)
                && link.controller.is_none()
            {
                // A migrated direct link can be a TUN. A bridge can also lose
                // its MAC temporarily (all zeroes) when its last port leaves.
                if link.gateway_mac().is_none() {
                    ensure!(
                        !create_bridge || link.mac.is_some(),
                        "missing Ethernet MAC on managed LAN bridge {iface_name}"
                    );
                    self.unsupported_ifaces.insert(iface_name.clone());
                    continue;
                }
                self.ports.insert(
                    iface_name.clone(),
                    SwitchPort {
                        is_vlan_device: link.kind == Some(InfoKind::Vlan),
                        managed_bridge: link.managed_bridge,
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

/// Traditional bridges can have foreign ports. Only apply a committed removal
/// while the port is still attached to the expected bridge.
pub(crate) async fn detach_member(bridge: &str, port: &str, allow_external: bool) -> Result<bool> {
    let handle = create_handle()?;
    let links = state::links(&handle).await?;
    let (Some(master), Some(link)) = (links.get(bridge), links.get(port)) else {
        return Ok(false);
    };
    if master.kind != Some(InfoKind::Bridge) || link.controller != Some(master.index) {
        return Ok(false);
    }
    if !master.managed_bridge && !allow_external {
        return Ok(false);
    }
    ensure!(
        !master.owned && master.controller.is_none(),
        "cannot confirm ownership of LAN bridge {bridge}"
    );
    handle
        .link()
        .change(LinkUnspec::new_with_index(link.index).nocontroller().build())
        .execute()
        .await
        .with_context(|| format!("detach {port} from {bridge}"))?;
    Ok(true)
}

fn ports_on(links: &state::Links, index: u32) -> impl Iterator<Item = &String> {
    links.iter().filter(move |(_, link)| link.controller == Some(index)).map(|(name, _)| name)
}

/// LAN removal only deletes bridges carrying our group. Standalone interface
/// deletion instead checks its own lifecycle and must always check all ports.
pub(crate) async fn check_bridge_ports(
    name: &str,
    lan_members: Option<&BTreeSet<String>>,
) -> Result<(), landscape_common::database::error::DbError> {
    use landscape_common::{database::error::DbError, domain::iface::IfaceConfigError};
    let handle = create_handle()?;
    let links = state::links(&handle).await.map_err(|err| DbError::Internal(err.to_string()))?;
    if let Some(bridge) = links.get(name) {
        if lan_members.is_some() && !bridge.managed_bridge {
            return Ok(());
        }
        let external: Vec<_> = ports_on(&links, bridge.index)
            .filter(|p| !lan_members.is_some_and(|ports| ports.contains(*p)))
            .cloned()
            .collect();
        if !external.is_empty() {
            return Err(DbError::Validation(
                IfaceConfigError::ExternalBridgeMembers {
                    name: name.into(),
                    members: external.join(", "),
                }
                .into(),
            ));
        }
    }
    Ok(())
}

impl state::Link {
    fn usable_lan_bridge(&self) -> bool {
        self.kind == Some(InfoKind::Bridge) && !self.owned && self.controller.is_none()
    }
}

pub(crate) async fn reconcile_lans(
    plan: &LanSwitchPlan,
    topology: &LanTopology,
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
                    old.usable_lan_bridge(),
                    "incompatible interface at LAN bridge {iface_name}"
                );
            }
            bridges.insert(iface_name, network.mac);
            for member in topology.members.iter().filter(|m| m.lan_network_id == network.id) {
                wanted.insert(&member.iface_name, iface_name);
            }
        }
    }
    for (name, link) in &links {
        if link.managed_bridge && link.usable_lan_bridge() && !bridges.contains_key(name) {
            if external.contains(name) {
                handle
                    .link()
                    .change(LinkUnspec::new_with_index(link.index).link_group(0).build())
                    .execute()
                    .await?;
            } else {
                // A port may have joined since the API preflight. Pending managed
                // ports have already been released, so any remaining port is foreign.
                let latest = state::links(&handle).await?;
                if let Some(port) = ports_on(&latest, link.index).next() {
                    tracing::warn!(name, port, "keeping retired LAN bridge with external members");
                    continue;
                }
                if !latest.get(name).is_some_and(|b| {
                    b.index == link.index && b.managed_bridge && b.usable_lan_bridge()
                }) {
                    continue;
                }
                handle.link().del(link.index).execute().await?;
            }
            changed = true;
        }
    }
    for (&name, &mac) in &bridges {
        // Only creation confers ownership, even during a legacy upgrade.
        // An existing external bridge keeps its group and hardware address.
        let mut bridge = LinkBridge::new(name).up();
        if let Some(mac) = mac {
            bridge = bridge.address(mac.octets().to_vec());
        }
        if let Some(old) = links.get(name) {
            if old.managed_bridge && mac.is_some() && mac != old.mac {
                handle.link().change(bridge.index(old.index).build()).execute().await?;
                changed = true;
            } else if !old.up {
                handle
                    .link()
                    .change(LinkUnspec::new_with_index(old.index).up().build())
                    .execute()
                    .await?;
                changed = true;
            }
        } else {
            let result = handle.link().add(bridge.link_group(BRIDGE_GROUP).build()).execute().await;
            // Another manager can win the race between the link dump and RTM_NEWLINK.
            match result {
                Ok(()) => changed = true,
                Err(rtnetlink::Error::NetlinkError(e)) if e.raw_code() == -libc::EEXIST => {
                    let current = state::links(&handle).await?;
                    let existing = current
                        .get(name)
                        .filter(|link| link.usable_lan_bridge())
                        .with_context(|| format!("incompatible interface at LAN bridge {name}"))?;
                    if !existing.up {
                        handle
                            .link()
                            .change(LinkUnspec::new_with_index(existing.index).up().build())
                            .execute()
                            .await?;
                        changed = true;
                    }
                }
                Err(e) => return Err(e.into()),
            }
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
        let index = links
            .get(master)
            .filter(|l| l.usable_lan_bridge())
            .context("LAN bridge disappeared or changed type")?
            .index;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incompatible_gateways_do_not_block_healthy_links() -> Result<()> {
        use netlink_packet_route::link::LinkLayerType;
        let direct = |name: &str, create_bridge: bool| -> LanNetworkConfig {
            serde_json::from_value(serde_json::json!({
                "mode": {"t":"interface", "iface_name":name, "create_bridge":create_bridge}
            }))
            .unwrap()
        };
        let mut port = state::Link::default();
        port.mac = Some(MacAddr(2, 0, 0, 0, 0, 1));
        port.link_type = LinkLayerType::Ether;
        let links =
            state::Links::from([("tun0".into(), state::Link::default()), ("eth0".into(), port)]);
        let networks = [direct("tun0", false), direct("eth0", false)];
        let mut state = LanSwitchState::without_switch();
        state.add_direct(&networks, &links)?;
        assert!(state.unsupported_ifaces.contains("tun0"));
        assert!(state.gateway(&networks[0]).is_none());
        assert!(state.gateway(&networks[1]).is_some());
        assert!(state.add_direct(&[direct("tun0", true)], &links).is_err());
        let mut empty = state::Link::default();
        empty.link_type = LinkLayerType::Ether;
        empty.mac = Some(MacAddr::zero());
        let bridge = direct("br0", true);
        state.add_direct(
            std::slice::from_ref(&bridge),
            &state::Links::from([("br0".into(), empty)]),
        )?;
        assert!(state.unsupported_ifaces.contains("br0"));
        assert!(state.gateway(&bridge).is_none());
        Ok(())
    }
}
