//! Linux VLAN-aware LAN bridge. The caller supplies the complete desired
//! topology and serializes updates. This module never starts LAN services.
//! Stop consumers of retiring VLAN interfaces before applying a smaller plan.
//! Netlink changes are incremental: after a failure, retry with a fresh dump.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use landscape_common::{
    domain::iface::{DeviceType, VLAN_ID_MAX, VLAN_ID_MIN},
    domain::lan::network::validate_iface_modes,
    net::MacAddr,
};
use netlink_packet_route::link::{BridgeVlanInfoFlags as Flags, InfoKind, VlanProtocol};
use rtnetlink::{Handle, LinkBridge, LinkBridgeVlan, LinkUnspec, LinkVlan};

use super::handle::create_handle;

mod interface;
pub use interface::live_lans;
pub(crate) use interface::{check_bridge_ports, detach_member, reconcile_lans};
mod state;
pub use state::{LanSwitchState, SwitchLink, SwitchPort};

#[cfg(test)]
mod tests;

pub use landscape_common::domain::lan::network::LAN_BRIDGE_NAME as BRIDGE_NAME;
// IFLA_GROUP is installed atomically by RTM_NEWLINK, even on kernels that
// ignore IFLA_IFALIAS at creation. Never change the group on member ports.
const OWNER_GROUP: u32 = u32::from_be_bytes(*b"LDSW");

pub use landscape_common::domain::lan::network::svi_name;

/// LAN ingress matches the Ethernet destination against the gateway MAC.
/// A LAN zone alone does not require this capability.
pub(crate) fn lan_gateway_mac(dev_type: &DeviceType, mac: Option<MacAddr>) -> Option<MacAddr> {
    mac.filter(|m| matches!(dev_type, DeviceType::Ethernet) && m.is_unicast() && !m.is_zero())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortMode {
    Tagged,
    Untagged,
}

impl PortMode {
    fn flags(self) -> Flags {
        match self {
            Self::Tagged => Flags::empty(),
            Self::Untagged => Flags::Pvid | Flags::Untagged,
        }
    }
}

/// One host VLAN interface per VID, independent of how many ports are online.
/// The caller supplies a stable MAC so a restart or port move cannot change it.
#[derive(Clone, Debug)]
pub struct LanSwitchPlan {
    pub bridge_mac: MacAddr,
    /// None inherits the bridge MAC. A VLAN with no members is still created.
    pub vlans: BTreeMap<u16, Option<MacAddr>>,
    pub ports: BTreeMap<String, BTreeMap<u16, PortMode>>,
}

#[derive(Debug)]
pub struct SwitchUpdate {
    pub state: LanSwitchState,
    pub changed: bool,
    /// Reapply on hotplug. An unplugged port does not block unrelated LANs.
    pub missing_ifaces: BTreeSet<String>,
}

impl LanSwitchPlan {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(!self.bridge_mac.is_zero() && self.bridge_mac.is_unicast(), "invalid bridge MAC");
        for (&vid, mac) in &self.vlans {
            ensure!((VLAN_ID_MIN..=VLAN_ID_MAX).contains(&vid), "invalid LAN VID {vid}");
            ensure!(
                mac.is_none_or(|m| !m.is_zero() && m.is_unicast()),
                "invalid MAC for VID {vid}"
            );
        }
        for (name, memberships) in &self.ports {
            ensure!(
                landscape_common::domain::lan::network::is_valid_member_name(name),
                "invalid LAN port {name}"
            );
            ensure!(!memberships.is_empty(), "no VLANs for {name}");
            validate_iface_modes(name, memberships.values().map(|&mode| mode == PortMode::Tagged))?;
            for vid in memberships.keys() {
                ensure!(self.vlans.contains_key(vid), "unknown VID {vid} for {name}");
            }
        }
        Ok(())
    }

    fn preflight(&self, links: &state::Links, current: Option<&LanSwitchState>) -> Result<()> {
        for &vid in self.vlans.keys() {
            let name = svi_name(vid);
            ensure!(
                !links.contains_key(&name)
                    || current.is_some_and(|s| s.interfaces.contains_key(&vid)),
                "interface {name} already exists outside the LAN switch"
            );
        }
        for (name, memberships) in &self.ports {
            let Some(port) = links.get(name) else { continue };
            ensure!(
                port.controller.is_none() || port.controller == current.map(|s| s.bridge.index),
                "{name} already belongs to another controller"
            );
            ensure!(
                port.mac.is_some() && port.kind != Some(InfoKind::Bridge) && !port.owned,
                "invalid LAN member {name}"
            );
            if port.kind == Some(InfoKind::Vlan) {
                ensure!(
                    memberships.values().all(|&mode| mode == PortMode::Untagged),
                    "VLAN interface {name} must be untagged"
                );
            }
        }
        Ok(())
    }
}

/// An absent bridge yields None. A conflicting or unowned bridge is an error.
pub async fn snapshot() -> Result<Option<LanSwitchState>> {
    let handle = create_handle()?;
    state::read(&handle, &state::links(&handle).await?).await
}

fn bridge_matches(state: &LanSwitchState, mac: MacAddr) -> bool {
    state.bridge.up && state.bridge.mac == mac && state.vlan_filtering && state.default_pvid == 0
}

async fn ensure_bridge(
    handle: &Handle,
    current: Option<&LanSwitchState>,
    mac: MacAddr,
) -> Result<bool> {
    if current.is_some_and(|s| bridge_matches(s, mac)) {
        return Ok(false);
    }
    // IFLA_ADDRESS on creation pins the address even before the first port joins.
    let bridge = LinkBridge::new(BRIDGE_NAME)
        .address(mac.octets().to_vec())
        .vlan_filtering(true)
        .vlan_protocol(VlanProtocol::Ieee8021Q)
        .vlan_default_pvid(0);
    match current {
        Some(state) => {
            handle.link().change(bridge.index(state.bridge.index).build()).execute().await
        }
        None => {
            use netlink_packet_route::link::{
                AfSpecInet6, AfSpecUnspec, In6AddrGenMode, LinkAttribute,
            };
            handle
                .link()
                .add(bridge.down().link_group(OWNER_GROUP).build())
                .execute()
                .await
                .context("create ld_sw")?;
            let index =
                state::links(handle).await?.get(BRIDGE_NAME).context("missing ld_sw")?.index;
            // AF_INET6 is only available after the link has been registered.
            if std::path::Path::new("/proc/sys/net/ipv6").exists() {
                let mut msg = LinkUnspec::new_with_index(index).build();
                msg.attributes.push(LinkAttribute::AfSpecUnspec(vec![AfSpecUnspec::Inet6(vec![
                    AfSpecInet6::AddrGenMode(In6AddrGenMode::None),
                ])]));
                handle
                    .link()
                    .change(msg)
                    .execute()
                    .await
                    .context("disable ld_sw link-local generation")?;
            }
            handle.link().change(LinkUnspec::new_with_index(index).up().build()).execute().await
        }
    }
    .context("configure ld_sw")?;
    Ok(true)
}

type VlanTable = BTreeMap<u16, Flags>;

/// Each request can carry multiple IFLA_BRIDGE_VLAN_INFO entries. Use
/// RTM_DELLINK with AF_BRIDGE for membership removal, never LinkHandle::del.
async fn prune_vlans<T>(
    handle: &Handle,
    index: u32,
    bridge_self: bool,
    current: &VlanTable,
    wanted: &BTreeMap<u16, T>,
) -> Result<bool> {
    let mut request = LinkBridgeVlan::new(index);
    if bridge_self {
        request = request.bridge_self();
    }
    let mut changed = false;
    for &vid in current.keys().filter(|vid| !wanted.contains_key(vid)) {
        request = request.vlan(vid, Flags::empty());
        changed = true;
    }
    if changed {
        handle
            .link()
            .del_with_message(request.build())
            .execute()
            .await
            .with_context(|| format!("remove stale VLANs from ifindex {index}"))?;
    }
    Ok(changed)
}

/// SETLINK replaces the flags on a retained VID, including PVID demotion.
async fn set_vlans(
    handle: &Handle,
    index: u32,
    bridge_self: bool,
    current: &VlanTable,
    wanted: impl Iterator<Item = (u16, Flags)>,
) -> Result<bool> {
    let mut request = LinkBridgeVlan::new(index);
    if bridge_self {
        request = request.bridge_self();
    }
    let mut changed = false;
    for (vid, flags) in wanted {
        if current.get(&vid) != Some(&flags) {
            request = request.vlan(vid, flags);
            changed = true;
        }
    }
    if changed {
        handle
            .link()
            .set(request.build())
            .execute()
            .await
            .with_context(|| format!("update VLANs on ifindex {index}"))?;
    }
    Ok(changed)
}

async fn sync_interfaces(
    handle: &Handle,
    plan: &LanSwitchPlan,
    current: &LanSwitchState,
) -> Result<bool> {
    let mut changed = false;
    for (&vid, iface) in &current.interfaces {
        if !plan.vlans.contains_key(&vid) {
            handle
                .link()
                .del(iface.index)
                .execute()
                .await
                .with_context(|| format!("delete {}", svi_name(vid)))?;
            changed = true;
        }
    }
    changed |=
        prune_vlans(handle, current.bridge.index, true, &current.self_vlans, &plan.vlans).await?;
    let wanted = plan.vlans.keys().map(|&vid| (vid, Flags::empty()));
    changed |= set_vlans(handle, current.bridge.index, true, &current.self_vlans, wanted).await?;
    for (&vid, &mac) in &plan.vlans {
        let name = svi_name(vid);
        let addr = mac.unwrap_or(plan.bridge_mac);
        if let Some(link) = current.interfaces.get(&vid) {
            if link.up && link.mac == addr {
                continue;
            }
            let msg =
                LinkUnspec::new_with_index(link.index).address(addr.octets().to_vec()).up().build();
            handle.link().change(msg).execute().await.with_context(|| format!("update {name}"))?;
        } else {
            let mut vlan = LinkVlan::new(&name, current.bridge.index, vid)
                .protocol(VlanProtocol::Ieee8021Q)
                .link_group(OWNER_GROUP)
                .up();
            if let Some(addr) = mac {
                vlan = vlan.address(addr.octets().to_vec());
            }
            handle
                .link()
                .add(vlan.build())
                .execute()
                .await
                .with_context(|| format!("create {name}"))?;
        }
        changed = true;
    }
    Ok(changed)
}

/// Landscape owns all memberships on ld_sw, including removal of unconfigured ports.
/// An empty plan leaves an empty filtering bridge with no PVID.
pub async fn reconcile(plan: &LanSwitchPlan) -> Result<SwitchUpdate> {
    plan.validate()?;
    let handle = create_handle()?;
    let mut links = state::links(&handle).await?;
    let mut current = state::read(&handle, &links).await?;
    plan.preflight(&links, current.as_ref())?;
    let mut changed = ensure_bridge(&handle, current.as_ref(), plan.bridge_mac).await?;
    if changed {
        // Setting default_pvid=0 can also remove the kernel's implicit VID 1.
        links = state::links(&handle).await?;
        current = state::read(&handle, &links).await?;
        plan.preflight(&links, current.as_ref())?;
    }
    let current = current.context("ld_sw disappeared during setup")?;
    ensure!(bridge_matches(&current, plan.bridge_mac), "ld_sw settings did not take effect");
    let mut missing_ifaces = BTreeSet::new();
    // On a port swap, withdraw all obsolete memberships before opening any
    // new ones. This also keeps a failed move from joining the two LANs.
    for (name, port) in &current.ports {
        if let Some(wanted) = plan.ports.get(name) {
            changed |= prune_vlans(&handle, port.link.index, false, &port.vlans, wanted).await?;
        } else {
            tracing::warn!(bridge = BRIDGE_NAME, port = %name, "detaching unconfigured LAN switch port");
            let msg = LinkUnspec::new_with_index(port.link.index).nocontroller().build();
            // The kernel drops the port's bridge VLAN table on detach.
            handle.link().change(msg).execute().await.with_context(|| format!("detach {name}"))?;
            changed = true;
        }
    }
    changed |= sync_interfaces(&handle, plan, &current).await?;
    let empty = VlanTable::new();
    for (name, memberships) in &plan.ports {
        let Some(link) = links.get(name) else {
            missing_ifaces.insert(name.clone());
            continue;
        };
        let existing = current.ports.get(name);
        if existing.is_none() || !link.up {
            let mut msg = LinkUnspec::new_with_index(link.index).up();
            if existing.is_none() {
                msg = msg.controller(current.bridge.index);
            }
            handle
                .link()
                .change(msg.build())
                .execute()
                .await
                .with_context(|| format!("attach {name}"))?;
            changed = true;
        }
        let wanted = memberships.iter().map(|(&vid, &mode)| (vid, mode.flags()));
        let table = existing.map(|port| &port.vlans).unwrap_or(&empty);
        changed |= set_vlans(&handle, link.index, false, table, wanted).await?;
    }
    let state = if changed {
        state::read(&handle, &state::links(&handle).await?).await?.context("ld_sw disappeared")?
    } else {
        current
    };
    // Never report success on a partial apply, even if all requests were ACKed.
    ensure!(
        bridge_matches(&state, plan.bridge_mac)
            && state.self_vlans.keys().eq(plan.vlans.keys())
            && state.self_vlans.values().all(Flags::is_empty)
            && state.interfaces.len() == plan.vlans.len(),
        "LAN bridge state changed during reconciliation"
    );
    for (&vid, &addr) in &plan.vlans {
        ensure!(
            state
                .interfaces
                .get(&vid)
                .is_some_and(|s| s.up && s.mac == addr.unwrap_or(plan.bridge_mac)),
            "unexpected LAN gateway state for VID {vid}"
        );
    }
    ensure!(
        state.ports.len() + missing_ifaces.len() == plan.ports.len(),
        "LAN port count changed during reconciliation"
    );
    for (name, port) in &state.ports {
        let wanted = plan.ports.get(name).context("unexpected LAN switch member")?;
        ensure!(
            port.link.up
                && port.vlans.len() == wanted.len()
                && wanted.iter().all(|(vid, mode)| port.vlans.get(vid) == Some(&mode.flags())),
            "unexpected VLAN configuration on {name}"
        );
    }
    Ok(SwitchUpdate { state, changed, missing_ifaces })
}
