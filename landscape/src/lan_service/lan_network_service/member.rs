//! Derive one TC and optional native XDP configuration per live member after switch reconciliation.
use std::collections::{BTreeMap, HashSet};

use anyhow::{Context, Result, ensure};
use landscape_common::domain::lan::{
    network::{LanIfaceStatus, LanNetworkConfig, LanXdpFallback},
    route::dataplane::{LanMemberConfig, LanMemberContext},
};
use landscape_ebpf::{
    chain::{
        tc_lan_member::TcLanMemberHandle,
        tc_lan_route::{TcLanMemberRoutes, load_tc_lan_member_routes},
        xdp_lan_member::{XdpLanMemberHandle, XdpLanMemberRoutes},
    },
    maps::mac::VmacTopology,
    runtime::EbpfRuntime,
};
use netlink_packet_route::link::BridgeVlanInfoFlags as Flags;

use crate::netlink::ethtool::VlanRxGuard;
use crate::netlink::lan_switch::{LanSwitchPlan, LanSwitchState, PortMode};

impl LanSwitchState {
    /// Only publish mode and ifindex pairs confirmed by the live switch.
    pub fn vmac_topology(&self) -> VmacTopology {
        let mut topology = VmacTopology { bridge: self.bridge.index, ..Default::default() };
        for (&vid, svi) in &self.interfaces {
            if svi.up {
                topology.svis.insert(svi.index, (vid, svi.mac));
            }
        }
        for port in self.ports.values().filter(|p| p.link.up) {
            for (&vid, &flags) in &port.vlans {
                if flags.is_empty() || flags == (Flags::Pvid | Flags::Untagged) {
                    topology.members.insert((vid, port.link.index), flags.is_empty());
                }
            }
        }
        topology
    }
}

pub fn build_member_configs(
    state: &LanSwitchState,
    networks: &[LanNetworkConfig],
) -> Result<BTreeMap<u32, LanMemberConfig>> {
    let vids: HashSet<_> =
        networks.iter().filter(|n| n.enable_routing).filter_map(|n| n.vid()).collect();
    let mut members = BTreeMap::new();
    for network in networks.iter().filter(|n| n.enable_routing && n.vid().is_none()) {
        if let Some(link) = state.gateway(network) {
            let ctx = LanMemberContext {
                svi_ifindex: link.index,
                lan_vid: 0,
                gateway_mac: link.mac,
            };
            members.insert(link.index, LanMemberConfig { native: Some(ctx), ..Default::default() });
        }
    }
    for (name, member) in &state.ports {
        let mut config = LanMemberConfig::default();
        let mut tagged = config.tagged.iter_mut();
        // BTreeMap order makes slot assignment stable across database reads.
        for (&vid, &flags) in &member.vlans {
            if !vids.contains(&vid) {
                continue;
            }
            let svi =
                state.interfaces.get(&vid).with_context(|| format!("missing SVI for VID {vid}"))?;
            let ctx = LanMemberContext {
                svi_ifindex: svi.index,
                lan_vid: vid,
                gateway_mac: svi.mac,
            };
            if flags.is_empty() {
                *tagged.next().with_context(|| format!("too many tagged LANs on {name}"))? =
                    Some(ctx);
            } else {
                ensure!(
                    flags == (Flags::Pvid | Flags::Untagged) && config.native.is_none(),
                    "invalid native LAN on {name}"
                );
                config.native = Some(ctx);
            }
        }
        if config.native.is_some() || config.tagged[0].is_some() {
            members.insert(member.link.index, config);
        }
    }
    Ok(members)
}

struct MemberHandle {
    // Stop the producer before restoring hardware stripping and removing TC.
    native: Option<(XdpLanMemberHandle, VlanRxGuard)>,
    tc: TcLanMemberHandle,
    fallback: Option<LanXdpFallback>,
}

impl MemberHandle {
    fn is_attached(&self) -> bool {
        self.tc.is_attached() && self.native.as_ref().is_none_or(|(xdp, _)| xdp.is_attached())
    }

    fn detach(&mut self) -> Result<()> {
        self.native.take();
        self.tc.detach()?;
        Ok(())
    }
}

/// One TC filter per live interface, shared by all of its routed LANs.
/// The caller serializes this with topology changes and SVI service restarts.
#[derive(Default)]
pub struct LanMemberManager {
    active: BTreeMap<u32, (LanMemberConfig, MemberHandle)>,
    workers: Option<TcLanMemberRoutes>,
    xdp_workers: Option<XdpLanMemberRoutes>,
}

impl LanMemberManager {
    /// Match the live link and query our program IDs, including when a hook
    /// has been detached externally since the last reconciliation.
    pub fn iface_status(&self, state: &LanSwitchState) -> Vec<LanIfaceStatus> {
        state
            .ports
            .iter()
            .map(|(name, port)| {
                let mut status = LanIfaceStatus {
                    iface_name: name.clone(),
                    ifindex: port.link.index,
                    up: port.link.up,
                    routed_vids: Vec::new(),
                    tc: false,
                    xdp: false,
                    xdp_fallback: Some(LanXdpFallback::RouteInactive),
                };
                if let Some((config, handle)) = self.active.get(&port.link.index) {
                    status.tc = handle.tc.is_attached();
                    status.xdp = handle.native.as_ref().is_some_and(|(xdp, _)| xdp.is_attached());
                    status.xdp_fallback = if status.xdp {
                        None
                    } else {
                        Some(handle.fallback.unwrap_or(LanXdpFallback::Detached))
                    };
                    status.routed_vids = config
                        .native
                        .iter()
                        .chain(config.tagged.iter().flatten())
                        .map(|ctx| ctx.lan_vid)
                        .filter(|vid| *vid != 0)
                        .collect();
                }
                status
            })
            .collect()
    }

    pub fn needs_repair(&self) -> bool {
        self.active.values().any(|(_, handle)| !handle.is_attached())
    }

    pub fn clear(&mut self) {
        self.active.clear();
        self.workers = None;
        self.xdp_workers = None;
    }

    /// Withdraw retired ports before the bridge can start using them for
    /// another LAN. A failed kernel apply must leave those exits disabled.
    pub(super) fn prepare_switch(
        &mut self,
        rt: &EbpfRuntime,
        current: Option<&LanSwitchState>,
        plan: &LanSwitchPlan,
    ) -> Result<()> {
        let Some(state) = current else {
            self.clear();
            rt.set_vmac_topology(VmacTopology::default())?;
            return Ok(());
        };
        let mut keep = state.vmac_topology();
        keep.svis.retain(|_, (vid, mac)| {
            plan.vlans.get(vid).is_some_and(|addr| addr.unwrap_or(plan.bridge_mac) == *mac)
        });
        for (name, port) in &state.ports {
            for &vid in port.vlans.keys() {
                let want = plan.ports.get(name).and_then(|vlans| vlans.get(&vid));
                let key = (vid, port.link.index);
                if want.map(|mode| *mode == PortMode::Tagged) != keep.members.get(&key).copied() {
                    keep.members.remove(&key);
                }
            }
        }
        let mut retired = Vec::new();
        for (&index, (config, handle)) in &mut self.active {
            let valid = |c: &LanMemberContext, tagged| {
                if c.lan_vid == 0 {
                    return state.ports.values().any(|p| {
                        p.vlans.is_empty() && p.link.index == index && p.link.mac == c.gateway_mac
                    });
                }
                keep.svis.get(&c.svi_ifindex) == Some(&(c.lan_vid, c.gateway_mac))
                    && keep.members.get(&(c.lan_vid, index)) == Some(&tagged)
            };
            if config.native.as_ref().is_some_and(|c| !valid(c, false))
                || config.tagged.iter().flatten().any(|c| !valid(c, true))
            {
                handle.detach()?;
                retired.push(index);
            }
        }
        for index in retired {
            self.active.remove(&index);
        }
        rt.set_vmac_topology(keep)?;
        Ok(())
    }

    pub fn reconcile(
        &mut self,
        rt: &EbpfRuntime,
        state: &LanSwitchState,
        networks: &[LanNetworkConfig],
    ) -> Result<()> {
        rt.set_vmac_topology(state.vmac_topology())?;
        let desired = build_member_configs(state, networks)?;
        let mut failures = Vec::new();
        self.active.retain(|index, (_, handle)| {
            if desired.contains_key(index) {
                return true;
            }
            if let Err(error) = handle.detach() {
                failures.push(format!("detach ifindex {index}: {error}"));
                return true;
            }
            false
        });
        for (index, config) in desired {
            if self
                .active
                .get(&index)
                .is_some_and(|(old, handle)| *old == config && handle.is_attached())
            {
                continue;
            }
            let workers = match &self.workers {
                Some(workers) => workers,
                None => self.workers.insert(load_tc_lan_member_routes(rt)?),
            };
            // Disable the old producer before replacing its TC consumer.
            if let Some((_, handle)) = self.active.get_mut(&index) {
                handle.native.take();
            }
            let tc = match TcLanMemberHandle::install(index, &config, workers) {
                Ok(tc) => tc,
                Err(error) => {
                    failures.push(format!("install ifindex {index}: {error}"));
                    continue;
                }
            };
            let mut handle = MemberHandle { native: None, tc, fallback: None };
            if state.ports.values().any(|p| p.link.index == index && p.is_vlan_device) {
                handle.fallback = Some(LanXdpFallback::VlanDevice);
            } else if rt.xdp_attach().check_allowed(index).is_err() {
                handle.fallback = Some(LanXdpFallback::NotRequested);
            } else {
                let mut stage = LanXdpFallback::LoadFailed;
                let mut install = || -> Result<_> {
                    let routes = match &self.xdp_workers {
                        Some(workers) => workers,
                        None => self.xdp_workers.insert(XdpLanMemberRoutes::load(rt)?),
                    };
                    stage = LanXdpFallback::VlanOffload;
                    let guard = VlanRxGuard::disable(index)?;
                    stage = LanXdpFallback::AttachFailed;
                    let native = XdpLanMemberHandle::install(rt, index, &config, routes)?;
                    stage = LanXdpFallback::HandoffFailed;
                    // Until the handoff consumer is active, intact XDP_PASS
                    // frames are still correctly classified by ordinary TC.
                    let tc =
                        TcLanMemberHandle::install_with_handoff(index, &config, workers, true)?;
                    Ok(MemberHandle { native: Some((native, guard)), tc, fallback: None })
                };
                match install() {
                    Ok(accelerated) => handle = accelerated,
                    Err(error) => {
                        handle.fallback = Some(stage);
                        tracing::warn!(index, %error, "native LAN XDP unavailable, keeping TC")
                    }
                }
            }
            self.active.insert(index, (config, handle));
        }
        if !self.active.values().any(|(_, h)| h.native.is_some()) {
            self.xdp_workers = None;
        }
        if self.active.is_empty() {
            self.workers = None;
        }
        ensure!(failures.is_empty(), "LAN member TC: {}", failures.join(", "));
        Ok(())
    }
}
