//! Derive one TC configuration per live member after switch reconciliation.
use std::collections::{BTreeMap, HashSet};

use anyhow::{Context, Result, ensure};
use landscape_common::domain::lan::{
    network::LanNetworkConfig,
    route::{
        RouteLanServiceConfig,
        dataplane::{LanMemberConfig, LanMemberContext},
    },
};
use landscape_ebpf::{
    chain::{
        tc_lan_member::TcLanMemberHandle,
        tc_lan_route::{TcLanMemberRoutes, load_tc_lan_member_routes},
    },
    runtime::EbpfRuntime,
};
use netlink_packet_route::link::BridgeVlanInfoFlags as Flags;

use crate::netlink::lan_switch::LanSwitchState;

pub fn build_member_configs(
    state: &LanSwitchState,
    networks: &[LanNetworkConfig],
    routes: &[RouteLanServiceConfig],
) -> Result<BTreeMap<u32, LanMemberConfig>> {
    let enabled: HashSet<_> =
        routes.iter().filter(|r| r.enable).map(|r| r.lan_network_id).collect();
    let vids: HashSet<_> =
        networks.iter().filter(|n| enabled.contains(&n.id)).map(|n| n.vid).collect();
    let mut members = BTreeMap::new();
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

/// One TC filter per live interface, shared by all of its routed LANs.
/// The caller serializes this with topology changes and SVI service restarts.
#[derive(Default)]
pub struct LanMemberManager {
    active: BTreeMap<u32, (LanMemberConfig, TcLanMemberHandle)>,
    workers: Option<TcLanMemberRoutes>,
}

impl LanMemberManager {
    pub fn needs_repair(&self) -> bool {
        self.active.values().any(|(_, handle)| !handle.is_attached())
    }

    pub fn clear(&mut self) {
        self.active.clear();
        self.workers = None;
    }

    pub fn reconcile(
        &mut self,
        rt: &EbpfRuntime,
        state: &LanSwitchState,
        networks: &[LanNetworkConfig],
        routes: &[RouteLanServiceConfig],
    ) -> Result<()> {
        let desired = build_member_configs(state, networks, routes)?;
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
            match TcLanMemberHandle::install(index, &config, workers) {
                Ok(handle) => {
                    // A failed load/attach leaves the previous guard and configuration intact.
                    self.active.insert(index, (config, handle));
                }
                Err(error) => failures.push(format!("install ifindex {index}: {error}")),
            }
        }
        if self.active.is_empty() {
            self.workers = None;
        }
        ensure!(failures.is_empty(), "LAN member TC: {}", failures.join(", "));
        Ok(())
    }
}
