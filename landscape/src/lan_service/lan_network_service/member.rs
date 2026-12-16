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
