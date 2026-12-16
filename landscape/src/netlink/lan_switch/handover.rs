//! One-time migration on a warm restart. Never grant normal reconciliation
//! permission to steal a link from another controller.
use std::net::{IpAddr, Ipv4Addr};

use futures::TryStreamExt;
use netlink_packet_route::address::AddressAttribute;

use super::*;

/// Port name -> (live port index, verified old bridge index).
pub(super) type Moves = BTreeMap<String, (u32, u32)>;

pub(crate) async fn handover(
    plan: &LanSwitchPlan,
    bridges: &BTreeMap<String, BTreeSet<String>>,
    gateways: &BTreeMap<String, (u16, Ipv4Addr, u8)>,
) -> Result<SwitchUpdate> {
    let handle = create_handle()?;
    let links = state::links(&handle).await?;
    let mut old_bridges = BTreeMap::new();
    let mut moves = Moves::new();
    for (name, ports) in bridges {
        // Cold boot, or a retry after the bridge was already removed.
        let Some(bridge) = links.get(name) else { continue };
        ensure!(
            bridge.kind == Some(InfoKind::Bridge) && !bridge.owned && bridge.controller.is_none(),
            "unexpected device at former LAN bridge {name}"
        );
        // A VLAN stacked on the bridge would be destroyed with it. Ordinary
        // bridge ports are detached by the kernel and need no such check.
        ensure!(
            !links.values().any(|p| p.parent == Some(bridge.index)),
            "another interface depends on former LAN bridge {name}"
        );
        old_bridges.insert(name, bridge.index);
        for port in ports {
            if plan.ports.contains_key(port)
                && let Some(link) = links.get(port)
                && link.controller == Some(bridge.index)
            {
                moves.insert(port.clone(), (link.index, bridge.index));
            }
        }
    }

    // apply() checks all controllers, creates the SVIs, then sets the new
    // master directly, without a separate unenslave of all old LAN ports.
    let mut update = match apply(plan, &moves).await {
        Ok(update) => update,
        Err(error) => {
            restore_ports(&handle, &moves).await;
            return Err(error);
        }
    };
    let live = state::links(&handle).await?;

    // Preserve the gateway IP left by the previous daemon's graceful shutdown.
    // Only migrate a matching configured DHCP address. No address flushes.
    for (name, &(vid, ip, prefix)) in gateways {
        let Some(old) = live.get(name) else { continue };
        if let Some(&index) = old_bridges.get(name) {
            ensure!(old.index == index, "former LAN bridge {name} changed during handover");
        } else {
            ensure!(
                plan.ports.contains_key(name) && old.controller == Some(update.state.bridge.index),
                "former gateway {name} is not a member of ld_sw"
            );
        }
        let mut addrs = handle.address().get().set_link_index_filter(old.index).execute();
        while let Some(addr) = addrs.try_next().await? {
            if addr.header.prefix_len != prefix
                || !addr.attributes.contains(&AddressAttribute::Local(IpAddr::V4(ip)))
            {
                continue;
            }
            let target = svi_name(vid);
            ensure!(
                crate::netlink::address::set_iface_ip(&target, IpAddr::V4(ip), prefix).await,
                "cannot preserve gateway {ip}/{prefix} on {target}"
            );
            if !old_bridges.contains_key(name) {
                handle
                    .address()
                    .del(addr)
                    .execute()
                    .await
                    .with_context(|| format!("retire {ip} on {name}"))?;
            }
            update.changed = true;
        }
    }
    // Deleting a managed bridge releases any unrecorded ports. Never
    // explicitly detach those ports or add them to the switch.
    let live = state::links(&handle).await?;
    for (name, index) in old_bridges {
        ensure!(
            live.get(name).is_some_and(|b| b.index == index && b.controller.is_none())
                && !live.values().any(|p| p.parent == Some(index)),
            "former LAN bridge {name} changed during handover"
        );
        handle.link().del(index).execute().await.with_context(|| format!("retire {name}"))?;
        update.changed = true;
    }
    Ok(update)
}

async fn restore_ports(handle: &Handle, moves: &Moves) {
    if moves.is_empty() {
        return;
    }
    let Ok(live) = state::links(handle).await else { return };
    let Some(switch) = live.get(BRIDGE_NAME).filter(|s| s.owned) else { return };
    for (name, &(index, master)) in moves {
        let Some(port) = live.get(name) else { continue };
        if port.index != index
            || (port.controller.is_some() && port.controller != Some(switch.index))
        {
            continue;
        }
        let msg = LinkUnspec::new_with_index(index).controller(master).build();
        if let Err(error) = handle.link().change(msg).execute().await {
            tracing::error!(%name, %error, "could not restore former LAN master");
        }
    }
}
