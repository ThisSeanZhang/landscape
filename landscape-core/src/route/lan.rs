//! LAN route state: per-owner IPv4 route buckets (same-subnet routes replace
//! each other) and per-owner keyed IPv6 routes, synced into the eBPF LAN route map.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

use landscape_common::{
    route::{LanIPv6RouteKey, LanRouteInfo, LanRouteMode},
    system::docker::is_container_bridge_owner,
};

use super::{
    IpRouteService, Ipv4LanRoutesByOwner, Ipv6LanRoutesByKey, Ipv6LanRoutesByOwner,
    clone_locked_state,
};

pub(super) enum Ipv4LanBucketUpdate {
    Noop,
    Changed { removed: Vec<LanRouteInfo>, added: LanRouteInfo },
}

pub(super) enum Ipv6LanRouteUpdate {
    Noop,
    Changed { removed: Option<LanRouteInfo>, added: LanRouteInfo },
}

// Keep the control-plane record unchanged. A WAN subnet produces an extra LPM
// entry for its interface address; an existing /32 already serves both purposes.
fn ipv4_dataplane_entries(route: LanRouteInfo) -> impl Iterator<Item = LanRouteInfo> {
    let host =
        (route.mode == LanRouteMode::WanReachable && route.prefix < 32 && route.iface_ip.is_ipv4())
            .then(|| LanRouteInfo { prefix: 32, ..route.clone() });
    std::iter::once(route).chain(host)
}

fn ipv4_host_addr(route: &LanRouteInfo) -> Option<Ipv4Addr> {
    match route.iface_ip {
        IpAddr::V4(ip) if route.prefix == 32 => Some(ip),
        _ => None,
    }
}

fn select_ipv4_host_route(routes: &Ipv4LanRoutesByOwner, ip: Ipv4Addr) -> Option<LanRouteInfo> {
    routes
        .iter()
        .flat_map(|(owner, bucket)| bucket.iter().map(move |r| (owner.as_str(), r)))
        .filter(|(_, r)| {
            r.iface_ip == IpAddr::V4(ip) && (r.prefix == 32 || r.mode == LanRouteMode::WanReachable)
        })
        .min_by_key(|(owner, r)| {
            (
                r.mode != LanRouteMode::WanReachable,
                is_container_bridge_owner(owner),
                r.ifindex,
                *owner,
            )
        })
        .map(|(_, r)| LanRouteInfo { prefix: 32, ..r.clone() })
}

fn select_ipv4_subnet_winner(
    routes: &Ipv4LanRoutesByOwner,
    entry: &LanRouteInfo,
) -> Option<LanRouteInfo> {
    routes
        .iter()
        .flat_map(|(owner, bucket)| bucket.iter().map(move |r| (owner.as_str(), r)))
        .filter(|(_, r)| r.is_same_subnet(entry))
        .min_by_key(|(owner, r)| {
            (
                r.mode == LanRouteMode::WanReachable,
                is_container_bridge_owner(owner),
                r.ifindex,
                *owner,
            )
        })
        .map(|(_, r)| r.clone())
}

fn select_ipv4_non_container_subnet_winner(
    routes: &Ipv4LanRoutesByOwner,
    entry: &LanRouteInfo,
) -> Option<LanRouteInfo> {
    routes
        .iter()
        .filter(|(owner, _)| !is_container_bridge_owner(owner))
        .flat_map(|(owner, bucket)| bucket.iter().map(move |r| (owner.as_str(), r)))
        .filter(|(_, r)| r.is_same_subnet(entry))
        .min_by_key(|(owner, r)| (r.mode == LanRouteMode::WanReachable, r.ifindex, *owner))
        .map(|(_, r)| r.clone())
}

fn select_ipv4_publish_route(
    routes: &Ipv4LanRoutesByOwner,
    owner: &str,
    entry: LanRouteInfo,
) -> LanRouteInfo {
    if let Some(winner) = ipv4_host_addr(&entry)
        .and_then(|ip| select_ipv4_host_route(routes, ip))
        .filter(|r| r.mode == LanRouteMode::WanReachable)
    {
        return winner;
    }
    if is_container_bridge_owner(owner)
        && let Some(system_winner) = select_ipv4_non_container_subnet_winner(routes, &entry)
    {
        return system_winner;
    }
    entry
}

pub(super) fn reconcile_ipv4_lan_bucket(
    bucket: &mut Vec<LanRouteInfo>,
    new_info: LanRouteInfo,
) -> Ipv4LanBucketUpdate {
    if bucket.iter().any(|existing| existing == &new_info) {
        return Ipv4LanBucketUpdate::Noop;
    }

    let replace_wan = new_info.mode == LanRouteMode::WanReachable;
    let mut kept = Vec::with_capacity(bucket.len() + 1);
    let mut removed = Vec::new();

    for existing in std::mem::take(bucket) {
        if existing.is_same_subnet(&new_info)
            || (replace_wan && existing.mode == LanRouteMode::WanReachable)
        {
            removed.push(existing);
        } else {
            kept.push(existing);
        }
    }

    kept.push(new_info.clone());
    *bucket = kept;

    Ipv4LanBucketUpdate::Changed { removed, added: new_info }
}

fn select_ipv6_host_route<'a>(
    routes: &'a Ipv6LanRoutesByOwner,
    entry: &LanRouteInfo,
) -> Option<&'a LanRouteInfo> {
    if entry.prefix != 128 {
        return None;
    }
    routes
        .iter()
        .flat_map(|(owner, bucket)| bucket.values().map(move |r| (owner.as_str(), r)))
        .filter(|(_, r)| r.prefix == 128 && r.iface_ip == entry.iface_ip)
        .min_by_key(|(owner, r)| {
            (
                r.mode != LanRouteMode::WanReachable,
                is_container_bridge_owner(owner),
                r.ifindex,
                *owner,
            )
        })
        .map(|(_, r)| r)
}

fn select_ipv6_subnet_winner<'a>(
    routes: &'a Ipv6LanRoutesByOwner,
    entry: &LanRouteInfo,
) -> Option<&'a LanRouteInfo> {
    routes
        .iter()
        .flat_map(|(owner, bucket)| bucket.values().map(move |r| (owner.as_str(), r)))
        .filter(|(_, r)| r.is_same_subnet(entry))
        .min_by_key(|(owner, r)| {
            (
                r.mode == LanRouteMode::WanReachable,
                is_container_bridge_owner(owner),
                r.ifindex,
                *owner,
            )
        })
        .map(|(_, r)| r)
}

fn select_ipv6_non_container_subnet_winner<'a>(
    routes: &'a Ipv6LanRoutesByOwner,
    entry: &LanRouteInfo,
) -> Option<&'a LanRouteInfo> {
    routes
        .iter()
        .filter(|(owner, _)| !is_container_bridge_owner(owner))
        .flat_map(|(owner, bucket)| bucket.values().map(move |r| (owner.as_str(), r)))
        .filter(|(_, r)| r.is_same_subnet(entry))
        .min_by_key(|(owner, r)| (r.mode == LanRouteMode::WanReachable, r.ifindex, *owner))
        .map(|(_, r)| r)
}

fn select_ipv6_publish_route(
    routes: &Ipv6LanRoutesByOwner,
    owner: &str,
    added: LanRouteInfo,
) -> LanRouteInfo {
    if let Some(wan) =
        select_ipv6_host_route(routes, &added).filter(|r| r.mode == LanRouteMode::WanReachable)
    {
        return wan.clone();
    }
    if is_container_bridge_owner(owner)
        && let Some(system_winner) = select_ipv6_non_container_subnet_winner(routes, &added)
    {
        return system_winner.clone();
    }
    added
}

impl IpRouteService {
    pub(super) fn upsert_ipv4_lan_routes_for_owner(
        &self,
        routes: &mut Ipv4LanRoutesByOwner,
        owner: &str,
        route: LanRouteInfo,
    ) -> Ipv4LanBucketUpdate {
        let bucket = routes.entry(owner.to_string()).or_default();
        let update = reconcile_ipv4_lan_bucket(bucket, route);
        if !matches!(update, Ipv4LanBucketUpdate::Noop) {
            self.refresh_reachable_local_ipv4_addrs(routes);
        }
        update
    }

    pub(super) fn remove_ipv4_lan_routes_for_owner(
        &self,
        routes: &mut Ipv4LanRoutesByOwner,
        owner: &str,
    ) -> Option<Vec<LanRouteInfo>> {
        let removed = routes.remove(owner);
        if removed.is_some() {
            self.refresh_reachable_local_ipv4_addrs(routes);
        }
        removed
    }

    pub(super) fn upsert_ipv6_lan_route_for_owner(
        &self,
        routes: &mut Ipv6LanRoutesByOwner,
        owner: &str,
        key: LanIPv6RouteKey,
        route: LanRouteInfo,
    ) -> Ipv6LanRouteUpdate {
        let bucket = routes.entry(owner.to_string()).or_default();
        match bucket.get(&key) {
            Some(old) if old == &route => Ipv6LanRouteUpdate::Noop,
            _ => {
                let removed = bucket.insert(key, route.clone());
                self.refresh_reachable_local_ipv6_addrs(routes);
                Ipv6LanRouteUpdate::Changed { removed, added: route }
            }
        }
    }

    pub(super) fn remove_ipv6_lan_routes_for_owner_inner(
        &self,
        routes: &mut Ipv6LanRoutesByOwner,
        owner: &str,
    ) -> Vec<LanRouteInfo> {
        let removed_routes: Vec<LanRouteInfo> =
            routes.remove(owner).map(|bucket| bucket.into_values().collect()).unwrap_or_default();
        if !removed_routes.is_empty() {
            self.refresh_reachable_local_ipv6_addrs(routes);
        }
        removed_routes
    }

    pub(super) fn remove_ipv6_lan_route_by_key_for_owner_inner(
        &self,
        routes: &mut Ipv6LanRoutesByOwner,
        owner: &str,
        key: &LanIPv6RouteKey,
    ) -> Option<LanRouteInfo> {
        let removed = routes.get_mut(owner).and_then(|bucket| bucket.remove(key));
        if removed.is_some() {
            if routes.get(owner).is_some_and(HashMap::is_empty) {
                routes.remove(owner);
            }
            self.refresh_reachable_local_ipv6_addrs(routes);
        }
        removed
    }

    pub async fn insert_ipv4_lan_route(&self, key: &str, info: LanRouteInfo) {
        let mut routes = self.ipv4_lan_ifaces.write().await;
        let update = self.upsert_ipv4_lan_routes_for_owner(&mut routes, key, info);
        // Serialize publication with withdrawal: the LPM key has no interface component.
        self.sync_ipv4_lan_update(&routes, key, update);
    }

    /// Atomically replace the entire IPv4 LAN route set owned by `owner`,
    /// withdrawing any removed subnets and updating only changed entries.
    pub async fn replace_ipv4_lan_routes_for_owner(
        &self,
        owner: &str,
        new_routes: Vec<LanRouteInfo>,
    ) {
        let mut deduped: Vec<LanRouteInfo> = Vec::with_capacity(new_routes.len());
        for route in new_routes {
            if let Some(pos) = deduped.iter().position(|existing| existing.is_same_subnet(&route)) {
                deduped[pos] = route;
            } else {
                deduped.push(route);
            }
        }

        let mut routes = self.ipv4_lan_ifaces.write().await;
        if routes.get(owner).is_some_and(|existing| existing == &deduped)
            || (!routes.contains_key(owner) && deduped.is_empty())
        {
            return;
        }

        let old_routes = if deduped.is_empty() {
            routes.remove(owner).unwrap_or_default()
        } else {
            routes.insert(owner.to_string(), deduped.clone()).unwrap_or_default()
        };
        self.refresh_reachable_local_ipv4_addrs(&routes);

        let new_dp: Vec<LanRouteInfo> =
            deduped.into_iter().flat_map(ipv4_dataplane_entries).collect();
        let old_dp: Vec<LanRouteInfo> =
            old_routes.into_iter().flat_map(ipv4_dataplane_entries).collect();

        for old in &old_dp {
            if !new_dp.iter().any(|new| new.is_same_subnet(old)) {
                self.withdraw_ipv4_entry(&routes, old.clone());
            }
        }
        for entry in new_dp {
            if !old_dp.contains(&entry) {
                let published = select_ipv4_publish_route(&routes, owner, entry);
                self.dataplane.add_lan_route(published);
            }
        }
    }

    pub async fn insert_ipv6_lan_route(&self, key: LanIPv6RouteKey, new_info: LanRouteInfo) {
        let owner = key.iface_name.clone();
        self.insert_ipv6_lan_route_for_owner(&owner, key, new_info).await;
    }

    pub async fn insert_ipv6_lan_route_for_owner(
        &self,
        owner: &str,
        key: LanIPv6RouteKey,
        new_info: LanRouteInfo,
    ) {
        let mut routes = self.ipv6_lan_ifaces.write().await;
        let update = self.upsert_ipv6_lan_route_for_owner(&mut routes, owner, key, new_info);
        // Serialize publication with withdrawal: the LPM key has no interface component.
        if let Ipv6LanRouteUpdate::Changed { removed, added } = update {
            if let Some(old) = removed
                && !old.is_same_subnet(&added)
            {
                self.withdraw_ipv6_lan_route(&routes, old);
            }
            let published = select_ipv6_publish_route(&routes, owner, added);
            self.dataplane.add_lan_route(published);
        }
    }

    /// Atomically replace the entire IPv6 LAN route set owned by `owner`,
    /// withdrawing any removed prefixes and updating only changed entries.
    pub async fn replace_ipv6_lan_routes_for_owner(
        &self,
        owner: &str,
        new_routes: Vec<(LanIPv6RouteKey, LanRouteInfo)>,
    ) {
        let new_map: Ipv6LanRoutesByKey = new_routes.into_iter().collect();

        let mut routes = self.ipv6_lan_ifaces.write().await;
        if routes.get(owner).is_some_and(|existing| existing == &new_map)
            || (!routes.contains_key(owner) && new_map.is_empty())
        {
            return;
        }

        let old_map = if new_map.is_empty() {
            routes.remove(owner).unwrap_or_default()
        } else {
            routes.insert(owner.to_string(), new_map.clone()).unwrap_or_default()
        };
        self.refresh_reachable_local_ipv6_addrs(&routes);

        for old_info in old_map.values() {
            if !new_map.values().any(|new| new.is_same_subnet(old_info)) {
                self.withdraw_ipv6_lan_route(&routes, old_info.clone());
            }
        }
        for (new_key, new_info) in new_map {
            if old_map.get(&new_key) != Some(&new_info) {
                let published = select_ipv6_publish_route(&routes, owner, new_info);
                self.dataplane.add_lan_route(published);
            }
        }
    }

    pub async fn remove_ipv4_lan_route(&self, key: &str) {
        let mut routes = self.ipv4_lan_ifaces.write().await;
        if let Some(removed_routes) = self.remove_ipv4_lan_routes_for_owner(&mut routes, key) {
            for entry in removed_routes.into_iter().flat_map(ipv4_dataplane_entries) {
                self.withdraw_ipv4_entry(&routes, entry);
            }
        }
    }

    pub async fn remove_ipv6_lan_route(&self, key: &str) {
        self.remove_ipv6_lan_route_for_owner(key).await;
    }

    pub async fn remove_ipv6_lan_route_for_owner(&self, owner: &str) {
        let mut routes = self.ipv6_lan_ifaces.write().await;
        for removed in self.remove_ipv6_lan_routes_for_owner_inner(&mut routes, owner) {
            self.withdraw_ipv6_lan_route(&routes, removed);
        }
    }

    pub async fn remove_ipv6_lan_route_by_key(&self, key: &LanIPv6RouteKey) {
        self.remove_ipv6_lan_route_by_key_for_owner(&key.iface_name, key).await;
    }

    pub async fn remove_ipv6_lan_route_by_key_for_owner(&self, owner: &str, key: &LanIPv6RouteKey) {
        let mut routes = self.ipv6_lan_ifaces.write().await;
        if let Some(removed) =
            self.remove_ipv6_lan_route_by_key_for_owner_inner(&mut routes, owner, key)
        {
            self.withdraw_ipv6_lan_route(&routes, removed);
        }
    }

    fn sync_ipv4_lan_update(
        &self,
        routes: &Ipv4LanRoutesByOwner,
        owner: &str,
        update: Ipv4LanBucketUpdate,
    ) {
        let Ipv4LanBucketUpdate::Changed { removed, added } = update else { return };
        let added: Vec<_> = ipv4_dataplane_entries(added).collect();
        for old in removed.into_iter().flat_map(ipv4_dataplane_entries) {
            // Overwriting a shared LPM key doesn't require deleting it first.
            if !added.iter().any(|new| new.is_same_subnet(&old)) {
                self.withdraw_ipv4_entry(routes, old);
            }
        }
        for entry in added {
            let published = select_ipv4_publish_route(routes, owner, entry);
            self.dataplane.add_lan_route(published);
        }
    }

    fn withdraw_ipv4_entry(&self, remaining: &Ipv4LanRoutesByOwner, entry: LanRouteInfo) {
        // The LPM key has no owner. Replace it in place if another owner still needs it.
        let survivor = if let Some(ip) = ipv4_host_addr(&entry) {
            select_ipv4_host_route(remaining, ip)
        } else {
            select_ipv4_subnet_winner(remaining, &entry)
        };
        if let Some(survivor) = survivor {
            self.dataplane.add_lan_route(survivor);
        } else {
            self.dataplane.del_lan_route(entry);
        }
    }

    fn withdraw_ipv6_lan_route(&self, remaining: &Ipv6LanRoutesByOwner, removed: LanRouteInfo) {
        // PD links use the same host IID, and container bridges may overlap with
        // system LAN prefixes under distinct owners; restore any remaining owner
        // instead of deleting the shared LPM entry.
        let survivor = if removed.prefix == 128 {
            select_ipv6_host_route(remaining, &removed)
        } else {
            select_ipv6_subnet_winner(remaining, &removed)
        };
        if let Some(survivor) = survivor {
            self.dataplane.add_lan_route(survivor.clone());
        } else {
            self.dataplane.del_lan_route(removed);
        }
    }

    pub async fn get_all_ipv4_lan_routes(&self) -> Ipv4LanRoutesByOwner {
        clone_locked_state(&self.ipv4_lan_ifaces).await
    }

    pub async fn get_all_ipv6_lan_routes(&self) -> Ipv6LanRoutesByKey {
        let routes = self.ipv6_lan_ifaces.read().await;
        let mut flattened = HashMap::new();
        for (owner, bucket) in routes.iter() {
            if is_container_bridge_owner(owner) {
                for (key, info) in bucket {
                    flattened.insert(key.clone(), info.clone());
                }
            }
        }
        for (owner, bucket) in routes.iter() {
            if !is_container_bridge_owner(owner) {
                for (key, info) in bucket {
                    flattened.insert(key.clone(), info.clone());
                }
            }
        }
        flattened
    }

    pub async fn get_all_ipv6_lan_routes_by_owner(&self) -> Ipv6LanRoutesByOwner {
        clone_locked_state(&self.ipv6_lan_ifaces).await
    }

    pub async fn print_lan_ifaces(&self) {
        {
            let lock = self.ipv4_lan_ifaces.read().await;
            tracing::info!("ipv4 lan ifaces: {:?}", lock)
        }

        {
            let lock = self.ipv6_lan_ifaces.read().await;
            tracing::info!("ipv6 lan ifaces: {:?}", lock)
        }
    }
}
