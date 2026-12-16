//! Join kernel neighbours (SVI, IP -> MAC) with the bridge FDB (VID, MAC -> port).
//! The route and the resulting VMAC entry are all that forwarding needs.
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::hash::Hash;

use std::sync::Mutex;
use std::time::Duration;

use futures::{StreamExt, TryStreamExt};
use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::net::MacAddr;
use libbpf_rs::{ErrorKind, MapCore, MapFlags, MapHandle};
use netlink_packet_route::AddressFamily;
use netlink_packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourMessage, NeighbourState,
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use zerocopy::{FromBytes, Immutable, IntoBytes};

use crate::bpf_error::LdEbpfResult;
use crate::maps::{LandscapeMapPath, Vmac4Key, Vmac6Key, VmacValue};

const ETH_P_IPV4_BE: u16 = 0x0800_u16.to_be();
const ETH_P_IPV6_BE: u16 = 0x86dd_u16.to_be();
// Keep in sync with bpf/neigh/vmac.h.
const LD_MAC_SOURCE_NEIGH: u8 = 0;
const LD_MAC_SOURCE_DAD: u8 = 1;
const LD_MAC_SOURCE_TC: u8 = 2;
const LD_MAC_SOURCE_SERVICE: u8 = 3;
const SYNC_INTERVAL: Duration = Duration::from_secs(10);
const TC_LIFETIME: Duration = Duration::from_secs(30);
const SERVICE_LIFETIME: Duration = Duration::from_secs(300);

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VmacTopology {
    pub bridge: u32,
    /// SVI ifindex -> (internal VID, gateway MAC).
    pub svis: BTreeMap<u32, (u16, MacAddr)>,
    /// (internal VID, port ifindex) -> tagged egress.
    pub members: BTreeMap<(u16, u32), bool>,
}

type Fdb = HashMap<(u16, [u8; 6]), u32>;

#[derive(Default)]
struct State {
    topology: VmacTopology,
    fdb: Fdb,
    generation: u64,
}

pub struct VmacTable {
    v4: MapHandle,
    v6: MapHandle,
    state: Mutex<State>,
    changed: Notify,
}

fn now_sec() -> u32 {
    // Same time base as bpf_ktime_get_ns.
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    (ts.tv_sec as u32).wrapping_add(1)
}

impl VmacTable {
    pub fn open(paths: &LandscapeMapPath) -> LdEbpfResult<Self> {
        Ok(Self {
            v4: MapHandle::from_pinned_path(&paths.ip4_vmac)?,
            v6: MapHandle::from_pinned_path(&paths.ip6_vmac)?,
            state: Mutex::default(),
            changed: Notify::new(),
        })
    }

    pub fn set_topology(&self, topology: VmacTopology) -> LdEbpfResult<()> {
        let mut state = self.state.lock().unwrap();
        if state.topology == topology {
            return Ok(());
        }
        // Invalidate old exits synchronously, even when an ifindex was reused.
        prune::<Vmac4Key>(&self.v4, &state.topology, &topology)?;
        prune::<Vmac6Key>(&self.v6, &state.topology, &topology)?;
        state.topology = topology;
        state.fdb.clear();
        state.generation += 1;
        self.changed.notify_one();
        Ok(())
    }

    pub(crate) fn learn(
        &self,
        ifindex: u32,
        ip: std::net::IpAddr,
        mac: MacAddr,
        dev_mac: MacAddr,
    ) -> LdEbpfResult<()> {
        let state = self.state.lock().unwrap();
        // A retiring service must never publish on a retired or replacement SVI.
        let Some(&(_, gateway)) = state.topology.svis.get(&ifindex) else { return Ok(()) };
        if gateway != dev_mac
            || mac.is_zero()
            || !mac.is_unicast()
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_loopback()
        {
            return Ok(());
        }
        let mut value = VmacValue {
            mac: mac.octets(),
            dev_mac: dev_mac.octets(),
            sourced: LD_MAC_SOURCE_SERVICE,
            binding_sec: now_sec(),
            ..Default::default()
        };
        match ip {
            std::net::IpAddr::V4(ip) => {
                value.proto = ETH_P_IPV4_BE;
                let key = Vmac4Key { addr: ip.to_bits().to_be(), ifindex };
                publish_service(&self.v4, key, value, &state)?;
            }
            std::net::IpAddr::V6(ip) => {
                value.proto = ETH_P_IPV6_BE;
                let key = Vmac6Key { addr: ip.octets(), ifindex };
                publish_service(&self.v6, key, value, &state)?;
            }
        }
        Ok(())
    }

    async fn refresh(&self, handle: &rtnetlink::Handle) -> LdEbpfResult<()> {
        let generation = self.state.lock().unwrap().generation;
        // Finish all three dumps before making any destructive change.
        let v4 = parse_ipv4_neigh_full_info(handle).await?;
        let v6 = parse_ipv6_neigh_full_info(handle).await?;
        let fdb = handle
            .neighbours()
            .get()
            .set_address_family(AddressFamily::Bridge)
            .execute()
            .try_collect::<Vec<_>>()
            .await
            .map_err(std::io::Error::other)?;
        let mut state = self.state.lock().unwrap();
        if generation != state.generation {
            return Ok(());
        }
        state.fdb = collect_fdb(&state.topology, &fdb);
        reconcile(&self.v4, &v4, &state)?;
        reconcile(&self.v6, &v6, &state)?;
        Ok(())
    }

    pub async fn run(&self, cancel: CancellationToken) -> LdEbpfResult<()> {
        use rtnetlink::MulticastGroup;
        while !cancel.is_cancelled() {
            let connection = rtnetlink::new_multicast_connection(&[MulticastGroup::Neigh])
                .or_else(|error| {
                    tracing::warn!(%error, "neighbour notifications unavailable, using periodic dumps");
                    rtnetlink::new_connection()
                });
            if let Ok((conn, handle, mut events)) = connection {
                let driver = spawn_task(task_label::task::NETLINK_CONN_DRIVER, conn);
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        result = self.refresh(&handle) => if let Err(error) = result {
                            tracing::warn!(%error, "failed to refresh neighbour and FDB snapshot");
                            break;
                        }
                    }
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = self.changed.notified() => {},
                        _ = tokio::time::sleep(SYNC_INTERVAL) => {},
                        event = events.next() => {
                            if event.is_none() {break}
                            // Coalesce ARP, NDP and bridge FDB bursts.
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            for _ in 0..4096 { if events.try_recv().is_err() { break; } }
                        }
                    }
                }
                driver.abort();
            } else if let Err(error) = connection {
                tracing::warn!(%error, "failed to open neighbour netlink connection");
            }
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
        Ok(())
    }
}

impl State {
    fn resolve(&self, ifindex: u32, value: &mut VmacValue, old: Option<&VmacValue>, now: u32) {
        let Some(&(vid, gateway)) = self.topology.svis.get(&ifindex) else {
            // WAN, Docker and other L3 devices use their own egress.
            value.member_ifindex = ifindex;
            value.tagged = 0;
            value.member_sec = 0;
            return;
        };
        value.dev_mac = gateway.octets();
        // A resolved FDB entry supersedes TC. Never resurrect its port after
        // a deletion, even if a service renewed the binding in the meantime.
        let (member, seen) = if let Some(&port) = self.fdb.get(&(vid, value.mac)) {
            (port, 0)
        } else if let Some(o) = old.filter(|o| {
            o.mac == value.mac
                && o.member_sec != 0
                && now.wrapping_sub(o.member_sec) < TC_LIFETIME.as_secs() as u32
        }) {
            (o.member_ifindex, o.member_sec)
        } else {
            (0, 0)
        };
        let tagged = self.topology.members.get(&(vid, member));
        value.member_ifindex = if tagged.is_some() { member } else { 0 };
        value.tagged = u8::from(tagged.copied().unwrap_or(false));
        value.member_sec = if tagged.is_some() { seen } else { 0 };
    }
}

fn collect_fdb(topology: &VmacTopology, entries: &[NeighbourMessage]) -> Fdb {
    let mut fdb = Fdb::new();
    for msg in entries {
        if msg.header.family != AddressFamily::Bridge
            || matches!(
                msg.header.state,
                NeighbourState::Permanent | NeighbourState::Failed | NeighbourState::Incomplete
            )
        {
            continue;
        }
        let mut vid = 0;
        let mut controller = 0;
        let mut mac = None;
        for attr in &msg.attributes {
            match attr {
                NeighbourAttribute::Controller(index) => controller = *index,
                NeighbourAttribute::Vlan(id) => vid = *id,
                NeighbourAttribute::LinkLayerAddress(bytes) if bytes.len() == 6 => {
                    mac = MacAddr::from_arry(bytes)
                }
                _ => {}
            }
        }
        let index = msg.header.ifindex;
        if controller != topology.bridge || !topology.members.contains_key(&(vid, index)) {
            continue;
        }
        let Some(mac) = mac.filter(|m| m.is_unicast() && !m.is_zero()) else { continue };
        // Ambiguous destinations must use the SVI.
        fdb.entry((vid, mac.octets()))
            .and_modify(|old| {
                if *old != index {
                    *old = 0
                }
            })
            .or_insert(index);
    }
    fdb
}

trait VmacKey: FromBytes + IntoBytes + Immutable + Copy + Eq + Hash {
    fn ifindex(&self) -> u32;
}
impl VmacKey for Vmac4Key {
    fn ifindex(&self) -> u32 {
        self.ifindex
    }
}
impl VmacKey for Vmac6Key {
    fn ifindex(&self) -> u32 {
        self.ifindex
    }
}

fn decode<T: FromBytes>(bytes: &[u8]) -> libbpf_rs::Result<T> {
    T::read_from_bytes(bytes).map_err(|_| std::io::Error::other("invalid VMAC map layout").into())
}

fn remove(map: &impl MapCore, key: &[u8]) -> libbpf_rs::Result<()> {
    if let Err(e) = map.delete(key)
        && e.kind() != ErrorKind::NotFound
    {
        return Err(e);
    }
    Ok(())
}

fn valid(topology: &VmacTopology, ifindex: u32, value: &VmacValue) -> bool {
    let Some(&(vid, gateway)) = topology.svis.get(&ifindex) else {
        return value.member_ifindex == 0 || value.member_ifindex == ifindex;
    };
    (value.sourced == LD_MAC_SOURCE_DAD || gateway.octets() == value.dev_mac)
        && (value.member_ifindex == 0
            || topology.members.get(&(vid, value.member_ifindex)) == Some(&(value.tagged != 0)))
}

fn prune<K: VmacKey>(
    map: &impl MapCore,
    previous: &VmacTopology,
    topology: &VmacTopology,
) -> libbpf_rs::Result<()> {
    // A reused SVI index can now refer to a different VID or gateway. Compare
    // both snapshots even for a MAC-only entry with no known member.
    let keys: Vec<_> = map.keys().take(map.max_entries() as usize).collect();
    for key in keys {
        let ifindex = decode::<K>(&key)?.ifindex();
        if previous.svis.get(&ifindex) != topology.svis.get(&ifindex) {
            remove(map, &key)?;
        } else if topology.svis.contains_key(&ifindex)
            && let Some(raw) = map.lookup(&key, MapFlags::ANY)?
            && !valid(topology, ifindex, &decode::<VmacValue>(&raw)?)
        {
            remove(map, &key)?;
        }
    }
    Ok(())
}

fn publish_service<K: VmacKey>(
    map: &impl MapCore,
    key: K,
    mut value: VmacValue,
    state: &State,
) -> libbpf_rs::Result<()> {
    let raw = map.lookup(key.as_bytes(), MapFlags::ANY)?;
    let old = raw.as_deref().map(decode::<VmacValue>).transpose()?;
    state.resolve(key.ifindex(), &mut value, old.as_ref(), now_sec());
    map.update(key.as_bytes(), value.as_bytes(), MapFlags::ANY)
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ArpSyncStats {
    deleted: usize,
    upserted: usize,
}

fn reconcile<K: VmacKey>(
    map: &impl MapCore,
    entries: &[(K, VmacValue)],
    state: &State,
) -> libbpf_rs::Result<ArpSyncStats> {
    let mut pending: HashMap<_, _> = entries.iter().copied().collect();
    let mut stats = ArpSyncStats { upserted: pending.len(), deleted: 0 };
    let now = now_sec();
    for (raw_key, raw_value) in map.lookup_batch(256, MapFlags::ANY, MapFlags::ANY)? {
        let key = decode::<K>(&raw_key)?;
        let old = decode::<VmacValue>(&raw_value)?;
        let mut value = if let Some(new) = pending.remove(&key) {
            new
        } else {
            let lifetime = match old.sourced {
                LD_MAC_SOURCE_DAD => Duration::MAX,
                LD_MAC_SOURCE_TC => TC_LIFETIME,
                LD_MAC_SOURCE_SERVICE => SERVICE_LIFETIME,
                _ => Duration::ZERO,
            };
            if !valid(&state.topology, key.ifindex(), &old)
                || Duration::from_secs(now.wrapping_sub(old.binding_sec) as u64) >= lifetime
            {
                if map.lookup(&raw_key, MapFlags::ANY)?.as_ref() == Some(&raw_value) {
                    remove(map, &raw_key)?;
                    stats.deleted += 1;
                }
                continue;
            }
            old
        };
        state.resolve(key.ifindex(), &mut value, Some(&old), now);
        if value != old && map.lookup(&raw_key, MapFlags::ANY)?.as_ref() == Some(&raw_value) {
            map.update(&raw_key, value.as_bytes(), MapFlags::ANY)?;
        }
    }
    for (key, mut value) in pending {
        state.resolve(key.ifindex(), &mut value, None, now);
        map.update(key.as_bytes(), value.as_bytes(), MapFlags::ANY)?;
    }
    Ok(stats)
}

async fn parse_ipv6_neigh_full_info(
    handle: &rtnetlink::Handle,
) -> Result<Vec<(Vmac6Key, VmacValue)>, std::io::Error> {
    let mut results = Vec::new();
    let mut dev_mac_cache = std::collections::HashMap::new();

    let mut stream = handle.neighbours().get().set_address_family(AddressFamily::Inet6).execute();

    loop {
        let msg = match stream.try_next().await {
            Ok(Some(msg)) => msg,
            Ok(None) => break,
            Err(e) => {
                return Err(std::io::Error::other(format!("netlink error: {e}")));
            }
        };

        if msg.header.family != AddressFamily::Inet6 {
            continue;
        }

        if let Some(entry) = ipv6_neigh_msg_to_entry(&msg, &mut dev_mac_cache) {
            results.push(entry);
        }
    }

    Ok(results)
}

async fn parse_ipv4_neigh_full_info(
    handle: &rtnetlink::Handle,
) -> Result<Vec<(Vmac4Key, VmacValue)>, std::io::Error> {
    let mut results = Vec::new();
    let mut dev_mac_cache = std::collections::HashMap::new();

    let mut stream = handle.neighbours().get().set_address_family(AddressFamily::Inet).execute();

    loop {
        let msg = match stream.try_next().await {
            Ok(Some(msg)) => msg,
            Ok(None) => break,
            Err(e) => {
                return Err(std::io::Error::other(format!("netlink error: {e}")));
            }
        };

        if msg.header.family != AddressFamily::Inet {
            continue;
        }

        if let Some(entry) = ipv4_neigh_msg_to_entry(&msg, &mut dev_mac_cache) {
            results.push(entry);
        }
    }

    Ok(results)
}

fn ipv4_neigh_msg_to_entry(
    msg: &netlink_packet_route::neighbour::NeighbourMessage,
    dev_mac_cache: &mut HashMap<u32, MacAddr>,
) -> Option<(Vmac4Key, VmacValue)> {
    match msg.header.state {
        NeighbourState::Failed
        | NeighbourState::Incomplete
        | NeighbourState::Noarp
        | NeighbourState::None => return None,
        _ => {}
    }

    let mut ipv4_addr = None;
    let mut mac_bytes: Option<Vec<u8>> = None;

    for attr in &msg.attributes {
        match attr {
            NeighbourAttribute::Destination(NeighbourAddress::Inet(ip)) => {
                ipv4_addr = Some(*ip);
            }
            NeighbourAttribute::LinkLayerAddress(bytes)
                if bytes.len() >= 6 && !bytes.iter().all(|&b| b == 0) =>
            {
                mac_bytes = Some(bytes.clone());
            }
            _ => {}
        }
    }

    let ip_addr = match ipv4_addr {
        Some(ip) if !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() => ip,
        _ => return None,
    };

    let neighbor_mac = {
        let bytes = mac_bytes.as_deref()?;
        MacAddr::from_arry(bytes)?
    };

    let ifindex = msg.header.ifindex;

    let device_mac = cached_device_mac(dev_mac_cache, ifindex)?;

    let mut key = Vmac4Key::default();
    let mut value = VmacValue { sourced: LD_MAC_SOURCE_NEIGH, ..Default::default() };

    key.addr = ip_addr.to_bits().to_be();
    key.ifindex = ifindex;
    value.proto = ETH_P_IPV4_BE;
    value.mac = neighbor_mac.octets();
    value.dev_mac = device_mac.octets();

    Some((key, value))
}

fn ipv6_neigh_msg_to_entry(
    msg: &netlink_packet_route::neighbour::NeighbourMessage,
    dev_mac_cache: &mut HashMap<u32, MacAddr>,
) -> Option<(Vmac6Key, VmacValue)> {
    match msg.header.state {
        NeighbourState::Failed
        | NeighbourState::Incomplete
        | NeighbourState::Noarp
        | NeighbourState::None => return None,
        _ => {}
    }

    let mut ipv6_addr = None;
    let mut mac_bytes: Option<Vec<u8>> = None;

    for attr in &msg.attributes {
        match attr {
            NeighbourAttribute::Destination(NeighbourAddress::Inet6(ip)) => {
                ipv6_addr = Some(*ip);
            }
            NeighbourAttribute::LinkLayerAddress(bytes)
                if bytes.len() >= 6 && !bytes.iter().all(|&b| b == 0) =>
            {
                mac_bytes = Some(bytes.clone());
            }
            _ => {}
        }
    }

    let ip_addr = match ipv6_addr {
        Some(ip) if !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() => ip,
        _ => return None,
    };

    let neighbor_mac = {
        let bytes = mac_bytes.as_deref()?;
        MacAddr::from_arry(bytes)?
    };

    let ifindex = msg.header.ifindex;

    let device_mac = cached_device_mac(dev_mac_cache, ifindex)?;

    let mut key = Vmac6Key::default();
    let mut value = VmacValue { sourced: LD_MAC_SOURCE_NEIGH, ..Default::default() };

    key.addr = ip_addr.to_bits().to_be_bytes();
    key.ifindex = ifindex;
    value.proto = ETH_P_IPV6_BE;
    value.mac = neighbor_mac.octets();
    value.dev_mac = device_mac.octets();

    Some((key, value))
}

// Resolve the device once per interface per dump, independently of the
// number of addresses on that interface.
fn cached_device_mac(cache: &mut HashMap<u32, MacAddr>, ifindex: u32) -> Option<MacAddr> {
    if let Some(mac) = cache.get(&ifindex) {
        return Some(*mac);
    }
    let name = nix::net::if_::if_indextoname(ifindex).ok()?.into_string().ok()?;
    let mac = get_device_mac(&name).unwrap_or(MacAddr::zero());
    cache.insert(ifindex, mac);
    Some(mac)
}

fn get_device_mac(dev_name: &str) -> Option<MacAddr> {
    let path = format!("/sys/class/net/{}/address", dev_name);
    let mac_str = fs::read_to_string(path).ok()?;
    MacAddr::from_str(&mac_str)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;

    use libbpf_rs::{MapHandle, MapType, libbpf_sys};

    use super::*;

    fn create_test_ip4_vmac_map() -> MapHandle {
        #[allow(clippy::needless_update)]
        let opts = libbpf_sys::bpf_map_create_opts {
            sz: std::mem::size_of::<libbpf_sys::bpf_map_create_opts>() as libbpf_sys::size_t,
            ..Default::default()
        };

        MapHandle::create(
            MapType::Hash,
            Option::<&str>::None,
            std::mem::size_of::<Vmac4Key>() as u32,
            std::mem::size_of::<VmacValue>() as u32,
            128,
            &opts,
        )
        .expect("create ip_mac test map")
    }

    fn create_test_ip6_vmac_map() -> MapHandle {
        #[allow(clippy::needless_update)]
        let opts = libbpf_sys::bpf_map_create_opts {
            sz: std::mem::size_of::<libbpf_sys::bpf_map_create_opts>() as libbpf_sys::size_t,
            ..Default::default()
        };

        MapHandle::create(
            MapType::Hash,
            Option::<&str>::None,
            std::mem::size_of::<Vmac6Key>() as u32,
            std::mem::size_of::<VmacValue>() as u32,
            128,
            &opts,
        )
        .expect("create ip6_vmac test map")
    }

    #[allow(clippy::field_reassign_with_default)]
    fn make_entry(ip: &str, mac: &str, dev_mac: &str, ifindex: u32) -> (Vmac4Key, VmacValue) {
        let mut key = Vmac4Key::default();
        key.addr = Ipv4Addr::from_str(ip).unwrap().to_bits().to_be();

        let mut value = VmacValue { sourced: LD_MAC_SOURCE_NEIGH, ..Default::default() };
        key.ifindex = ifindex;
        value.mac = MacAddr::from_str(mac).unwrap().octets();
        value.dev_mac = MacAddr::from_str(dev_mac).unwrap().octets();
        value.proto = ETH_P_IPV4_BE;

        (key, value)
    }

    #[allow(clippy::field_reassign_with_default)]
    fn make_entry_v6(ip: &str, mac: &str, dev_mac: &str, ifindex: u32) -> (Vmac6Key, VmacValue) {
        let mut key = Vmac6Key::default();
        key.addr = std::net::Ipv6Addr::from_str(ip).unwrap().to_bits().to_be_bytes();

        let mut value = VmacValue { sourced: LD_MAC_SOURCE_NEIGH, ..Default::default() };
        key.ifindex = ifindex;
        value.mac = MacAddr::from_str(mac).unwrap().octets();
        value.dev_mac = MacAddr::from_str(dev_mac).unwrap().octets();
        value.proto = ETH_P_IPV6_BE;

        (key, value)
    }

    #[allow(clippy::field_reassign_with_default)]
    fn make_dad_entry_v6(
        ip: &str,
        mac: &str,
        dev_mac: &str,
        ifindex: u32,
    ) -> (Vmac6Key, VmacValue) {
        let mut entry = make_entry_v6(ip, mac, dev_mac, ifindex);
        entry.1.sourced = LD_MAC_SOURCE_DAD;
        entry
    }

    fn insert_entry<T>(map: &T, entry: &(Vmac4Key, VmacValue))
    where
        T: MapCore,
    {
        map.update(entry.0.as_bytes(), entry.1.as_bytes(), MapFlags::ANY)
            .expect("insert ip4_vmac entry");
    }

    fn insert_entry_v6<T>(map: &T, entry: &(Vmac6Key, VmacValue))
    where
        T: MapCore,
    {
        map.update(entry.0.as_bytes(), entry.1.as_bytes(), MapFlags::ANY)
            .expect("insert ip6_vmac entry");
    }

    #[allow(clippy::field_reassign_with_default)]
    fn lookup_entry<T>(map: &T, ip: &str, ifindex: u32) -> Option<VmacValue>
    where
        T: MapCore,
    {
        let mut key = Vmac4Key::default();
        key.ifindex = ifindex;
        key.addr = Ipv4Addr::from_str(ip).unwrap().to_bits().to_be();

        map.lookup(key.as_bytes(), MapFlags::ANY)
            .expect("lookup ip4_vmac entry")
            .map(|value| VmacValue::read_from_bytes(&value).expect("decode ip4_vmac entry"))
    }

    #[allow(clippy::field_reassign_with_default)]
    fn lookup_entry_v6<T>(map: &T, ip: &str, ifindex: u32) -> Option<VmacValue>
    where
        T: MapCore,
    {
        let mut key = Vmac6Key::default();
        key.ifindex = ifindex;
        key.addr = std::net::Ipv6Addr::from_str(ip).unwrap().to_bits().to_be_bytes();

        map.lookup(key.as_bytes(), MapFlags::ANY)
            .expect("lookup ip6_vmac entry")
            .map(|value| VmacValue::read_from_bytes(&value).expect("decode ip6_vmac entry"))
    }

    fn table() -> VmacTable {
        VmacTable {
            v4: create_test_ip4_vmac_map(),
            v6: create_test_ip6_vmac_map(),
            state: Mutex::default(),
            changed: Notify::new(),
        }
    }

    #[test]
    fn services_learn_scoped_addresses_without_erasing_ports() {
        let table = table();
        let gw = MacAddr(2, 0, 0, 0, 0, 1);
        let client = MacAddr(2, 0, 0, 0, 0, 2);
        let other = MacAddr(2, 0, 0, 0, 0, 3);
        let mut topology = VmacTopology {
            bridge: 1,
            svis: BTreeMap::from([(9, (10, gw)), (11, (20, gw))]),
            members: BTreeMap::from([((10, 13), true), ((20, 13), false)]),
        };
        table.set_topology(topology.clone()).unwrap();
        let ip = Ipv4Addr::new(10, 0, 0, 8);
        let key = Vmac4Key { addr: ip.to_bits().to_be(), ifindex: 9 };
        let read = || {
            table
                .v4
                .lookup(key.as_bytes(), MapFlags::ANY)
                .unwrap()
                .map(|b| decode::<VmacValue>(&b).unwrap())
        };
        table.learn(9, ip.into(), client, gw).unwrap();
        let mut learned = read().unwrap();
        assert_eq!(
            (learned.mac, learned.dev_mac, key.ifindex, learned.proto),
            (client.octets(), gw.octets(), 9, ETH_P_IPV4_BE)
        );
        assert_eq!(learned.member_ifindex, 0);
        learned.member_ifindex = 13;
        learned.tagged = 1;
        learned.sourced = LD_MAC_SOURCE_TC;
        learned.member_sec = now_sec();
        table.v4.update(key.as_bytes(), learned.as_bytes(), MapFlags::ANY).unwrap();
        table.learn(9, ip.into(), client, gw).unwrap();
        let renewed = read().unwrap();
        assert_eq!(
            (renewed.sourced, renewed.member_ifindex, renewed.tagged),
            (LD_MAC_SOURCE_SERVICE, 13, 1)
        );
        assert_eq!(renewed.member_sec, learned.member_sec);
        {
            let mut state = table.state.lock().unwrap();
            state.fdb.insert((10, client.octets()), 13);
            reconcile::<Vmac4Key>(&table.v4, &[], &state).unwrap();
            assert_eq!(read().unwrap().member_sec, 0);
            state.fdb.clear();
            reconcile::<Vmac4Key>(&table.v4, &[], &state).unwrap();
            assert_eq!(read().unwrap().member_ifindex, 0);
        }
        table.v4.update(key.as_bytes(), learned.as_bytes(), MapFlags::ANY).unwrap();
        topology.members.insert((10, 13), false);
        table.set_topology(topology).unwrap();
        assert_eq!(read(), None);
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        table.learn(9, ll.into(), client, gw).unwrap();
        table.learn(11, ll.into(), other, gw).unwrap();
        for (ifindex, mac) in [(9, client), (11, other)] {
            let key = Vmac6Key { addr: ll.octets(), ifindex };
            let value = decode::<VmacValue>(
                &table.v6.lookup(key.as_bytes(), MapFlags::ANY).unwrap().unwrap(),
            )
            .unwrap();
            assert_eq!(
                (value.mac, value.dev_mac, value.proto),
                (mac.octets(), gw.octets(), ETH_P_IPV6_BE)
            );
        }
        assert!(lookup_entry_v6(&table.v6, "fe80::1", 10).is_none());
        table.set_topology(VmacTopology::default()).unwrap();
        assert_eq!(table.v6.keys().count(), 0);
    }

    #[test]
    fn reused_svi_index_invalidates_only_the_retired_lan() {
        let table = table();
        let gw = MacAddr(2, 0, 0, 0, 0, 1);
        let ip = Ipv4Addr::new(10, 0, 0, 8);
        let client = MacAddr(2, 0, 0, 0, 0, 2);
        // Exercise all 32 bits of the interface key.
        let replacement = 7 + (1 << 16);
        let mut topology = VmacTopology {
            svis: BTreeMap::from([(7, (10, gw)), (replacement, (20, gw))]),
            ..Default::default()
        };
        table.set_topology(topology.clone()).unwrap();
        table.learn(7, ip.into(), client, gw).unwrap();
        table.learn(replacement, ip.into(), client, gw).unwrap();
        assert_eq!(table.v4.keys().count(), 2);
        topology.svis.insert(replacement, (30, gw));
        table.set_topology(topology).unwrap();
        assert!(lookup_entry(&table.v4, "10.0.0.8", replacement).is_none());
        assert_eq!(lookup_entry(&table.v4, "10.0.0.8", 7).unwrap().mac, client.octets());
    }

    #[test]
    fn reconcile_updates_existing_ip4_vmac_entry() {
        let map = create_test_ip4_vmac_map();
        let original = make_entry("10.0.0.8", "02:11:22:33:44:55", "02:aa:bb:cc:dd:ee", 7);
        insert_entry(&map, &original);

        let updated = make_entry("10.0.0.8", "02:66:77:88:99:aa", "02:aa:bb:cc:dd:ee", 7);
        let stats = reconcile::<Vmac4Key>(&map, &[updated], &State::default())
            .expect("reconcile ip4_vmac map");

        assert_eq!(stats.deleted, 0);
        assert_eq!(stats.upserted, 1);
        let stored = lookup_entry(&map, "10.0.0.8", 7).expect("entry missing after update");
        assert_eq!(stored.member_ifindex, 7);
        assert_eq!(stored.mac, updated.1.mac);
    }

    #[test]
    fn reconcile_deletes_stale_ip_mac_entries() {
        let map = create_test_ip4_vmac_map();
        let keep = make_entry("10.0.0.8", "02:11:22:33:44:55", "02:aa:bb:cc:dd:ee", 7);
        let stale = make_entry("10.0.0.9", "02:66:77:88:99:aa", "02:aa:bb:cc:dd:ef", 8);
        insert_entry(&map, &keep);
        insert_entry(&map, &stale);

        let stats = reconcile::<Vmac4Key>(&map, &[keep], &State::default())
            .expect("reconcile ip4_vmac map");

        assert_eq!(stats.deleted, 1);
        assert_eq!(lookup_entry(&map, "10.0.0.8", 7).unwrap().mac, keep.1.mac);
        assert!(lookup_entry(&map, "10.0.0.9", 8).is_none());
    }

    #[test]
    fn reconcile_clears_map_when_arp_snapshot_is_empty() {
        let map = create_test_ip4_vmac_map();
        let first = make_entry("10.0.0.8", "02:11:22:33:44:55", "02:aa:bb:cc:dd:ee", 7);
        let second = make_entry("10.0.0.9", "02:66:77:88:99:aa", "02:aa:bb:cc:dd:ef", 8);
        insert_entry(&map, &first);
        insert_entry(&map, &second);

        let stats =
            reconcile::<Vmac4Key>(&map, &[], &State::default()).expect("reconcile ip4_vmac map");

        assert_eq!(stats.deleted, 2);
        assert_eq!(stats.upserted, 0);
        assert_eq!(map.keys().count(), 0);
    }

    #[test]
    fn reconcile_v6_updates_existing_entry() {
        let map = create_test_ip6_vmac_map();
        let original = make_entry_v6("2001:db8::8", "02:11:22:33:44:55", "02:aa:bb:cc:dd:ee", 7);
        insert_entry_v6(&map, &original);

        let updated = make_entry_v6("2001:db8::8", "02:66:77:88:99:aa", "02:aa:bb:cc:dd:ee", 7);
        let stats = reconcile::<Vmac6Key>(&map, &[updated], &State::default())
            .expect("reconcile ip6_vmac map");

        assert_eq!(stats.deleted, 0);
        assert_eq!(stats.upserted, 1);
        let stored = lookup_entry_v6(&map, "2001:db8::8", 7).expect("entry missing after update");
        assert_eq!(stored.member_ifindex, 7);
        assert_eq!(stored.mac, updated.1.mac);
    }

    #[test]
    fn reconcile_v6_deletes_stale_entries() {
        let map = create_test_ip6_vmac_map();
        let keep = make_entry_v6("2001:db8::8", "02:11:22:33:44:55", "02:aa:bb:cc:dd:ee", 7);
        let stale = make_entry_v6("2001:db8::9", "02:66:77:88:99:aa", "02:aa:bb:cc:dd:ef", 8);
        insert_entry_v6(&map, &keep);
        insert_entry_v6(&map, &stale);

        let stats = reconcile::<Vmac6Key>(&map, &[keep], &State::default())
            .expect("reconcile ip6_vmac map");

        assert_eq!(stats.deleted, 1);
        assert_eq!(lookup_entry_v6(&map, "2001:db8::8", 7).unwrap().mac, keep.1.mac);
        assert!(lookup_entry_v6(&map, "2001:db8::9", 8).is_none());
    }

    #[test]
    fn reconcile_v6_clears_map_when_snapshot_is_empty() {
        let map = create_test_ip6_vmac_map();
        let first = make_entry_v6("2001:db8::8", "02:11:22:33:44:55", "02:aa:bb:cc:dd:ee", 7);
        let second = make_entry_v6("2001:db8::9", "02:66:77:88:99:aa", "02:aa:bb:cc:dd:ef", 8);
        insert_entry_v6(&map, &first);
        insert_entry_v6(&map, &second);

        let stats =
            reconcile::<Vmac6Key>(&map, &[], &State::default()).expect("reconcile ip6_vmac map");

        assert_eq!(stats.deleted, 2);
        assert_eq!(stats.upserted, 0);
        assert_eq!(map.keys().count(), 0);
    }

    #[test]
    fn reconcile_v6_keeps_dad_sourced_entry() {
        let map = create_test_ip6_vmac_map();
        let dad = make_dad_entry_v6("2001:db8::8", "02:11:22:33:44:55", "02:aa:bb:cc:dd:ee", 7);
        insert_entry_v6(&map, &dad);

        let stats =
            reconcile::<Vmac6Key>(&map, &[], &State::default()).expect("reconcile ip6_vmac map");

        assert_eq!(stats.deleted, 0);
        let stored =
            lookup_entry_v6(&map, "2001:db8::8", 7).expect("DAD entry must survive reconcile");
        assert_eq!(stored.mac, dad.1.mac);
        assert_eq!(stored.sourced, LD_MAC_SOURCE_DAD);
    }

    #[test]
    fn reconcile_v6_clears_dad_flag_when_kernel_binding_exists() {
        let map = create_test_ip6_vmac_map();
        let dad = make_dad_entry_v6("2001:db8::8", "02:11:22:33:44:55", "02:aa:bb:cc:dd:ee", 7);
        insert_entry_v6(&map, &dad);

        let neigh = make_entry_v6("2001:db8::8", "02:66:77:88:99:aa", "02:aa:bb:cc:dd:ef", 7);
        let stats = reconcile::<Vmac6Key>(&map, &[neigh], &State::default())
            .expect("reconcile ip6_vmac map");

        assert_eq!(stats.deleted, 0);
        assert_eq!(stats.upserted, 1);
        let stored = lookup_entry_v6(&map, "2001:db8::8", 7).expect("entry missing after update");
        assert_eq!(stored.mac, neigh.1.mac);
        assert_eq!(stored.sourced, LD_MAC_SOURCE_NEIGH);
    }

    #[test]
    fn reconcile_v6_deletes_neigh_sourced_stale_entries() {
        let map = create_test_ip6_vmac_map();
        let keep = make_entry_v6("2001:db8::8", "02:11:22:33:44:55", "02:aa:bb:cc:dd:ee", 7);
        let stale = make_entry_v6("2001:db8::9", "02:66:77:88:99:aa", "02:aa:bb:cc:dd:ef", 8);
        insert_entry_v6(&map, &keep);
        insert_entry_v6(&map, &stale);

        let stats = reconcile::<Vmac6Key>(&map, &[keep], &State::default())
            .expect("reconcile ip6_vmac map");

        assert_eq!(stats.deleted, 1);
        assert_eq!(stats.upserted, 1);
        assert!(lookup_entry_v6(&map, "2001:db8::9", 8).is_none());
    }

    #[test]
    fn reconcile_v6_mixed_sources_only_deletes_neigh_sourced() {
        let map = create_test_ip6_vmac_map();
        let dad = make_dad_entry_v6("2001:db8::8", "02:11:22:33:44:55", "02:aa:bb:cc:dd:ee", 7);
        let stale = make_entry_v6("2001:db8::9", "02:66:77:88:99:aa", "02:aa:bb:cc:dd:ef", 8);
        insert_entry_v6(&map, &dad);
        insert_entry_v6(&map, &stale);

        let stats =
            reconcile::<Vmac6Key>(&map, &[], &State::default()).expect("reconcile ip6_vmac map");

        assert_eq!(stats.deleted, 1);
        assert!(lookup_entry_v6(&map, "2001:db8::8", 7).is_some());
        assert!(lookup_entry_v6(&map, "2001:db8::9", 8).is_none());
    }

    #[test]
    fn ipv4_neigh_msg_to_entry_extracts_fields() {
        use netlink_packet_route::neighbour::{NeighbourHeader, NeighbourMessage};

        let mut msg = NeighbourMessage::default();
        msg.header = NeighbourHeader {
            family: AddressFamily::Inet,
            ifindex: 1,
            state: NeighbourState::Reachable,
            ..Default::default()
        };
        msg.attributes = vec![
            NeighbourAttribute::Destination(NeighbourAddress::Inet(Ipv4Addr::new(10, 0, 0, 1))),
            NeighbourAttribute::LinkLayerAddress(vec![0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
        ];

        let mut cache = std::collections::HashMap::new();
        let dev_mac = MacAddr::from_str("02:aa:bb:cc:dd:ee").unwrap();
        cache.insert(1, dev_mac);

        let (key, value) = ipv4_neigh_msg_to_entry(&msg, &mut cache)
            .expect("valid reachable neighbour should produce an entry");

        assert_eq!(key.ifindex, 1);
        assert_eq!(value.mac, MacAddr::from_str("02:11:22:33:44:55").unwrap().octets());
        assert_eq!(value.dev_mac, dev_mac.octets());
        assert_eq!(value.proto, ETH_P_IPV4_BE);
        assert_eq!(key.addr, Ipv4Addr::new(10, 0, 0, 1).to_bits().to_be());
    }

    #[test]
    fn ipv4_neigh_msg_filters_invalid_states() {
        use netlink_packet_route::neighbour::{NeighbourHeader, NeighbourMessage};

        let mut cache = std::collections::HashMap::new();

        let make_msg = |state| {
            let mut m = NeighbourMessage::default();
            m.header = NeighbourHeader {
                family: AddressFamily::Inet,
                ifindex: 0,
                state,
                ..Default::default()
            };
            m.attributes = vec![
                NeighbourAttribute::Destination(NeighbourAddress::Inet(Ipv4Addr::new(10, 0, 0, 1))),
                NeighbourAttribute::LinkLayerAddress(vec![0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
            ];
            m
        };

        for state in [
            NeighbourState::Failed,
            NeighbourState::Incomplete,
            NeighbourState::Noarp,
            NeighbourState::None,
        ] {
            assert!(
                ipv4_neigh_msg_to_entry(&make_msg(state), &mut cache).is_none(),
                "state {:?} should be filtered out",
                state
            );
        }
    }

    #[test]
    fn ipv4_neigh_msg_filters_unspecified_loopback_multicast() {
        use netlink_packet_route::neighbour::{NeighbourHeader, NeighbourMessage};

        let mut cache = std::collections::HashMap::new();

        let make_msg = |ip| {
            let mut m = NeighbourMessage::default();
            m.header = NeighbourHeader {
                family: AddressFamily::Inet,
                ifindex: 0,
                state: NeighbourState::Reachable,
                ..Default::default()
            };
            m.attributes = vec![
                NeighbourAttribute::Destination(NeighbourAddress::Inet(ip)),
                NeighbourAttribute::LinkLayerAddress(vec![0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
            ];
            m
        };

        assert!(ipv4_neigh_msg_to_entry(&make_msg(Ipv4Addr::UNSPECIFIED), &mut cache).is_none());
        assert!(
            ipv4_neigh_msg_to_entry(&make_msg(Ipv4Addr::new(127, 0, 0, 1)), &mut cache).is_none()
        );
        assert!(
            ipv4_neigh_msg_to_entry(&make_msg(Ipv4Addr::new(224, 0, 0, 1)), &mut cache).is_none()
        );
    }

    #[test]
    fn ipv6_neigh_msg_to_entry_extracts_fields() {
        use netlink_packet_route::neighbour::{NeighbourHeader, NeighbourMessage};

        let mut msg = NeighbourMessage::default();
        msg.header = NeighbourHeader {
            family: AddressFamily::Inet6,
            ifindex: 1,
            state: NeighbourState::Reachable,
            ..Default::default()
        };
        msg.attributes = vec![
            NeighbourAttribute::Destination(NeighbourAddress::Inet6(
                Ipv6Addr::from_str("2001:db8::1").unwrap(),
            )),
            NeighbourAttribute::LinkLayerAddress(vec![0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
        ];

        let mut cache = std::collections::HashMap::new();
        let dev_mac = MacAddr::from_str("02:aa:bb:cc:dd:ee").unwrap();
        cache.insert(1, dev_mac);

        let (key, value) = ipv6_neigh_msg_to_entry(&msg, &mut cache)
            .expect("valid reachable neighbour should produce an entry");

        assert_eq!(key.ifindex, 1);
        assert_eq!(value.mac, MacAddr::from_str("02:11:22:33:44:55").unwrap().octets());
        assert_eq!(value.dev_mac, dev_mac.octets());
        assert_eq!(value.proto, ETH_P_IPV6_BE);
        assert_eq!(key.addr, Ipv6Addr::from_str("2001:db8::1").unwrap().to_bits().to_be_bytes());
    }

    #[test]
    fn ipv6_neigh_msg_to_entry_filters_invalid_states() {
        use netlink_packet_route::neighbour::{NeighbourHeader, NeighbourMessage};

        let mut cache = std::collections::HashMap::new();

        let make_msg = |state| {
            let mut m = NeighbourMessage::default();
            m.header = NeighbourHeader {
                family: AddressFamily::Inet6,
                ifindex: 0,
                state,
                ..Default::default()
            };
            m.attributes = vec![
                NeighbourAttribute::Destination(NeighbourAddress::Inet6(
                    Ipv6Addr::from_str("2001:db8::1").unwrap(),
                )),
                NeighbourAttribute::LinkLayerAddress(vec![0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
            ];
            m
        };

        for state in [
            NeighbourState::Failed,
            NeighbourState::Incomplete,
            NeighbourState::Noarp,
            NeighbourState::None,
        ] {
            assert!(
                ipv6_neigh_msg_to_entry(&make_msg(state), &mut cache).is_none(),
                "state {:?} should be filtered out",
                state
            );
        }
    }

    #[test]
    fn ipv6_neigh_msg_to_entry_filters_unspecified() {
        use netlink_packet_route::neighbour::{NeighbourHeader, NeighbourMessage};

        let mut cache = std::collections::HashMap::new();

        let mut m = NeighbourMessage::default();
        m.header = NeighbourHeader {
            family: AddressFamily::Inet6,
            ifindex: 0,
            state: NeighbourState::Reachable,
            ..Default::default()
        };
        m.attributes = vec![
            NeighbourAttribute::Destination(NeighbourAddress::Inet6(Ipv6Addr::UNSPECIFIED)),
            NeighbourAttribute::LinkLayerAddress(vec![0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
        ];

        assert!(ipv6_neigh_msg_to_entry(&m, &mut cache).is_none());
    }

    #[test]
    fn ipv6_neigh_msg_filters_loopback_multicast() {
        use netlink_packet_route::neighbour::{NeighbourHeader, NeighbourMessage};

        let mut cache = std::collections::HashMap::new();

        let make_msg = |ip| {
            let mut m = NeighbourMessage::default();
            m.header = NeighbourHeader {
                family: AddressFamily::Inet6,
                ifindex: 0,
                state: NeighbourState::Reachable,
                ..Default::default()
            };
            m.attributes = vec![
                NeighbourAttribute::Destination(NeighbourAddress::Inet6(ip)),
                NeighbourAttribute::LinkLayerAddress(vec![0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
            ];
            m
        };

        assert!(
            ipv6_neigh_msg_to_entry(&make_msg(Ipv6Addr::from_str("::1").unwrap()), &mut cache,)
                .is_none()
        );
        assert!(
            ipv6_neigh_msg_to_entry(&make_msg(Ipv6Addr::from_str("ff02::1").unwrap()), &mut cache,)
                .is_none()
        );
    }

    #[test]
    fn get_device_mac_returns_some_for_existing_interface() {
        let mac = get_device_mac("lo");
        assert!(mac.is_some(), "should return MAC for loopback interface");
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires root, a private network namespace and iproute2"]
    async fn netlink_joins_scoped_neighbours_and_moves_fdb_exits() {
        use nix::net::if_::if_nametoindex;
        use std::process::Command;
        nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET).unwrap();
        let run = |cmd: &str| {
            let mut args = cmd.split_whitespace();
            let out = Command::new(args.next().unwrap()).args(args).output().unwrap();
            assert!(out.status.success(), "{cmd}: {}", String::from_utf8_lossy(&out.stderr));
        };
        for cmd in [
            "ip link add ld_sw address 02:00:00:00:00:01 type bridge vlan_filtering 1 vlan_default_pvid 0",
            "ip link set ld_sw up",
            "ip link add wan0 type dummy",
            "ip link add wan1 type dummy",
            "ip link set wan0 up",
            "ip link set wan1 up",
            "ip neigh replace 10.0.0.9 lladdr 02:00:00:00:00:0a nud permanent dev wan0",
            "ip neigh replace 10.0.0.9 lladdr 02:00:00:00:00:0b nud permanent dev wan1",
            "ip -6 neigh replace fe80::9 lladdr 02:00:00:00:00:0a nud permanent dev wan0",
            "ip -6 neigh replace fe80::9 lladdr 02:00:00:00:00:0b nud permanent dev wan1",
            "ip link add p0 type dummy",
            "ip link add p1 type dummy",
            "ip link set p0 master ld_sw up",
            "ip link set p1 master ld_sw up",
            "bridge vlan add dev p0 vid 10 pvid untagged",
            "bridge vlan add dev p1 vid 10",
            "bridge vlan add dev p1 vid 20",
            "bridge vlan add dev ld_sw vid 10 self",
            "bridge vlan add dev ld_sw vid 20 self",
            "ip link add link ld_sw name ld_sw.10 type vlan id 10",
            "ip link add link ld_sw name ld_sw.20 type vlan id 20",
            "ip link set ld_sw.10 up",
            "ip link set ld_sw.20 up",
            "ip neigh replace 10.0.0.9 lladdr 02:00:00:00:00:09 nud permanent dev ld_sw.10",
            "ip -6 neigh replace fe80::9 lladdr 02:00:00:00:00:09 nud permanent dev ld_sw.10",
            "ip -6 neigh replace fe80::9 lladdr 02:00:00:00:00:09 nud permanent dev ld_sw.20",
            "bridge fdb replace 02:00:00:00:00:09 dev p0 master static vlan 10",
            "bridge fdb replace 02:00:00:00:00:09 dev p1 master static vlan 20",
        ] {
            run(cmd);
        }
        let index = |name: &str| if_nametoindex(name).unwrap();
        let p0 = index("p0");
        let p1 = index("p1");
        let table = table();
        let gw = MacAddr(2, 0, 0, 0, 0, 1);
        table
            .set_topology(VmacTopology {
                bridge: index("ld_sw"),
                svis: BTreeMap::from([
                    (index("ld_sw.10"), (10, gw)),
                    (index("ld_sw.20"), (20, gw)),
                ]),
                members: BTreeMap::from([((10, p0), false), ((10, p1), true), ((20, p1), true)]),
            })
            .unwrap();
        let v4 = Vmac4Key {
            addr: u32::from_ne_bytes([10, 0, 0, 9]),
            ifindex: index("ld_sw.10"),
        };
        let v6 = |ifindex| Vmac6Key {
            addr: "fe80::9".parse::<Ipv6Addr>().unwrap().octets(),
            ifindex,
        };
        let exit = |map: &MapHandle, key: &[u8]| {
            map.lookup(key, MapFlags::ANY).unwrap().map(|data| {
                let v = decode::<VmacValue>(&data).unwrap();
                (v.member_ifindex, v.tagged)
            })
        };
        let cancel = CancellationToken::new();
        let table = &table;
        let observe = async {
            let wait = |member, tag| async move {
                tokio::time::timeout(Duration::from_secs(3), async {
                    loop {
                        if exit(&table.v4, v4.as_bytes()) == Some((member, tag))
                            && exit(&table.v6, v6(index("ld_sw.10")).as_bytes())
                                == Some((member, tag))
                            && exit(&table.v6, v6(index("ld_sw.20")).as_bytes()) == Some((p1, 1))
                        {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                })
                .await
                .unwrap();
            };
            wait(p0, 0).await;
            // The WANs and the managed LAN share the IPs but use different MACs.
            for (name, last) in [("wan0", 10), ("wan1", 11)] {
                let device = index(name);
                for value in [
                    lookup_entry(&table.v4, "10.0.0.9", device).unwrap(),
                    lookup_entry_v6(&table.v6, "fe80::9", device).unwrap(),
                ] {
                    assert_eq!(value.mac, [2, 0, 0, 0, 0, last]);
                    assert_eq!((value.member_ifindex, value.tagged), (device, 0));
                }
            }
            run("ip neigh del 10.0.0.9 dev wan0");
            run("bridge fdb replace 02:00:00:00:00:09 dev p1 master static vlan 10");
            wait(p1, 1).await;
            run("bridge fdb del 02:00:00:00:00:09 dev p1 master vlan 10");
            wait(0, 0).await;
            assert!(lookup_entry(&table.v4, "10.0.0.9", index("wan0")).is_none());
            assert_eq!(lookup_entry(&table.v4, "10.0.0.9", index("wan1")).unwrap().mac[5], 11);
            assert!(lookup_entry_v6(&table.v6, "fe80::9", p1).is_none());
            cancel.cancel();
        };
        let (result, ()) = tokio::join!(table.run(cancel.clone()), observe);
        result.unwrap();
    }
}
