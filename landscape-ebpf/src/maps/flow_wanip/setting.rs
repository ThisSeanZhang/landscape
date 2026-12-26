use std::os::fd::{AsFd, AsRawFd};
use std::sync::Mutex;

use landscape_common::domain::flow::{
    dataplane::DstMarkUpdate,
    ip_mark::{IpMarkInfo, PortMarkInfo},
};
use libbpf_rs::{ErrorExt, MapCore, MapFlags, MapHandle};
use zerocopy::IntoBytes;

use crate::{
    bpf_error::LdEbpfResult,
    maps::{
        FlowIpTrieKeyV4, FlowIpTrieKeyV6, FlowIpTrieValueV4, FlowIpTrieValueV6, LandscapeMapPath,
        flow_wanip::types::{FLOW_L4_MAX_RULES_PER_FLOW, FlowL4RuleEntry, FlowL4RuleSet},
    },
};

use super::init::{EACH_FLOW_IP_TRIE_V4, EACH_FLOW_IP_TRIE_V6};

// MapCore is sealed. Keep the fallible batch operation mockable without a BPF fd.
trait IpTrie {
    fn write_batch(&self, keys: &[u8], values: &[u8], count: u32) -> libbpf_rs::Result<()>;
}

impl IpTrie for MapHandle {
    fn write_batch(&self, keys: &[u8], values: &[u8], count: u32) -> libbpf_rs::Result<()> {
        self.update_batch(keys, values, count, MapFlags::ANY, MapFlags::ANY)
    }
}

fn add_mark_ip_rules_v4(
    map: &impl IpTrie,
    ips: &[IpMarkInfo],
    capacity: usize,
) -> libbpf_rs::Result<()> {
    if capacity == 0 {
        return Ok(());
    }

    let mut keys = Vec::with_capacity(capacity);
    let mut values = Vec::with_capacity(capacity);
    for IpMarkInfo { mark, cidr, priority, qos } in ips {
        let std::net::IpAddr::V4(addr) = cidr.ip else { continue };
        keys.push(FlowIpTrieKeyV4 {
            addr: addr.to_bits().to_be(),
            prefixlen: cidr.prefix,
        });
        values.push(FlowIpTrieValueV4 {
            mark: (*mark).into(),
            priority: *priority,
            qos: *qos,
            ..Default::default()
        });
    }
    if !keys.is_empty() {
        map.write_batch(keys.as_bytes(), values.as_bytes(), keys.len() as u32)?;
    }
    Ok(())
}

fn add_mark_ip_rules_v6(
    map: &impl IpTrie,
    ips: &[IpMarkInfo],
    capacity: usize,
) -> libbpf_rs::Result<()> {
    if capacity == 0 {
        return Ok(());
    }

    let mut keys = Vec::with_capacity(capacity);
    let mut values = Vec::with_capacity(capacity);
    for IpMarkInfo { mark, cidr, priority, qos } in ips {
        let std::net::IpAddr::V6(addr) = cidr.ip else { continue };
        keys.push(FlowIpTrieKeyV6 { addr: addr.octets(), prefixlen: cidr.prefix });
        values.push(FlowIpTrieValueV6 {
            mark: (*mark).into(),
            priority: *priority,
            qos: *qos,
            ..Default::default()
        });
    }
    if !keys.is_empty() {
        map.write_batch(keys.as_bytes(), values.as_bytes(), keys.len() as u32)?;
    }
    Ok(())
}

fn populate_and_publish(
    v4: &impl IpTrie,
    v6: &impl IpTrie,
    ips: &[IpMarkInfo],
    update: Option<&DstMarkUpdate>,
    publish: impl FnOnce() -> LdEbpfResult<()>,
) -> LdEbpfResult<bool> {
    let n4 = ips.iter().filter(|rule| rule.cidr.ip.is_ipv4()).count();
    let n6 = ips.len() - n4;
    add_mark_ip_rules_v4(v4, ips, n4).with_context(|| format!("populate {n4} IPv4 prefixes"))?;
    add_mark_ip_rules_v6(v6, ips, n6).with_context(|| format!("populate {n6} IPv6 prefixes"))?;
    // Check after building both tries. A new edit or deletion can supersede
    // this build even while it is waiting for another publisher.
    static PUBLISH_LOCK: Mutex<()> = Mutex::new(());
    let _guard = PUBLISH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    match update {
        Some(update) => update.publish_if_current(publish),
        None => publish().map(|()| true),
    }
}

fn publish_trie(outer: &impl MapCore, flow_id: u32, inner: &MapHandle) -> libbpf_rs::Result<()> {
    outer.update(flow_id.as_bytes(), inner.as_fd().as_raw_fd().as_bytes(), MapFlags::ANY)
}

fn current_trie(outer: &MapHandle, flow_id: u32) -> libbpf_rs::Result<Option<MapHandle>> {
    let mut id = 0u32;
    if outer.lookup_into(flow_id.as_bytes(), id.as_mut_bytes(), MapFlags::ANY)? {
        Ok(Some(MapHandle::from_map_id(id)?))
    } else {
        Ok(None)
    }
}

fn restore_trie(outer: &MapHandle, flow_id: u32, previous: Option<MapHandle>) {
    let result = match previous {
        Some(old) => publish_trie(outer, flow_id, &old),
        None => outer.delete(flow_id.as_bytes()),
    };
    if let Err(error) = result {
        tracing::error!(flow_id, map = ?outer.name(), %error, "failed to roll back destination rules");
    }
}

pub fn add_wan_ip_mark(paths: &LandscapeMapPath, flow_id: u32, ips: Vec<IpMarkInfo>) {
    if let Err(e) = try_set_dst_marks(paths, flow_id, &ips, None) {
        tracing::error!(flow_id, "update destination IP rules failed: {e:?}");
    }
}

/// Passing no port rules here (None) preserves L4 state for IP-only callers.
/// An explicit empty slice clears the rules after both IP families succeed.
pub(crate) fn try_set_dst_marks(
    paths: &LandscapeMapPath,
    flow_id: u32,
    ips: &[IpMarkInfo],
    ports: Option<&[PortMarkInfo]>,
) -> LdEbpfResult<()> {
    try_set_dst_marks_if_current(paths, flow_id, ips, ports, None).map(|_| ())
}

pub(crate) fn try_set_dst_marks_if_current(
    paths: &LandscapeMapPath,
    flow_id: u32,
    ips: &[IpMarkInfo],
    ports: Option<&[PortMarkInfo]>,
    update: Option<&DstMarkUpdate>,
) -> LdEbpfResult<bool> {
    let outer4 = MapHandle::from_pinned_path(&paths.flow4_ip_map)?;
    let outer6 = MapHandle::from_pinned_path(&paths.flow6_ip_map)?;
    let v4 = EACH_FLOW_IP_TRIE_V4.create(&format!("flow4_ip_{flow_id}"))?;
    let v6 = EACH_FLOW_IP_TRIE_V6.create(&format!("flow_ip_{flow_id}"))?;
    populate_and_publish(&v4, &v6, ips, update, || {
        // Keep old fds alive until the last write succeeds or is rolled back.
        let previous4 = current_trie(&outer4, flow_id)?;
        let previous6 = if ports.is_some() { current_trie(&outer6, flow_id)? } else { None };
        publish_trie(&outer4, flow_id, &v4).context("publish flow4_ip_map")?;
        if let Err(error) = publish_trie(&outer6, flow_id, &v6) {
            restore_trie(&outer4, flow_id, previous4);
            return Err(error.context("publish flow6_ip_map").into());
        }
        if let Some(ports) = ports
            && let Err(error) = set_dst_port_marks_inner(paths, flow_id, ports)
        {
            restore_trie(&outer6, flow_id, previous6);
            restore_trie(&outer4, flow_id, previous4);
            return Err(error);
        }
        Ok(())
    })
}

#[cfg(all(test, any(feature = "test-route", feature = "test-chain", feature = "bench")))]
pub(crate) fn create_inner_flow_match_map_v4(
    outer: &impl MapCore,
    flow_id: u32,
    ips: &[IpMarkInfo],
) -> libbpf_rs::Result<()> {
    let map = EACH_FLOW_IP_TRIE_V4.create(&format!("flow4_ip_{flow_id}"))?;
    add_mark_ip_rules_v4(&map, ips, ips.len())?;
    publish_trie(outer, flow_id, &map)
}

#[cfg(all(test, any(feature = "test-route", feature = "test-chain", feature = "bench")))]
pub(crate) fn create_inner_flow_match_map_v6(
    outer: &impl MapCore,
    flow_id: u32,
    ips: &[IpMarkInfo],
) -> libbpf_rs::Result<()> {
    let map = EACH_FLOW_IP_TRIE_V6.create(&format!("flow_ip_{flow_id}"))?;
    add_mark_ip_rules_v6(&map, ips, ips.len())?;
    publish_trie(outer, flow_id, &map)
}

pub(crate) fn set_flow_l4_rules_with_map<R>(
    rule_map: &R,
    flow_id: u32,
    ports: &[PortMarkInfo],
) -> LdEbpfResult<()>
where
    R: MapCore,
{
    if flow_id >= 256 {
        return Ok(());
    }

    let mut sorted = ports.to_vec();
    sorted.sort_by_key(|p| (p.priority, p.start_port, p.end_port, p.protocol.to_ipproto()));

    if sorted.len() > FLOW_L4_MAX_RULES_PER_FLOW {
        tracing::warn!(
            "flow {flow_id} has {} L4 port rules; truncating to {FLOW_L4_MAX_RULES_PER_FLOW}",
            sorted.len()
        );
    }

    let count = sorted.len().min(FLOW_L4_MAX_RULES_PER_FLOW);
    let mut rule_set = FlowL4RuleSet { count: count as u32, ..Default::default() };
    for (dst, src) in rule_set.entries.iter_mut().zip(sorted.iter().take(count)) {
        *dst = FlowL4RuleEntry {
            mark: u32::from(src.mark),
            start_port: src.start_port,
            end_port: src.end_port,
            priority: src.priority,
            l4_proto: src.protocol.to_ipproto(),
            qos: src.qos,
            ..Default::default()
        };
    }

    rule_map
        .update(flow_id.as_bytes(), rule_set.as_bytes(), MapFlags::ANY)
        .context("publish flow_l4_rule_map")?;
    Ok(())
}

pub fn set_dst_port_marks(paths: &LandscapeMapPath, flow_id: u32, ports: Vec<PortMarkInfo>) {
    if let Err(e) = set_dst_port_marks_inner(paths, flow_id, &ports) {
        tracing::error!("set_dst_port_marks(flow_id={flow_id}) error: {e:?}");
    }
}

fn set_dst_port_marks_inner(
    paths: &LandscapeMapPath,
    flow_id: u32,
    ports: &[PortMarkInfo],
) -> LdEbpfResult<()> {
    let rule_map = MapHandle::from_pinned_path(&paths.flow_l4_rule_map)?;
    set_flow_l4_rules_with_map(&rule_map, flow_id, ports)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf_error::LandscapeEbpfError;
    use landscape_common::domain::flow::ip_mark::IpConfig;
    use landscape_common::domain::flow::mark::{FlowMark, FlowMarkAction};
    use std::cell::Cell;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn rule(ip: IpAddr) -> IpMarkInfo {
        IpMarkInfo {
            mark: FlowMark::new(FlowMarkAction::Redirect, 5, false),
            cidr: IpConfig { ip, prefix: if ip.is_ipv4() { 32 } else { 128 } },
            priority: 42,
            qos: 3,
        }
    }

    #[derive(Default)]
    struct MockTrie {
        fail: bool,
        writes: Cell<u32>,
    }

    impl IpTrie for MockTrie {
        fn write_batch(&self, _: &[u8], _: &[u8], count: u32) -> libbpf_rs::Result<()> {
            assert!(count > 0);
            self.writes.set(self.writes.get() + count);
            if self.fail {
                return Err(libbpf_rs::Error::from_raw_os_error(libc::EACCES));
            }
            Ok(())
        }
    }

    #[test]
    fn batch_errors_propagate_before_either_family_is_published() {
        let rules = [rule(Ipv4Addr::LOCALHOST.into()), rule(Ipv6Addr::LOCALHOST.into())];
        for fail_v4 in [true, false] {
            let v4 = MockTrie { fail: fail_v4, ..Default::default() };
            let v6 = MockTrie { fail: !fail_v4, ..Default::default() };
            let result =
                populate_and_publish(&v4, &v6, &rules, None, || panic!("published on error"));
            assert!(matches!(result, Err(LandscapeEbpfError::Libbpf(e))
                if e.kind() == libbpf_rs::ErrorKind::PermissionDenied));
            assert_eq!(v4.writes.get(), 1);
            assert_eq!(v6.writes.get(), u32::from(!fail_v4));
        }

        let (v4, v6) = (MockTrie::default(), MockTrie::default());
        populate_and_publish(&v4, &v6, &rules, None, || {
            assert_eq!((v4.writes.get(), v6.writes.get()), (1, 1));
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn superseded_build_drops_both_populated_tries_before_publication() {
        let updates = landscape_common::domain::flow::dataplane::DstMarkUpdates::default();
        let old = updates.begin();
        let current = updates.begin();
        let (v4, v6) = (MockTrie::default(), MockTrie::default());
        let rules = [rule(Ipv4Addr::LOCALHOST.into()), rule(Ipv6Addr::LOCALHOST.into())];
        let applied = populate_and_publish(&v4, &v6, &rules, Some(&old), || {
            panic!("stale build touched live maps")
        })
        .unwrap();
        assert!(!applied);
        assert_eq!((v4.writes.get(), v6.writes.get()), (1, 1));
        assert!(populate_and_publish(&v4, &v6, &[], Some(&current), || Ok(())).unwrap());
    }

    #[cfg(feature = "test-route")]
    mod kernel {
        use super::*;
        use crate::maps::flow_wanip::{
            init_flow_l4_rule_map, init_flow4_ip_map, init_flow6_ip_map,
        };
        use crate::test_support::isolated_pin_root;
        use landscape_common::domain::flow::L4ProtoMatch;
        use zerocopy::FromBytes;

        const FLOW: u32 = 7;

        fn inner(outer: &MapHandle) -> MapHandle {
            let id = outer.lookup(FLOW.as_bytes(), MapFlags::ANY).unwrap().unwrap();
            MapHandle::from_map_id(u32::read_from_bytes(&id).unwrap()).unwrap()
        }

        #[test]
        fn full_dual_stack_tries_survive_failed_batch_and_clear_on_empty() {
            let root = isolated_pin_root("flow-ip-batch");
            let paths = LandscapeMapPath::from_root(&root);
            let outer4 = init_flow4_ip_map(&paths.flow4_ip_map).unwrap();
            let outer6 = init_flow6_ip_map(&paths.flow6_ip_map).unwrap();
            let l4 = init_flow_l4_rule_map(&paths.flow_l4_rule_map).unwrap();
            let ports = [PortMarkInfo {
                mark: FlowMark::new(FlowMarkAction::Drop, 0, false),
                protocol: L4ProtoMatch::Tcp,
                start_port: 443,
                end_port: 443,
                priority: 10,
                qos: 3,
            }];
            let read_l4 = || {
                let bytes = l4.lookup(FLOW.as_bytes(), MapFlags::ANY).unwrap().unwrap();
                FlowL4RuleSet::read_from_bytes(&bytes).unwrap()
            };
            let max = EACH_FLOW_IP_TRIE_V4.max_entries;
            let mut rules: Vec<_> = (0..max)
                .flat_map(|i| {
                    [rule(Ipv4Addr::from(i).into()), rule(Ipv6Addr::from(i as u128).into())]
                })
                .collect();
            try_set_dst_marks(&paths, FLOW, &rules, Some(&ports)).unwrap();
            let live = read_l4();
            assert_eq!(live.count, 1);
            let entry = live.entries[0];
            assert_eq!((entry.l4_proto, entry.start_port, entry.end_port), (6, 443, 443));
            let (v4, v6) = (inner(&outer4), inner(&outer6));
            for map in [&v4, &v6] {
                assert_eq!(map.max_entries(), 65_536);
                assert_eq!(map.keys().count(), max as usize);
            }
            let key4 = FlowIpTrieKeyV4 { prefixlen: 32, addr: (max - 1).to_be() };
            let key6 = FlowIpTrieKeyV6 {
                prefixlen: 128,
                addr: u128::from(max - 1).to_be_bytes(),
            };
            let value4 = v4.lookup(key4.as_bytes(), MapFlags::ANY).unwrap().unwrap();
            let value6 = v6.lookup(key6.as_bytes(), MapFlags::ANY).unwrap().unwrap();
            let v4_rule = FlowIpTrieValueV4::read_from_bytes(&value4).unwrap();
            let v6_rule = FlowIpTrieValueV6::read_from_bytes(&value6).unwrap();
            let expected = (u32::from(rules[0].mark), 42, 3);
            assert_eq!((v4_rule.mark, v4_rule.priority, v4_rule.qos), expected);
            assert_eq!((v6_rule.mark, v6_rule.priority, v6_rule.qos), expected);

            // A partially populated trie must never replace either live map.
            for extra in [IpAddr::V4(Ipv4Addr::from(max)), IpAddr::V6(Ipv6Addr::from(max as u128))]
            {
                rules.push(rule(extra));
                let error = try_set_dst_marks(&paths, FLOW, &rules, Some(&[])).unwrap_err();
                let family = if extra.is_ipv4() { "IPv4" } else { "IPv6" };
                assert!(
                    error.to_string().contains(&format!("populate 65537 {family}")),
                    "{error:?}"
                );
                assert_eq!(read_l4(), live);
                assert_eq!(inner(&outer4).info().unwrap().info.id, v4.info().unwrap().info.id);
                assert_eq!(inner(&outer6).info().unwrap().info.id, v6.info().unwrap().info.id);
                rules.pop();
            }

            try_set_dst_marks(&paths, FLOW, &[], Some(&[])).unwrap();
            assert_eq!(read_l4().count, 0);
            assert!(inner(&outer4).keys().next().is_none());
            assert!(inner(&outer6).keys().next().is_none());

            l4.freeze().unwrap();
            let error = try_set_dst_marks(&paths, FLOW, &rules[..2], Some(&ports)).unwrap_err();
            assert!(error.to_string().contains("publish flow_l4_rule_map"), "{error:?}");
            assert_eq!(read_l4().count, 0);
            assert!(inner(&outer4).keys().next().is_none());
            assert!(inner(&outer6).keys().next().is_none());
        }

        #[test]
        fn second_outer_write_failure_restores_or_removes_first_entry() {
            let root = isolated_pin_root("flow-ip-rollback");
            let paths = LandscapeMapPath::from_root(&root);
            let outer4 = init_flow4_ip_map(&paths.flow4_ip_map).unwrap();
            let outer6 = init_flow6_ip_map(&paths.flow6_ip_map).unwrap();
            let rules = [rule(Ipv4Addr::LOCALHOST.into()), rule(Ipv6Addr::LOCALHOST.into())];
            try_set_dst_marks(&paths, FLOW, &rules, None).unwrap();
            let ids =
                || [inner(&outer4).info().unwrap().info.id, inner(&outer6).info().unwrap().info.id];
            let old = ids();
            outer6.freeze().unwrap();

            for flow_id in [FLOW, FLOW + 1] {
                let error = try_set_dst_marks(&paths, flow_id, &[], None).unwrap_err();
                assert!(
                    matches!(&error, LandscapeEbpfError::Libbpf(e)
                    if e.kind() == libbpf_rs::ErrorKind::PermissionDenied
                        && e.to_string() == "publish flow6_ip_map"),
                    "{error:?}"
                );
                assert_eq!(ids(), old);
                assert!(current_trie(&outer4, FLOW + 1).unwrap().is_none());
                assert!(current_trie(&outer6, FLOW + 1).unwrap().is_none());
            }
        }
    }
}
