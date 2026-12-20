use landscape_common::domain::static_nat::config6::{
    RuntimeStaticNatMappingV6Config, StaticNatV6PortConfig,
};
use libbpf_rs::MapCore;
use zerocopy::IntoBytes;

use crate::maps::{LandscapeMapPath, StaticNat6MappingKey, StaticNat6MappingValue};

use super::super::RawEbpfMapEntries;
use super::{
    ReconcileError, ReconcileOutcome, StaticNatMappingV6Item, reconcile_raw_map, update_raw_entries,
};

pub fn build_static_nat6_entries(configs: &[RuntimeStaticNatMappingV6Config]) -> RawEbpfMapEntries {
    let mut entries = RawEbpfMapEntries::new();
    for config in configs {
        let lan_ip = config.lan_ipv6;
        for l4_protocol in &config.l4_protocols {
            match &config.port_config {
                StaticNatV6PortConfig::All => {
                    insert_static_nat6_item_entries(
                        &mut entries,
                        StaticNatMappingV6Item { port: 0, lan_ip, l4_protocol: *l4_protocol },
                    );
                }
                StaticNatV6PortConfig::Ports { ports } => {
                    for port in ports {
                        insert_static_nat6_item_entries(
                            &mut entries,
                            StaticNatMappingV6Item {
                                port: *port,
                                lan_ip,
                                l4_protocol: *l4_protocol,
                            },
                        );
                    }
                }
            }
        }
    }
    entries
}

pub fn reconcile_static_nat6_entries(
    paths: &LandscapeMapPath,
    desired: RawEbpfMapEntries,
) -> Result<ReconcileOutcome, ReconcileError> {
    let static_nat_mappings = libbpf_rs::MapHandle::from_pinned_path(&paths.nat6_static_map)
        .map_err(|source| ReconcileError::Read(source.into()))?;
    reconcile_raw_map(&static_nat_mappings, desired)
}

pub fn reconcile_static_nat6_map(
    paths: &LandscapeMapPath,
    configs: &[RuntimeStaticNatMappingV6Config],
) -> Result<ReconcileOutcome, ReconcileError> {
    reconcile_static_nat6_entries(paths, build_static_nat6_entries(configs))
}

fn insert_static_nat6_item_entries(
    entries: &mut RawEbpfMapEntries,
    static_mapping: StaticNatMappingV6Item,
) {
    let ipv6_addr = static_mapping.lan_ip;
    let ip_bytes = ipv6_addr.to_bits().to_be_bytes();

    let mut key = StaticNat6MappingKey {
        port: static_mapping.port.to_be(),
        l4_protocol: static_mapping.l4_protocol,
        ..Default::default()
    };
    key.ip_suffix.copy_from_slice(&ip_bytes[8..16]);

    let mut value = StaticNat6MappingValue::default();
    value.lan_prefix.copy_from_slice(&ip_bytes[0..8]);

    entries.insert(key.as_bytes().to_vec(), value.as_bytes().to_vec());
}

pub fn add_static_nat6_mapping<T, I>(static_nat_mappings: &T, mappings: I)
where
    T: MapCore,
    I: IntoIterator<Item = StaticNatMappingV6Item>,
    I::IntoIter: ExactSizeIterator,
{
    let desired = raw_static_nat6_entries_from_items(mappings);
    if desired.is_empty() {
        return;
    }
    if let Err(e) = update_raw_entries(static_nat_mappings, desired) {
        tracing::error!("update static_nat_mappings error:{e:?}");
    }
}

fn raw_static_nat6_entries_from_items<I>(mappings: I) -> RawEbpfMapEntries
where
    I: IntoIterator<Item = StaticNatMappingV6Item>,
{
    let mut entries = RawEbpfMapEntries::new();
    for mapping in mappings {
        insert_static_nat6_item_entries(&mut entries, mapping);
    }
    entries
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use zerocopy::FromBytes;

    use super::*;

    fn decode_single_entry(
        config: RuntimeStaticNatMappingV6Config,
    ) -> (StaticNat6MappingKey, StaticNat6MappingValue) {
        let entries = build_static_nat6_entries(&[config]);
        assert_eq!(entries.len(), 1);
        let (key, value) = entries.into_iter().next().unwrap();
        (
            StaticNat6MappingKey::read_from_bytes(&key).unwrap(),
            StaticNat6MappingValue::read_from_bytes(&value).unwrap(),
        )
    }

    #[test]
    fn suffix_only_target_uses_exact_suffix_and_zero_prefix() {
        let target = "::1234:5678".parse::<Ipv6Addr>().unwrap();
        let (key, value) = decode_single_entry(RuntimeStaticNatMappingV6Config {
            port_config: StaticNatV6PortConfig::Ports { ports: vec![53] },
            lan_ipv6: target,
            l4_protocols: vec![17],
        });

        assert_eq!(key.port, 53u16.to_be());
        assert_eq!(key.l4_protocol, 17);
        assert_eq!(&key.ip_suffix, &target.octets()[8..]);
        assert_eq!(value.lan_prefix, [0; 8]);
    }

    #[test]
    fn full_target_splits_prefix_and_suffix() {
        let target = "fd00:1234:5678:abcd::42".parse::<Ipv6Addr>().unwrap();
        let (key, value) = decode_single_entry(RuntimeStaticNatMappingV6Config {
            port_config: StaticNatV6PortConfig::All,
            lan_ipv6: target,
            l4_protocols: vec![6],
        });

        assert_eq!(key.port, 0);
        assert_eq!(key.l4_protocol, 6);
        assert_eq!(&key.ip_suffix, &target.octets()[8..]);
        assert_eq!(&value.lan_prefix, &target.octets()[..8]);
    }

    #[test]
    fn reconcile_static_nat6_map_reports_diff_changes_on_pinned_map() {
        #[allow(clippy::needless_update)]
        let opts = libbpf_sys::bpf_map_create_opts {
            sz: std::mem::size_of::<libbpf_sys::bpf_map_create_opts>() as libbpf_sys::size_t,
            ..Default::default()
        };
        if let Err(e) =
            libbpf_rs::MapHandle::create(libbpf_rs::MapType::Hash, None::<&str>, 4, 4, 1, &opts)
        {
            eprintln!("skipping pinned nat6_static_map test: cannot create BPF maps: {e:?}");
            return;
        }

        let root = crate::test_support::isolated_pin_root("nat6-static-reconcile");
        let paths = LandscapeMapPath::from_root(&root);
        let map = super::super::init_nat6_static_map(&paths.nat6_static_map)
            .expect("init pinned nat6_static_map");

        let cfg_initial = RuntimeStaticNatMappingV6Config {
            port_config: StaticNatV6PortConfig::Ports { ports: vec![546] },
            lan_ipv6: "2001:db8:1::100".parse().unwrap(),
            l4_protocols: vec![17],
        };
        let cfg_changed_prefix = RuntimeStaticNatMappingV6Config {
            port_config: StaticNatV6PortConfig::Ports { ports: vec![546] },
            lan_ipv6: "2001:db8:2::100".parse().unwrap(),
            l4_protocols: vec![17],
        };

        assert_eq!(
            reconcile_static_nat6_map(&paths, std::slice::from_ref(&cfg_initial))
                .expect("first write"),
            ReconcileOutcome::Updated
        );
        assert_eq!(
            reconcile_static_nat6_map(&paths, std::slice::from_ref(&cfg_initial))
                .expect("unchanged write"),
            ReconcileOutcome::Unchanged
        );
        assert_eq!(
            reconcile_static_nat6_map(&paths, std::slice::from_ref(&cfg_changed_prefix))
                .expect("changed prefix write"),
            ReconcileOutcome::Updated
        );
        assert_eq!(
            reconcile_static_nat6_map(&paths, &[cfg_changed_prefix])
                .expect("unchanged updated write"),
            ReconcileOutcome::Unchanged
        );
        assert_eq!(
            reconcile_static_nat6_map(&paths, &[]).expect("clear map"),
            ReconcileOutcome::Updated
        );
        assert_eq!(
            reconcile_static_nat6_map(&paths, &[]).expect("clear empty map"),
            ReconcileOutcome::Unchanged
        );

        let missing =
            LandscapeMapPath::from_root(std::path::Path::new("/nonexistent/nat6-missing-pin"));
        assert!(matches!(reconcile_static_nat6_map(&missing, &[]), Err(ReconcileError::Read(_))));

        drop(map);
    }

    #[test]
    fn partial_write_failure_defensively_clears_v6_wan_pins_without_touching_v4_and_recovers() {
        use std::net::Ipv4Addr;

        use crate::chain::stage::StageFamily;
        use crate::maps::route::cache::{RouteCache, WAN_CACHE};
        use crate::maps::{Route4CacheValue, Route6CacheValue, snapshot_raw_map};
        use crate::runtime_impls::sync_static_nat6_with;

        #[allow(clippy::needless_update)]
        let opts = libbpf_sys::bpf_map_create_opts {
            sz: std::mem::size_of::<libbpf_sys::bpf_map_create_opts>() as libbpf_sys::size_t,
            ..Default::default()
        };
        let small_map = match libbpf_rs::MapHandle::create(
            libbpf_rs::MapType::Hash,
            Some("nat6_part_fail"),
            std::mem::size_of::<StaticNat6MappingKey>() as u32,
            std::mem::size_of::<StaticNat6MappingValue>() as u32,
            1,
            &opts,
        ) {
            Ok(map) => map,
            Err(e) => {
                eprintln!(
                    "skipping partial write failure nat6_static_map test: cannot create BPF maps: {e:?}"
                );
                return;
            }
        };

        let cache = RouteCache::new().expect("create route cache");
        let initial_wan_gen = cache.wan_gen_for_test();
        let local4 = Ipv4Addr::new(10, 0, 0, 9);
        let remote4 = Ipv4Addr::new(203, 0, 113, 9);
        let local6 = Ipv6Addr::new(0xfd00, 0, 0, 9, 0, 0, 0, 1);
        let remote6 = Ipv6Addr::new(0x2001, 0xdb8, 99, 0, 0, 0, 0, 1);

        let cfg_a = RuntimeStaticNatMappingV6Config {
            port_config: StaticNatV6PortConfig::Ports { ports: vec![546] },
            lan_ipv6: "2001:db8:1::100".parse().unwrap(),
            l4_protocols: vec![17],
        };
        let cfg_b = RuntimeStaticNatMappingV6Config {
            port_config: StaticNatV6PortConfig::Ports { ports: vec![443] },
            lan_ipv6: "2001:db8:2::200".parse().unwrap(),
            l4_protocols: vec![6],
        };
        let cfg_c = RuntimeStaticNatMappingV6Config {
            port_config: StaticNatV6PortConfig::Ports { ports: vec![8443] },
            lan_ipv6: "2001:db8:3::300".parse().unwrap(),
            l4_protocols: vec![6],
        };

        // Seed cfg_a into the 1-slot kernel hash map.
        assert_eq!(
            reconcile_raw_map(&small_map, build_static_nat6_entries(std::slice::from_ref(&cfg_a)))
                .expect("seed cfg_a"),
            ReconcileOutcome::Updated
        );

        // Seed active IPv4 and IPv6 WAN pins.
        cache.put_v4_l2(
            WAN_CACHE,
            local4,
            remote4,
            80,
            50001,
            6,
            Route4CacheValue {
                ifindex: 10,
                link_chain_id: 2,
                has_mac: 1,
                ..Default::default()
            },
        );
        cache.put_v6_l2(
            WAN_CACHE,
            local6,
            remote6,
            546,
            50002,
            17,
            Route6CacheValue {
                ifindex: 10,
                link_chain_id: 2,
                has_mac: 1,
                ..Default::default()
            },
        );

        // Replacing cfg_a with [cfg_b, cfg_c] on a max_entries=1 map succeeds in
        // delete_batch(cfg_a) and then fails in update_batch with E2BIG.
        // sync_static_nat6_with MUST still retire IPv6 WAN pins AND return false.
        let ok = sync_static_nat6_with(
            || reconcile_raw_map(&small_map, build_static_nat6_entries(&[cfg_b, cfg_c])),
            || cache.forget_wan_pins_for_family(StageFamily::V6),
        );
        assert!(!ok, "write-phase partial failure must return false so caller retries");

        let cfg_a_key =
            build_static_nat6_entries(std::slice::from_ref(&cfg_a)).into_keys().next().unwrap();
        let after_partial = snapshot_raw_map(&small_map).expect("snapshot after partial failure");
        assert!(
            !after_partial.contains_key(&cfg_a_key),
            "delete_batch must have removed cfg_a before update_batch failed"
        );
        assert!(
            cache.lookup_v6_l2(Some(WAN_CACHE), local6, remote6, 546, 50002, 17).is_none(),
            "stale IPv6 WAN pin must be retired defensively on write-phase partial failure"
        );
        assert_eq!(
            cache.lookup_v4_l2(Some(WAN_CACHE), local4, remote4, 80, 50001, 6).unwrap().ifindex,
            10,
            "IPv4 WAN pins must remain untouched during static NAT6 failure handling"
        );
        assert_eq!(cache.wan_gen_for_test(), initial_wan_gen);

        // Even if desired subsequently becomes empty, retry converges cleanly to
        // an empty map without leaving stale IPv6 pins behind.
        let converged = sync_static_nat6_with(
            || reconcile_raw_map(&small_map, build_static_nat6_entries(&[])),
            || cache.forget_wan_pins_for_family(StageFamily::V6),
        );
        assert!(converged);
        assert!(snapshot_raw_map(&small_map).expect("snapshot after empty retry").is_empty());
        assert_eq!(cache.wan_gen_for_test(), initial_wan_gen);
    }
}
