use std::net::Ipv6Addr;

use landscape_common::{
    domain::lan::ipv6::{DHCPv6IANAConfig, DHCPv6IAPDConfig},
    domain::lan::ipv6::{
        LanPrefixGroupConfig, NaPrefixConfig, PdPrefixRangeConfig, PrefixParentSource,
        RaPrefixConfig,
    },
    net::MacAddr,
};
use landscape_core::pd_prefix::IAPrefixMap;

use super::*;

fn make_full_status() -> Ipv6ServerStatus {
    let na_config = DHCPv6IANAConfig {
        max_prefix_len: 64,
        pool_start: 0x100,
        pool_end: Some(0x1FF),
        preferred_lifetime: 3600,
        valid_lifetime: 7200,
    };

    let pd_config = DHCPv6IAPDConfig {
        delegate_prefix_len: 56,
        preferred_lifetime: 3600,
        valid_lifetime: 7200,
    };

    let mut status = Ipv6ServerStatus::new(
        Some(na_config),
        Some(pd_config),
        vec![],
        mpsc::unbounded_channel().0,
    );

    let groups = vec![LanPrefixGroupConfig {
        group_id: "default".into(),
        parent: PrefixParentSource::Static {
            base_prefix: Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0),
            parent_prefix_len: 48,
        },
        ra: Some(RaPrefixConfig {
            pool_index: 1,
            preferred_lifetime: 1800,
            valid_lifetime: 3600,
        }),
        na: Some(NaPrefixConfig { pool_index: 1 }),
        pd: Some(PdPrefixRangeConfig { pool_len: 56, start_index: 1, end_index: 4 }),
    }];

    let subnets = compute_subnets(&groups, &IAPrefixMap::new(), 300);
    status.update_prefix(&subnets);
    status
}

#[test]
fn directory_and_flush_skip_solicit_until_the_lease_is_confirmed() {
    let mut status = make_full_status();
    let mac = MacAddr::from([2; 6]);
    let duid = b"solicit";
    let offered = status.offer_na(duid, mac, None).unwrap();
    assert_eq!(offered.len(), 1);
    assert!(status.is_na_in_offer_state(duid));
    status.visit_assignments(|_, _| panic!("unconfirmed offer was published"));
    assert!(status.all_assigned_addrs_for_mac(&mac).is_empty());

    assert!(status.confirm_na(duid));
    assert!(!status.is_na_in_offer_state(duid));
    let mut assignments = Vec::new();
    status.visit_assignments(|mac, addr| assignments.push((mac, addr)));
    let expected = Ipv6AssignAddress::dhcpv6(offered[0]);
    assert_eq!(assignments, [(mac, expected)]);
    assert_eq!(status.all_assigned_addrs_for_mac(&mac), [expected]);
}

#[test]
fn directory_assignments_match_flushes_for_unleased_static_dhcp_and_slaac() {
    let mut status = make_full_status();
    let bound = MacAddr::from([2; 6]);
    let dynamic = MacAddr::from([3; 6]);
    status.bind_mac_suffix(bound, 0x500);
    status.offer_na(b"dynamic", dynamic, None);
    assert!(status.confirm_na(b"dynamic"));
    status.record_slaac_addr(dynamic, "fd00:0:0:1::1234".parse().unwrap());
    let mut grouped = HashMap::new();
    status.visit_assignments(|mac, addr| grouped.entry(mac).or_insert_with(Vec::new).push(addr));
    assert_eq!(grouped[&bound].len(), 1);
    assert_eq!(grouped[&dynamic].len(), 2);
    for mac in [bound, dynamic] {
        assert_eq!(grouped[&mac], status.all_assigned_addrs_for_mac(&mac));
    }
}

#[test]
fn all_addresses_includes_na_leases() {
    let mut status = make_full_status();
    let duid = b"lookup-na-01";
    let mac = MacAddr::from([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    status.offer_na(duid, mac, Some("host1".into()));
    let all = status.all_addresses();
    assert!(!all.is_empty(), "should include NA lease addresses");
    assert!(all.iter().any(|a| a.source == AddrSource::Dhcpv6Na));
}

#[test]
fn all_addresses_includes_slaac_entries() {
    let mut status = make_full_status();
    let mac = MacAddr::from([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let ip = Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0xAB, 0xCD);
    status.record_slaac_addr(mac, ip);
    let all = status.all_addresses();
    assert!(all.iter().any(|a| a.source == AddrSource::Slaac && a.ip == ip));
}

// ── all_delegated_prefixes tests ────────────────────────────────────────────

#[test]
fn all_delegated_prefixes_includes_pd_leases() {
    let mut status = make_full_status();
    status.offer_pd(b"lookup-pd-01");
    let prefixes = status.all_delegated_prefixes();
    assert_eq!(prefixes.len(), 1);
}

// ── lookup_by_ip tests ──────────────────────────────────────────────────────

#[test]
fn lookup_by_ip_for_slaac_address() {
    let mut status = make_full_status();
    let mac = MacAddr::from([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let ip = Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0xBB, 0xAA);
    status.record_slaac_addr(mac, ip);
    let addr = status.lookup_by_ip(ip);
    assert!(addr.is_some());
    let addr = addr.unwrap();
    assert_eq!(addr.ip, ip);
    assert_eq!(addr.mac, Some(mac));
    assert_eq!(addr.source, AddrSource::Slaac);
}

#[test]
fn lookup_by_ip_for_na_address() {
    let mut status = make_full_status();
    let duid = b"lookup-na-02";
    let mac = MacAddr::from([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let addrs = status.offer_na(duid, mac, Some("host2".into())).unwrap();
    let na_ip = addrs[0];

    let addr = status.lookup_by_ip(na_ip);
    assert!(addr.is_some());
    let addr = addr.unwrap();
    assert_eq!(addr.ip, na_ip);
    assert_eq!(addr.source, AddrSource::Dhcpv6Na);
}

#[test]
fn lookup_by_ip_unknown_returns_none() {
    let status = make_full_status();
    let ip = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0xDE, 0xAD);
    assert!(status.lookup_by_ip(ip).is_none());
}

// ── lookup_ip_by_mac tests ──────────────────────────────────────────────────

#[test]
fn lookup_ip_by_mac_for_na_lease() {
    let mut status = make_full_status();
    let duid = b"lookup-na-03";
    let mac = MacAddr::from([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let addrs = status.offer_na(duid, mac, None).unwrap();
    let expected_ip = addrs[0];

    let ip = status.lookup_ip_by_mac(&mac);
    assert_eq!(ip, Some(expected_ip));
}

#[test]
fn lookup_ip_by_mac_for_slaac_entry() {
    let mut status = make_full_status();
    let mac = MacAddr::from([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    let ip = Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0xCC, 0xDD);
    status.record_slaac_addr(mac, ip);

    let found = status.lookup_ip_by_mac(&mac);
    assert_eq!(found, Some(ip));
}

#[test]
fn lookup_ip_by_mac_unknown_returns_none() {
    let status = make_full_status();
    let mac = MacAddr::from([0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA]);
    assert!(status.lookup_ip_by_mac(&mac).is_none());
}

// ── suffix_to_addrs tests ───────────────────────────────────────────────────

#[test]
fn suffix_to_addrs_with_valid_prefix() {
    let status = make_full_status();
    let addrs = status.suffix_to_addrs(0x0100);
    assert!(!addrs.is_empty());
    let expected = Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0, 0x0100);
    assert_eq!(addrs[0], expected);
}
