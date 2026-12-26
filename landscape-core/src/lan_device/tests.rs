use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use landscape_common::LAND_ARP_SCAN_INTERVAL;
use landscape_common::domain::device::EnrolledDevice;
use landscape_common::event::hub::{
    EnrolledDeviceEvent, IPv4AssignEvent, IPv4AssignInfo, IPv6AssignEvent, IPv6AssignInfo,
    IPv6AssignSource, Ipv6AssignAddress, LanDeviceChange, LanDeviceEvent, LanDeviceEventSender,
    LanDiscoveryEvent, LanDiscoverySource,
};
use landscape_common::net::MacAddr;
use landscape_common::utils::time::get_f64_timestamp;
use uuid::Uuid;

use super::*;

fn enrolled(
    id: Uuid,
    mac: [u8; 6],
    hostname: Option<&str>,
    ipv4: Option<Ipv4Addr>,
) -> EnrolledDevice {
    EnrolledDevice {
        id,
        update_at: 0.0,
        lan_network_id: Some(Uuid::new_v4()),
        name: "device".to_string(),
        fake_name: None,
        show_in_topology: false,
        icon: Default::default(),
        remark: None,
        hostname: hostname.map(str::to_string),
        mac: MacAddr::from(mac),
        ipv4,
        ipv6: None,
        tag_ids: Vec::new(),
        legacy_tags: Vec::new(),
        dhcp_custom_options: Vec::new(),
        dhcp_filter_options: Vec::new(),
    }
}

fn directory(devices: &[EnrolledDevice]) -> Arc<LanDeviceDirectory> {
    LanDeviceDirectory::from_devices(devices.iter().cloned(), None)
}

fn v4(mac: [u8; 6]) -> MacAddr {
    MacAddr::from(mac)
}

fn ipv4_allocated(
    mac: [u8; 6],
    ip: Ipv4Addr,
    hostname: Option<&str>,
    device_id: Option<Uuid>,
) -> IPv4AssignEvent {
    IPv4AssignEvent::Allocated(IPv4AssignInfo {
        iface_name: "lan0".to_string(),
        mac: v4(mac),
        ip,
        hostname: hostname.map(str::to_string),
        device_id,
        lease_time_secs: None,
    })
}

fn ipv4_allocated_with_lease(
    mac: [u8; 6],
    ip: Ipv4Addr,
    hostname: Option<&str>,
    device_id: Option<Uuid>,
    lease_time_secs: u32,
) -> IPv4AssignEvent {
    IPv4AssignEvent::Allocated(IPv4AssignInfo {
        iface_name: "lan0".to_string(),
        mac: v4(mac),
        ip,
        hostname: hostname.map(str::to_string),
        device_id,
        lease_time_secs: Some(lease_time_secs),
    })
}

fn ipv4_expired(mac: [u8; 6], ip: Ipv4Addr, hostname: Option<&str>) -> IPv4AssignEvent {
    IPv4AssignEvent::Expired(IPv4AssignInfo {
        iface_name: "lan0".to_string(),
        mac: v4(mac),
        ip,
        hostname: hostname.map(str::to_string),
        device_id: None,
        lease_time_secs: None,
    })
}

fn ipv6_addrs(addrs: Vec<(Ipv6Addr, IPv6AssignSource)>) -> Vec<Ipv6AssignAddress> {
    addrs.into_iter().map(|(ip, source)| Ipv6AssignAddress { ip, source }).collect()
}

fn ipv6_allocated(
    mac: [u8; 6],
    addrs: Vec<(Ipv6Addr, IPv6AssignSource)>,
    device_id: Option<Uuid>,
) -> IPv6AssignEvent {
    IPv6AssignEvent::Allocated(IPv6AssignInfo {
        iface_name: "lan0".to_string(),
        mac: v4(mac),
        ips: ipv6_addrs(addrs),
        device_id,
    })
}

fn ipv6_flush(mac: [u8; 6], addrs: Vec<(Ipv6Addr, IPv6AssignSource)>) -> IPv6AssignEvent {
    IPv6AssignEvent::Flush(IPv6AssignInfo {
        iface_name: "lan0".to_string(),
        mac: v4(mac),
        ips: ipv6_addrs(addrs),
        device_id: None,
    })
}

fn discovery(mac: Option<[u8; 6]>, ip: IpAddr) -> LanDiscoveryEvent {
    discovery_at(mac, ip, get_f64_timestamp())
}

fn discovery_at(mac: Option<[u8; 6]>, ip: IpAddr, observed_at: f64) -> LanDiscoveryEvent {
    LanDiscoveryEvent {
        iface_name: "lan0".to_string(),
        mac: mac.map(v4),
        ip,
        source: LanDiscoverySource::Arp,
        observed_at,
    }
}

fn neighbor(mac: Option<[u8; 6]>, ip: Ipv6Addr) -> LanDiscoveryEvent {
    LanDiscoveryEvent {
        iface_name: "lan0".to_string(),
        mac: mac.map(v4),
        ip: IpAddr::V6(ip),
        source: LanDiscoverySource::Neighbor,
        observed_at: get_f64_timestamp(),
    }
}

fn ipv4(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn ipv6(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

// ── hostname adjudication (migrated from lan_hostname) ──────────────

#[test]
fn dhcp_allocation_does_not_override_enrolled_hostname() {
    let dir = directory(&[enrolled(
        Uuid::new_v4(),
        [0, 1, 2, 3, 4, 5],
        Some("nas"),
        Some(ipv4("192.168.1.10")),
    )]);

    dir.apply_ipv4_event(ipv4_allocated(
        [0, 1, 2, 3, 4, 5],
        ipv4("192.168.1.200"),
        Some("nas"),
        None,
    ));

    let entry = dir.entry_by_hostname("nas").unwrap();
    assert_eq!(entry.ipv4, Some(ipv4("192.168.1.10")));
    assert!(entry.hostname_from_enroll);
}

#[test]
fn dhcp_expiry_clears_only_non_enrolled_hostname() {
    let dir = directory(&[enrolled(
        Uuid::new_v4(),
        [0, 1, 2, 3, 4, 6],
        Some("device"),
        Some(ipv4("192.168.1.51")),
    )]);

    dir.apply_ipv4_event(ipv4_allocated(
        [0, 1, 2, 3, 4, 7],
        ipv4("192.168.1.50"),
        Some("lease"),
        None,
    ));
    assert!(dir.entry_by_hostname("lease").is_some());

    dir.apply_ipv4_event(ipv4_expired([0, 1, 2, 3, 4, 7], ipv4("192.168.1.50"), Some("lease")));
    assert!(dir.entry_by_hostname("lease").is_none());
    assert!(dir.entry_by_hostname("device").is_some());
}

#[test]
fn dhcp_hostname_moves_between_anonymous_devices() {
    let dir = directory(&[]);
    dir.apply_ipv4_event(ipv4_allocated([0, 0, 0, 0, 0, 1], ipv4("10.0.0.5"), Some("phone"), None));
    dir.apply_ipv4_event(ipv4_allocated([0, 0, 0, 0, 0, 2], ipv4("10.0.0.6"), Some("phone"), None));

    // Last non-enrolled claimant owns the name.
    let owner = dir.entry_by_hostname("phone").unwrap();
    assert_eq!(owner.mac, Some(v4([0, 0, 0, 0, 0, 2])));
    assert!(dir.entry_by_mac(&v4([0, 0, 0, 0, 0, 1])).unwrap().hostname.is_none());
}

// ── IPv4 lease lifecycle ─────────────────────────────────────────────

#[test]
fn ipv4_lease_lifecycle_and_reverse_lookup() {
    let dir = directory(&[]);
    let ip = ipv4("10.0.0.5");

    dir.apply_ipv4_event(ipv4_allocated([0, 0, 0, 0, 0, 1], ip, Some("phone"), None));
    let entry = dir.entry_by_ipv4(&ip).unwrap();
    assert_eq!(entry.ipv4_source, Some(AddressSourceV4::Lease));
    assert_eq!(entry.hostname.as_deref(), Some("phone"));

    dir.apply_ipv4_event(ipv4_expired([0, 0, 0, 0, 0, 1], ip, Some("phone")));
    assert!(dir.entry_by_ipv4(&ip).is_none());
    assert!(dir.entry_by_hostname("phone").is_none());
}

#[test]
fn delayed_live_arp_reply_cannot_reclaim_a_released_lease() {
    let dir = directory(&[]);
    let mac = [2; 6];
    let ip = ipv4("10.0.0.7");
    dir.apply_ipv4_event(ipv4_allocated(mac, ip, Some("phone"), None));
    let reply = discovery(Some(mac), ip.into());

    // The scan finishes and delivers its batch only after DHCP RELEASE.
    dir.apply_ipv4_event(ipv4_expired(mac, ip, Some("phone")));
    dir.apply_discovery_event(reply);
    assert!(dir.entry_by_ipv4(&ip).is_none());
    assert!(dir.entry_by_mac(&v4(mac)).unwrap().arp_last_seen.is_none());
    dir.rebuild_snapshot();
    assert!(!dir.snapshot().by_ipv4.contains_key(&ip));

    let later = get_f64_timestamp() + 1.0;
    dir.apply_discovery_event(discovery_at(Some(mac), ip.into(), later));
    let entry = dir.entry_by_ipv4(&ip).unwrap();
    assert_eq!(entry.ipv4_source, Some(AddressSourceV4::Arp));
    assert_eq!(entry.arp_last_seen, Some(later));
}

#[test]
fn arp_discovery_does_not_displace_lease() {
    let dir = directory(&[]);
    let ip = ipv4("10.0.0.7");

    dir.apply_discovery_event(discovery(Some([0, 0, 0, 0, 0, 9]), IpAddr::V4(ip)));
    assert_eq!(dir.entry_by_ipv4(&ip).unwrap().ipv4_source, Some(AddressSourceV4::Arp));

    dir.apply_ipv4_event(ipv4_allocated([0, 0, 0, 0, 0, 9], ip, None, None));
    assert_eq!(dir.entry_by_ipv4(&ip).unwrap().ipv4_source, Some(AddressSourceV4::Lease));

    // A later ARP observation refreshes but does not downgrade the lease.
    dir.apply_discovery_event(discovery(Some([0, 0, 0, 0, 0, 9]), IpAddr::V4(ip)));
    assert_eq!(dir.entry_by_ipv4(&ip).unwrap().ipv4_source, Some(AddressSourceV4::Lease));
}

// ── address claim arbitration (cross-entry evidence strength) ──────

#[test]
fn arp_discovery_does_not_displace_enrolled_static() {
    let id = Uuid::new_v4();
    let static_ip = ipv4("10.0.0.5");
    let dir = directory(&[enrolled(id, [0, 0, 0, 0, 0, 1], Some("nas"), Some(static_ip))]);

    // ARP observes the static IP on another MAC (stale config / spoofing).
    dir.apply_discovery_event(discovery(Some([0, 0, 0, 0, 0, 2]), IpAddr::V4(static_ip)));

    let owner = dir.entry_by_ipv4(&static_ip).unwrap();
    assert_eq!(owner.device_id, Some(id));
    assert_eq!(owner.ipv4_source, Some(AddressSourceV4::Static));
    assert_eq!(dir.entry_by_mac(&v4([0, 0, 0, 0, 0, 2])).unwrap().ipv4, None);
}

#[test]
fn arp_discovery_does_not_displace_other_devices_lease() {
    let dir = directory(&[]);
    let ip = ipv4("10.0.0.6");

    dir.apply_ipv4_event(ipv4_allocated([0, 0, 0, 0, 0, 1], ip, None, None));
    dir.apply_discovery_event(discovery(Some([0, 0, 0, 0, 0, 2]), IpAddr::V4(ip)));

    let owner = dir.entry_by_ipv4(&ip).unwrap();
    assert_eq!(owner.mac, Some(v4([0, 0, 0, 0, 0, 1])));
    assert_eq!(owner.ipv4_source, Some(AddressSourceV4::Lease));
    assert_eq!(dir.entry_by_mac(&v4([0, 0, 0, 0, 0, 2])).unwrap().ipv4, None);
}

#[test]
fn dhcp_lease_does_not_displace_enrolled_static() {
    let id = Uuid::new_v4();
    let static_ip = ipv4("10.0.0.7");
    let dir = directory(&[enrolled(id, [0, 0, 0, 0, 0, 1], Some("nas"), Some(static_ip))]);

    // Pool/static overlap (config error): the operator intent wins.
    dir.apply_ipv4_event(ipv4_allocated([0, 0, 0, 0, 0, 2], static_ip, Some("phone"), None));

    let owner = dir.entry_by_ipv4(&static_ip).unwrap();
    assert_eq!(owner.device_id, Some(id));
    assert_eq!(owner.ipv4_source, Some(AddressSourceV4::Static));
    // The lease holder keeps its hostname but not the conflicting address.
    assert_eq!(dir.entry_by_hostname("phone").unwrap().ipv4, None);
}

#[test]
fn arp_observed_ip_moves_between_anonymous_devices() {
    let dir = directory(&[]);
    let ip = ipv4("10.0.0.8");

    dir.apply_discovery_event(discovery(Some([0, 0, 0, 0, 0, 1]), IpAddr::V4(ip)));
    assert_eq!(dir.entry_by_ipv4(&ip).unwrap().mac, Some(v4([0, 0, 0, 0, 0, 1])));

    // Equal evidence: the latest observation wins (the address moved).
    dir.apply_discovery_event(discovery(Some([0, 0, 0, 0, 0, 2]), IpAddr::V4(ip)));
    assert_eq!(dir.entry_by_ipv4(&ip).unwrap().mac, Some(v4([0, 0, 0, 0, 0, 2])));
    assert_eq!(dir.entry_by_mac(&v4([0, 0, 0, 0, 0, 1])).unwrap().ipv4, None);
}

#[test]
fn config_events_do_not_refresh_liveness() {
    let (dir, mut rx) = directory_with_outlet();
    let mac = [0, 0, 0, 0, 0, 50];
    let device_id = Uuid::new_v4();

    // A real observation creates liveness, then it goes idle.
    dir.apply_discovery_event(discovery(Some(mac), IpAddr::V4(ipv4("10.0.0.50"))));
    drain(&mut rx);
    let id = dir.entry_by_mac(&v4(mac)).unwrap().entry_id;
    dir.backdate_last_active_for_test(&id, get_f64_timestamp() - ONLINE_WINDOW_MS - 1.0);

    // Service restart replays every enrolled binding as `Updated`: this
    // must NOT refresh liveness nor flip the online heuristic.
    dir.apply_device_event(EnrolledDeviceEvent::Updated {
        old: None,
        new: enrolled(device_id, mac, Some("nas"), None),
    });
    drain(&mut rx);
    let entry = dir.entry_by_mac(&v4(mac)).unwrap();
    assert!(
        get_f64_timestamp() - entry.last_active > ONLINE_WINDOW_MS,
        "enrollment push must not refresh last_active"
    );

    // PD prefix flush is router-side bookkeeping, not device activity.
    dir.backdate_last_active_for_test(&id, 0.0);
    dir.apply_ipv6_event(IPv6AssignEvent::Flush(IPv6AssignInfo {
        iface_name: "lan0".to_string(),
        mac: v4(mac),
        device_id: None,
        ips: Vec::new(),
    }));
    drain(&mut rx);
    assert_eq!(dir.entry_by_mac(&v4(mac)).unwrap().last_active, 0.0);

    // A never-observed enrolled device carries no liveness claim at all.
    let mac2 = [0, 0, 0, 0, 0, 51];
    dir.apply_device_event(EnrolledDeviceEvent::Updated {
        old: None,
        new: enrolled(Uuid::new_v4(), mac2, None, None),
    });
    let entry2 = dir.entry_by_mac(&v4(mac2)).unwrap();
    assert_eq!(entry2.last_active, 0.0);
    assert!(!entry2.is_online());
}

#[test]
fn enrolled_static_displaces_arp_owner() {
    let dir = directory(&[]);
    let ip = ipv4("10.0.0.9");

    dir.apply_discovery_event(discovery(Some([0, 0, 0, 0, 0, 2]), IpAddr::V4(ip)));
    assert_eq!(dir.entry_by_ipv4(&ip).unwrap().ipv4_source, Some(AddressSourceV4::Arp));

    // Enrolling a static binding afterwards takes the address over.
    let id = Uuid::new_v4();
    dir.apply_device_event(EnrolledDeviceEvent::Updated {
        old: None,
        new: enrolled(id, [0, 0, 0, 0, 0, 1], Some("nas"), Some(ip)),
    });

    let owner = dir.entry_by_ipv4(&ip).unwrap();
    assert_eq!(owner.device_id, Some(id));
    assert_eq!(owner.ipv4_source, Some(AddressSourceV4::Static));
    assert_eq!(dir.entry_by_mac(&v4([0, 0, 0, 0, 0, 2])).unwrap().ipv4, None);
}

#[test]
fn neighbor_discovery_does_not_displace_dhcpv6_of_another_device() {
    let dir = directory(&[]);
    let ip = ipv6("fd00::1");

    dir.apply_ipv6_event(ipv6_allocated(
        [0, 0, 0, 0, 0, 1],
        vec![(ip, IPv6AssignSource::Dhcpv6)],
        None,
    ));
    dir.apply_discovery_event(neighbor(Some([0, 0, 0, 0, 0, 2]), ip));

    let owner = dir.entry_by_ipv6(&ip).unwrap();
    assert_eq!(owner.mac, Some(v4([0, 0, 0, 0, 0, 1])));
    assert_eq!(owner.ipv6_addrs.get(&ip), Some(&AddressSourceV6::Dhcpv6));
    assert!(dir.entry_by_mac(&v4([0, 0, 0, 0, 0, 2])).unwrap().ipv6_addrs.is_empty());
}

#[test]
fn slaac_address_moves_between_entries() {
    let dir = directory(&[]);
    let ip = ipv6("fd00::2");

    dir.apply_ipv6_event(ipv6_allocated(
        [0, 0, 0, 0, 0, 1],
        vec![(ip, IPv6AssignSource::Slaac)],
        None,
    ));
    dir.apply_discovery_event(neighbor(Some([0, 0, 0, 0, 0, 2]), ip));

    // Equal evidence (neighbor observation is SLAAC-tagged): latest wins.
    let owner = dir.entry_by_ipv6(&ip).unwrap();
    assert_eq!(owner.mac, Some(v4([0, 0, 0, 0, 0, 2])));
    assert!(dir.entry_by_mac(&v4([0, 0, 0, 0, 0, 1])).unwrap().ipv6_addrs.is_empty());
}

// ── IPv6 sets and AAAA priority ──────────────────────────────────────

#[test]
fn ipv6_allocated_expired_flush() {
    let dir = directory(&[]);
    let a = ipv6("2001:db8:1::10");
    let b = ipv6("2001:db8:1::20");
    let mac = [0, 0, 0, 0, 0, 2];

    dir.apply_ipv6_event(ipv6_allocated(mac, vec![(a, IPv6AssignSource::Dhcpv6)], None));
    assert!(dir.entry_by_ipv6(&a).is_some());

    dir.apply_ipv6_event(IPv6AssignEvent::Expired(IPv6AssignInfo {
        iface_name: "lan0".to_string(),
        mac: v4(mac),
        ips: ipv6_addrs(vec![(a, IPv6AssignSource::Dhcpv6)]),
        device_id: None,
    }));
    assert!(dir.entry_by_ipv6(&a).is_none());

    dir.apply_ipv6_event(ipv6_flush(
        mac,
        vec![(a, IPv6AssignSource::Dhcpv6), (b, IPv6AssignSource::Slaac)],
    ));
    let entry = dir.entry_by_ipv6(&b).unwrap();
    assert_eq!(entry.ipv6_addrs.len(), 2);

    // Flush with an empty set wipes the device's addresses.
    dir.apply_ipv6_event(ipv6_flush(mac, vec![]));
    assert!(dir.entry_by_ipv6(&a).is_none());
    assert!(dir.entry_by_ipv6(&b).is_none());
}

#[test]
fn preferred_ipv6_prefers_managed_sources() {
    let dir = directory(&[]);
    let slaac = ipv6("2001:db8:1::1");
    let dhcpv6 = ipv6("2001:db8:1::2");
    let mac = [0, 0, 0, 0, 0, 3];

    dir.apply_ipv6_event(ipv6_allocated(mac, vec![(slaac, IPv6AssignSource::Slaac)], None));
    assert_eq!(dir.entry_by_mac(&v4(mac)).unwrap().preferred_ipv6(), Some(slaac));

    dir.apply_ipv6_event(ipv6_allocated(mac, vec![(dhcpv6, IPv6AssignSource::Dhcpv6)], None));
    assert_eq!(dir.entry_by_mac(&v4(mac)).unwrap().preferred_ipv6(), Some(dhcpv6));
}

#[test]
fn enrolled_suffix_upgrades_address_to_static() {
    let id = Uuid::new_v4();
    let mut device = enrolled(id, [0, 0, 0, 0, 0, 4], None, None);
    device.ipv6 = Some(ipv6("::abcd")); // PD host suffix

    let dir = directory(&[device]);
    let assigned = ipv6("2001:db8:99:1::abcd");

    dir.apply_ipv6_event(ipv6_allocated(
        [0, 0, 0, 0, 0, 4],
        vec![(assigned, IPv6AssignSource::Dhcpv6)],
        Some(id),
    ));
    let entry = dir.entry_by_device_id(&id).unwrap();
    assert_eq!(entry.ipv6_addrs.get(&assigned), Some(&AddressSourceV6::Static));
    assert_eq!(entry.preferred_ipv6(), Some(assigned));
}

// ── multi-anchor / MAC-less ──────────────────────────────────────────

#[test]
fn mac_less_discovery_creates_ip_anchored_entry_then_mac_absorbs() {
    let dir = directory(&[]);
    let ip = ipv4("10.0.0.9");

    // L3 observation without a MAC: anonymous IP-anchored entry.
    dir.apply_discovery_event(discovery(None, IpAddr::V4(ip)));
    let anon = dir.entry_by_ipv4(&ip).unwrap();
    assert_eq!(anon.mac, None);
    assert_eq!(anon.ipv4_source, Some(AddressSourceV4::Arp));

    // A DHCP ACK for the same IP anchors it to the MAC; the address
    // moves and the anonymous entry no longer owns it.
    dir.apply_ipv4_event(ipv4_allocated([0, 0, 0, 0, 0, 8], ip, None, None));
    let entry = dir.entry_by_ipv4(&ip).unwrap();
    assert_eq!(entry.mac, Some(v4([0, 0, 0, 0, 0, 8])));
}

#[test]
fn mac_less_observation_attaches_to_existing_ip_owner() {
    let dir = directory(&[]);
    let ip = ipv4("10.0.0.10");

    dir.apply_ipv4_event(ipv4_allocated([0, 0, 0, 0, 0, 1], ip, None, None));
    dir.apply_discovery_event(discovery(None, IpAddr::V4(ip)));

    // Attached to the existing owner (no duplicate entry created).
    dir.rebuild_snapshot();
    assert_eq!(dir.snapshot().entries.len(), 1);
}

// ── enrolled device events ───────────────────────────────────────────

#[test]
fn device_deleted_keeps_observations_but_drops_identity() {
    let id = Uuid::new_v4();
    let device = enrolled(id, [0, 0, 0, 0, 0, 5], Some("cam"), Some(ipv4("10.0.0.20")));
    let dir = directory(&[device]);

    dir.apply_ipv6_event(ipv6_allocated(
        [0, 0, 0, 0, 0, 5],
        vec![(ipv6("fd00::5"), IPv6AssignSource::Slaac)],
        Some(id),
    ));

    dir.apply_device_event(EnrolledDeviceEvent::Deleted {
        old: enrolled(id, [0, 0, 0, 0, 0, 5], Some("cam"), Some(ipv4("10.0.0.20"))),
    });

    let entry = dir.entry_by_mac(&v4([0, 0, 0, 0, 0, 5])).unwrap();
    assert_eq!(entry.device_id, None);
    assert_eq!(entry.display_name, None);
    assert!(dir.entry_by_hostname("cam").is_none());
    assert!(dir.entry_by_ipv4(&ipv4("10.0.0.20")).is_none()); // static released
    assert!(dir.entry_by_ipv6(&ipv6("fd00::5")).is_some()); // observation kept
}

// ── GC and snapshot ──────────────────────────────────────────────────

#[test]
fn sweep_removes_idle_anonymous_entries_only() {
    let id = Uuid::new_v4();
    let dir = directory(&[enrolled(id, [0, 0, 0, 0, 0, 6], None, None)]);
    dir.apply_discovery_event(discovery(Some([0, 0, 0, 0, 0, 7]), IpAddr::V4(ipv4("10.0.0.30"))));

    // Age the anonymous entry past the TTL.
    let anon_mac = v4([0, 0, 0, 0, 0, 7]);
    let anon_id = dir.entry_by_mac(&anon_mac).unwrap().entry_id;
    dir.update_entry(&anon_id, |e| e.last_active -= ANONYMOUS_TTL_MS + 1.0);

    assert!(dir.sweep_expired(get_f64_timestamp()));
    assert!(dir.entry_by_mac(&anon_mac).is_none());
    assert!(dir.entry_by_device_id(&id).is_some()); // enrolled stays
}

#[test]
fn snapshot_reflects_live_tables_after_rebuild() {
    let dir = directory(&[]);
    let ip = ipv4("10.0.0.40");
    dir.apply_ipv4_event(ipv4_allocated([0, 0, 0, 0, 0, 9], ip, Some("tv"), None));
    dir.rebuild_snapshot();

    let snapshot = dir.snapshot();
    assert_eq!(snapshot.entries.len(), 1);
    assert_eq!(snapshot.by_hostname.get("tv").unwrap().ipv4, Some(ip));
    assert_eq!(snapshot.by_ipv4.get(&ip).unwrap().hostname.as_deref(), Some("tv"));
    assert!(snapshot.ipv6_sets_by_device_id().is_empty());
}

#[test]
fn is_online_requires_lease_dhcpv6_or_recent_activity() {
    let dir = directory(&[]);
    let mac = [0, 0, 0, 0, 0, 11];

    // SLAAC-only, freshly observed: online via last_active.
    dir.apply_ipv6_event(ipv6_allocated(
        mac,
        vec![(ipv6("fd00::1"), IPv6AssignSource::Slaac)],
        None,
    ));
    assert!(dir.entry_by_mac(&v4(mac)).unwrap().is_online());

    // Stale last_active + SLAAC-only: offline.
    let id = dir.entry_by_mac(&v4(mac)).unwrap().entry_id;
    dir.update_entry(&id, |e| e.last_active -= ONLINE_WINDOW_MS + 1.0);
    assert!(!dir.entry_by_mac(&v4(mac)).unwrap().is_online());

    // A DHCPv6 address alone keeps it online.
    dir.update_entry(&id, |e| {
        e.ipv6_addrs.insert(ipv6("fd00::2"), AddressSourceV6::Dhcpv6);
    });
    assert!(dir.entry_by_mac(&v4(mac)).unwrap().is_online());
}

#[test]
fn enrolled_static_config_never_observed_is_offline() {
    let dir = directory(&[]);
    let device_id = Uuid::new_v4();
    let mac = [0, 0, 0, 0, 0, 13];
    let ip = ipv4("10.0.0.13");

    // A binding with a configured static IPv4 for a device that has never
    // appeared on the LAN: the config is inventory, never liveness.
    dir.apply_device_event(EnrolledDeviceEvent::Updated {
        old: None,
        new: enrolled(device_id, mac, Some("ghost"), Some(ip)),
    });

    let entry = dir.entry_by_mac(&v4(mac)).unwrap();
    assert_eq!(entry.ipv4, Some(ip));
    assert_eq!(entry.ipv4_source, Some(AddressSourceV4::Static));
    assert_eq!(entry.last_active, 0.0, "never observed");
    assert!(!entry.is_online(), "static config alone must not read online");
}

#[test]
fn arp_address_alone_is_not_liveness() {
    let dir = directory(&[]);
    let mac = [0, 0, 0, 0, 0, 12];
    let ip = ipv4("10.0.0.12");

    // The device answered one ARP scan, then went silent: the observed
    // address stays as inventory but must not keep it "online".
    dir.apply_discovery_event(discovery(Some(mac), IpAddr::V4(ip)));
    let id = dir.entry_by_mac(&v4(mac)).unwrap().entry_id;
    dir.backdate_last_active_for_test(&id, get_f64_timestamp() - ONLINE_WINDOW_MS - 1.0);

    let entry = dir.entry_by_mac(&v4(mac)).unwrap();
    assert_eq!(entry.ipv4, Some(ip));
    assert!(!entry.is_online(), "lingering ARP IPv4 is not liveness");

    // An unexpired DHCPv4 lease is a valid liveness signal.
    dir.update_entry(&id, |e| {
        e.dhcp_lease = Some(DhcpLeaseTimes {
            ip,
            last_request: get_f64_timestamp(),
            expires: get_f64_timestamp() + 3_600_000.0,
        })
    });
    assert!(dir.entry_by_mac(&v4(mac)).unwrap().is_online());

    // ...an expired one is not.
    dir.update_entry(&id, |e| {
        e.dhcp_lease = Some(DhcpLeaseTimes {
            ip,
            last_request: get_f64_timestamp(),
            expires: get_f64_timestamp() - 1.0,
        })
    });
    assert!(!dir.entry_by_mac(&v4(mac)).unwrap().is_online());
}

// ── change-event emission ────────────────────────────────────────────

fn directory_with_outlet() -> (Arc<LanDeviceDirectory>, tokio::sync::mpsc::Receiver<LanDeviceEvent>)
{
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let directory =
        LanDeviceDirectory::from_devices([], Some(LanDeviceEventSender::new_for_test(tx)));
    (directory, rx)
}

// Test-only extensions of the directory: helpers that exist purely for
// tests live here (cfg(test)-gated file) instead of the production impl.
impl LanDeviceDirectory {
    fn update_entry(&self, id: &Uuid, update: impl FnOnce(&mut LanDeviceEntry)) {
        update(self.write().edit(*id));
    }

    /// Clock control: backdates an entry's liveness. `last_active`-only
    /// changes emit no events.
    fn backdate_last_active_for_test(&self, id: &Uuid, ts: f64) {
        self.update_entry(id, |e| e.last_active = ts);
    }
}

fn drain(rx: &mut tokio::sync::mpsc::Receiver<LanDeviceEvent>) -> Vec<LanDeviceEvent> {
    let mut events = Vec::new();
    while let Ok(event) = rx.try_recv() {
        events.push(event);
    }
    events
}

#[test]
fn emission_announces_creation_then_addresses_on_first_allocation() {
    let (dir, mut rx) = directory_with_outlet();
    let mac = [0, 0, 0, 0, 0, 9];

    dir.apply_ipv4_event(ipv4_allocated(mac, ipv4("10.0.0.9"), None, None));

    let events = drain(&mut rx);
    assert_eq!(events.len(), 2, "creation + first address: {events:?}");
    assert_eq!(events[0].change, LanDeviceChange::Identity);
    assert_eq!(events[0].mac, Some(v4(mac)));
    assert_eq!(events[1].change, LanDeviceChange::Addresses);
    assert_eq!(events[1].mac, Some(v4(mac)));
}

#[test]
fn emission_first_allocation_with_device_id_carries_it_on_addresses() {
    let (dir, mut rx) = directory_with_outlet();
    let mac = [0, 0, 0, 0, 0, 11];
    let device_id = Uuid::new_v4();

    // Regression: the enrolled identity must bind before the address commit,
    // so the `Addresses` event already carries the device_id DDNS filters
    // on (a `None` here would drop the first-allocation DDNS trigger until
    // the periodic full sync bails it out).
    dir.apply_ipv4_event(ipv4_allocated(mac, ipv4("10.0.0.11"), None, Some(device_id)));

    let events = drain(&mut rx);
    assert_eq!(events.len(), 3, "{events:?}");
    assert_eq!(events[0].change, LanDeviceChange::Identity);
    assert_eq!(events[0].device_id, None);
    assert_eq!(events[1].change, LanDeviceChange::Identity);
    assert_eq!(events[1].device_id, Some(device_id));
    assert_eq!(events[2].change, LanDeviceChange::Addresses);
    assert_eq!(events[2].device_id, Some(device_id));
}

#[test]
fn emission_silent_on_repeat_allocation_and_last_active_only_refresh() {
    let (dir, mut rx) = directory_with_outlet();
    let mac = [0, 0, 0, 0, 0, 9];
    let ip = ipv4("10.0.0.9");

    dir.apply_ipv4_event(ipv4_allocated(mac, ip, None, None));
    assert_eq!(drain(&mut rx).len(), 2);

    // Same lease observed again: no observable field moved.
    dir.apply_ipv4_event(ipv4_allocated(mac, ip, None, None));
    assert!(drain(&mut rx).is_empty());
}

#[test]
fn emission_identity_on_hostname_reclaim_without_address_change() {
    let (dir, mut rx) = directory_with_outlet();
    let mac = [0, 0, 0, 0, 0, 9];
    let ip = ipv4("10.0.0.9");

    dir.apply_ipv4_event(ipv4_allocated(mac, ip, Some("phone"), None));
    drain(&mut rx);

    // Same address, new DHCP hostname: only Identity moves.
    dir.apply_ipv4_event(ipv4_allocated(mac, ip, Some("phone2"), None));
    let events = drain(&mut rx);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].change, LanDeviceChange::Identity);
    assert_eq!(events[0].mac, Some(v4(mac)));
}

#[test]
fn emission_addresses_on_ipv6_source_tag_upgrade() {
    let (dir, mut rx) = directory_with_outlet();
    let mac = [0, 0, 0, 0, 0, 9];
    let addr = ipv6("fd00::1");

    dir.apply_ipv6_event(ipv6_allocated(mac, vec![(addr, IPv6AssignSource::Slaac)], None));
    drain(&mut rx);

    // Same address re-observed as DHCPv6: the source tag (AAAA priority)
    // is observable, so `Addresses` fires again.
    dir.apply_ipv6_event(ipv6_allocated(mac, vec![(addr, IPv6AssignSource::Dhcpv6)], None));
    let events = drain(&mut rx);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].change, LanDeviceChange::Addresses);
}

#[test]
fn emission_removed_on_anonymous_gc() {
    let (dir, mut rx) = directory_with_outlet();
    let mac = [0, 0, 0, 0, 0, 30];

    dir.apply_discovery_event(discovery(Some(mac), IpAddr::V4(ipv4("10.0.0.30"))));
    drain(&mut rx);

    let future = get_f64_timestamp() + ANONYMOUS_TTL_MS + 1.0;
    assert!(dir.sweep_expired(future));

    let events = drain(&mut rx);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].change, LanDeviceChange::Removed);
    assert_eq!(events[0].mac, Some(v4(mac)));
    assert!(events[0].device_id.is_none());
}

// ── device_id anchor conflicts ──────────────────────────────────────

/// Split fixture: an enrolled identity stranded on a stale shell, plus a
/// live anonymous entry holding the new NIC's observations.
fn anchor_conflict_fixture(
    dir: &Arc<LanDeviceDirectory>,
    device_id: Uuid,
    mac1: [u8; 6],
    mac2: [u8; 6],
) {
    dir.apply_device_event(EnrolledDeviceEvent::Updated {
        old: None,
        new: enrolled(device_id, mac1, Some("nas"), None),
    });
    dir.apply_discovery_event(discovery(Some(mac2), IpAddr::V4(ipv4("10.0.0.2"))));
}

#[test]
fn runtime_claim_reanchors_device_id_from_idle_owner() {
    let (dir, mut rx) = directory_with_outlet();
    let device_id = Uuid::new_v4();
    let mac1 = [0, 0, 0, 0, 0, 1];
    let mac2 = [0, 0, 0, 0, 0, 2];
    anchor_conflict_fixture(&dir, device_id, mac1, mac2);
    drain(&mut rx);

    let shell = dir.entry_by_mac(&v4(mac1)).unwrap();
    dir.backdate_last_active_for_test(
        &shell.entry_id,
        get_f64_timestamp() - DEVICE_ID_REANCHOR_IDLE_MS - 100_000.0,
    );

    // DHCP on the new NIC carries the enrolled identity; the address set
    // does not change (already observed), so only identity events fire.
    dir.apply_ipv4_event(ipv4_allocated(mac2, ipv4("10.0.0.2"), Some("nas"), Some(device_id)));

    let events = drain(&mut rx);
    assert!(
        events.iter().any(|e| e.change == LanDeviceChange::Identity && e.device_id.is_none()),
        "shell strip: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e.change == LanDeviceChange::Identity && e.device_id == Some(device_id)),
        "claimant bind: {events:?}"
    );
    assert!(!events.iter().any(|e| e.change == LanDeviceChange::Addresses), "{events:?}");

    let entry = dir.entry_by_device_id(&device_id).unwrap();
    assert_eq!(entry.mac, Some(v4(mac2)));
    assert_eq!(entry.hostname.as_deref(), Some("nas"));
    assert!(entry.hostname_from_enroll, "enrolled hostname follows the identity");
    assert_eq!(dir.entry_by_hostname("nas").unwrap().entry_id, entry.entry_id);
    assert_eq!(dir.entry_by_mac(&v4(mac1)).unwrap().device_id, None);
}

#[test]
fn runtime_claim_keeps_active_owner() {
    let (dir, mut rx) = directory_with_outlet();
    let device_id = Uuid::new_v4();
    let mac1 = [0, 0, 0, 0, 0, 1];
    let mac2 = [0, 0, 0, 0, 0, 2];
    anchor_conflict_fixture(&dir, device_id, mac1, mac2);
    // The owner is genuinely active via a fresh device-side observation
    // (a config push no longer counts as liveness): first anchor wins.
    dir.apply_discovery_event(discovery(Some(mac1), IpAddr::V4(ipv4("10.0.0.1"))));
    drain(&mut rx);

    dir.apply_ipv4_event(ipv4_allocated(mac2, ipv4("10.0.0.2"), None, Some(device_id)));

    assert_eq!(dir.entry_by_device_id(&device_id).unwrap().mac, Some(v4(mac1)));
    assert_eq!(dir.entry_by_mac(&v4(mac2)).unwrap().device_id, None);
    assert!(drain(&mut rx).is_empty(), "no observable field moved");
}

#[test]
fn enrollment_event_resolves_split_immediately() {
    let (dir, mut rx) = directory_with_outlet();
    let device_id = Uuid::new_v4();
    let mac1 = [0, 0, 0, 0, 0, 1];
    let mac2 = [0, 0, 0, 0, 0, 2];
    anchor_conflict_fixture(&dir, device_id, mac1, mac2);
    drain(&mut rx);

    // DB re-bind MAC_1 -> MAC_2 while the MAC_2 entry already exists: the
    // identity must land on the address-holding entry at once — no idle
    // gate, the user's explicit setting is the highest authority.
    dir.apply_device_event(EnrolledDeviceEvent::Updated {
        old: Some(enrolled(device_id, mac1, Some("nas"), None)),
        new: enrolled(device_id, mac2, Some("nas"), None),
    });

    let events = drain(&mut rx);
    assert!(
        events
            .iter()
            .any(|e| e.change == LanDeviceChange::Identity && e.device_id == Some(device_id)),
        "{events:?}"
    );

    let entry = dir.entry_by_device_id(&device_id).unwrap();
    assert_eq!(entry.mac, Some(v4(mac2)));
    assert_eq!(
        entry.ipv4,
        Some(ipv4("10.0.0.2")),
        "identity and observed addresses must share one entry"
    );
    assert_eq!(dir.entry_by_hostname("nas").unwrap().entry_id, entry.entry_id);
    assert_eq!(dir.entry_by_mac(&v4(mac1)).unwrap().device_id, None);
}

#[test]
fn transfer_to_discovered_mac_releases_the_old_static_address() {
    let a = [2, 0, 0, 0, 0, 1];
    let b = [2, 0, 0, 0, 0, 2];
    let c = [2, 0, 0, 0, 0, 3];
    let old_ip = ipv4("10.0.0.1");
    let observed = ipv4("10.0.0.2");
    let lease = ipv6("fd00::a");
    let neighbor_ip = ipv6("fd00::b");
    let static6 = ipv6("fd00::c");
    for replacement in [None, Some(ipv4("10.0.0.4"))] {
        let id = Uuid::new_v4();
        let mut old = enrolled(id, a, Some("nas"), Some(old_ip));
        old.ipv6 = Some(ipv6("::c"));
        let dir = directory(std::slice::from_ref(&old));
        dir.apply_ipv6_event(ipv6_allocated(
            a,
            vec![(lease, IPv6AssignSource::Dhcpv6), (static6, IPv6AssignSource::Dhcpv6)],
            None,
        ));
        dir.apply_discovery_event(neighbor(Some(a), neighbor_ip));
        dir.apply_discovery_event(discovery(Some(b), observed.into()));
        dir.rebuild_snapshot();
        let before = dir.snapshot();
        let target = before.by_mac[&v4(b)].entry_id;
        dir.apply_device_event(EnrolledDeviceEvent::Updated {
            old: Some(old),
            new: enrolled(id, b, Some("nas"), replacement),
        });

        let shell = dir.entry_by_mac(&v4(a)).unwrap();
        assert_eq!((shell.device_id, shell.ipv4, shell.ipv4_source), (None, None, None));
        assert_eq!(shell.ipv6_addrs[&lease], AddressSourceV6::Dhcpv6);
        assert_eq!(shell.ipv6_addrs[&neighbor_ip], AddressSourceV6::Slaac);
        assert!(dir.entry_by_ipv6(&static6).is_none());
        assert!(dir.entry_by_ipv4(&old_ip).is_none());
        let new = dir.entry_by_device_id(&id).unwrap();
        assert_eq!(new.entry_id, target);
        assert_eq!(new.ipv4, replacement.or(Some(observed)));
        assert_eq!(dir.entry_by_ipv4(&observed).is_some(), replacement.is_none());

        if replacement.is_some() {
            // Reclaim before the transfer has even been published.
            dir.apply_discovery_event(discovery(Some(c), old_ip.into()));
        } else {
            dir.rebuild_snapshot();
            assert!(!dir.snapshot().by_ipv4.contains_key(&old_ip));
            dir.apply_ipv4_event(ipv4_allocated(c, old_ip, None, None));
        }
        let claimant = dir.entry_by_ipv4(&old_ip).unwrap();
        assert_eq!(claimant.mac, Some(v4(c)));
        dir.rebuild_snapshot();
        let after = dir.snapshot();
        assert!(Arc::ptr_eq(&after.by_ipv4[&old_ip], &claimant));
        assert!(Arc::ptr_eq(&after.by_ipv4[&new.ipv4.unwrap()], &new));
        assert!(Arc::ptr_eq(&after.by_device_id[&id], &new));
        assert!(Arc::ptr_eq(&after.by_ipv6[&lease], &shell));
        assert!(Arc::ptr_eq(&after.by_ipv6[&neighbor_ip], &shell));
        assert!(!after.by_ipv6.contains_key(&static6));
        assert_eq!(after.by_ipv4.len(), 2);
        assert_eq!(before.by_ipv4[&old_ip].device_id, Some(id));
    }
}

#[test]
fn transfer_keeps_observed_ipv4_on_the_original_mac() {
    let a = [2, 0, 0, 0, 0, 1];
    let b = [2, 0, 0, 0, 0, 2];
    let ip = ipv4("10.0.0.1");
    for source in [AddressSourceV4::Arp, AddressSourceV4::Lease] {
        let id = Uuid::new_v4();
        let dir = directory(&[enrolled(id, a, None, None)]);
        dir.apply_discovery_event(discovery(Some(a), ip.into()));
        if source == AddressSourceV4::Lease {
            dir.apply_ipv4_event(ipv4_allocated(a, ip, None, None));
        }
        dir.apply_discovery_event(neighbor(Some(b), ipv6("fd00::2")));
        dir.apply_device_event(EnrolledDeviceEvent::Updated {
            old: None,
            new: enrolled(id, b, None, None),
        });
        dir.rebuild_snapshot();
        let owner = dir.entry_by_ipv4(&ip).unwrap();
        assert_eq!(
            (owner.mac, owner.ipv4_source, owner.device_id),
            (Some(v4(a)), Some(source), None)
        );
        assert_eq!(dir.snapshot().by_device_id[&id].mac, Some(v4(b)));
    }
}

#[test]
fn enrollment_does_not_steal_mac_owned_by_another_device() {
    let (dir, mut rx) = directory_with_outlet();
    let device1 = Uuid::new_v4();
    let device2 = Uuid::new_v4();
    let mac1 = [0, 0, 0, 0, 0, 1];
    let mac2 = [0, 0, 0, 0, 0, 2];

    dir.apply_device_event(EnrolledDeviceEvent::Updated {
        old: None,
        new: enrolled(device1, mac1, None, None),
    });
    dir.apply_device_event(EnrolledDeviceEvent::Updated {
        old: None,
        new: enrolled(device2, mac2, None, None),
    });
    drain(&mut rx);

    // Contradictory binding (device1 -> mac2, already device2's MAC): the
    // second device's entry must not be disturbed.
    dir.apply_device_event(EnrolledDeviceEvent::Updated {
        old: Some(enrolled(device1, mac1, None, None)),
        new: enrolled(device1, mac2, None, None),
    });

    assert_eq!(dir.entry_by_device_id(&device2).unwrap().mac, Some(v4(mac2)));
    assert_eq!(dir.entry_by_device_id(&device1).unwrap().device_id, Some(device1));
}

#[test]
fn stripped_shell_is_eventually_gc_ed() {
    let (dir, mut rx) = directory_with_outlet();
    let device_id = Uuid::new_v4();
    let mac1 = [0, 0, 0, 0, 0, 1];
    let mac2 = [0, 0, 0, 0, 0, 2];
    anchor_conflict_fixture(&dir, device_id, mac1, mac2);
    drain(&mut rx);

    let shell = dir.entry_by_mac(&v4(mac1)).unwrap();
    dir.backdate_last_active_for_test(
        &shell.entry_id,
        get_f64_timestamp() - DEVICE_ID_REANCHOR_IDLE_MS - 100_000.0,
    );
    dir.apply_ipv4_event(ipv4_allocated(mac2, ipv4("10.0.0.2"), None, Some(device_id)));
    drain(&mut rx);

    // The degraded shell is anonymous and idle: the sweep collects it, the
    // identity-holding entry survives.
    let future = get_f64_timestamp() + ANONYMOUS_TTL_MS + 1.0;
    assert!(dir.sweep_expired(future));
    assert!(dir.entry_by_mac(&v4(mac1)).is_none());
    assert!(dir.entry_by_device_id(&device_id).is_some());

    let events = drain(&mut rx);
    assert!(
        events.iter().any(|e| e.change == LanDeviceChange::Removed && e.mac == Some(v4(mac1))),
        "{events:?}"
    );
}

// ── ARP presence trail & DHCP lease clock ───────────────────────────

/// One ARP scan interval in milliseconds (profile-dependent; tests reference
/// the same constant the directory folds with).
fn scan_interval_ms() -> f64 {
    LAND_ARP_SCAN_INTERVAL as f64
}

#[test]
fn arp_presence_unit_bucketing() {
    let mut presence = ArpPresence::default();
    let t0 = 1_000_000_000_000.0;

    // Never seen: all absent.
    assert_eq!(presence.series(t0), vec![false; 24]);

    presence.mark_seen(t0);
    presence.mark_seen(t0 + 1.0); // same bucket: idempotent
    let series = presence.series(t0);
    assert_eq!(series.iter().filter(|&&b| b).count(), 1);
    assert!(series[23], "newest bucket: {series:?}");

    // A gap of three buckets: two absent slots in between.
    presence.mark_seen(t0 + scan_interval_ms() * 3.0);
    let series = presence.series(t0 + scan_interval_ms() * 3.0);
    assert_eq!(series.iter().filter(|&&b| b).count(), 2, "{series:?}");
    assert!(series[23] && series[20], "{series:?}");

    // Silence for ten buckets: the trail stays wall-clock aligned, the
    // newest slots read absent.
    let series = presence.series(t0 + scan_interval_ms() * 13.0);
    assert!(series[10] && series[13], "{series:?}");
    assert!(!series[23], "{series:?}");
}

#[test]
fn arp_presence_unit_full_window_reset() {
    let mut presence = ArpPresence::default();
    let t0 = 2_000_000_000_000.0;
    presence.mark_seen(t0);

    // More than a full window later: the old trail is gone entirely.
    presence.mark_seen(t0 + scan_interval_ms() * 30.0);
    let series = presence.series(t0 + scan_interval_ms() * 30.0);
    assert_eq!(series.iter().filter(|&&b| b).count(), 1, "{series:?}");
    assert!(series[23]);
}

#[test]
fn arp_presence_marked_only_by_arp_source() {
    let dir = directory(&[]);
    let mac = [0, 0, 0, 0, 0, 41];

    // ND observation: creates the entry but must not mark ARP presence.
    dir.apply_discovery_event(neighbor(Some(mac), ipv6("fd00::41")));
    let entry = dir.entry_by_mac(&v4(mac)).unwrap();
    assert_eq!(entry.arp_last_seen, None);
    assert_eq!(entry.arp_presence.series(get_f64_timestamp()), vec![false; 24]);

    // An ARP answer marks both.
    dir.apply_discovery_event(discovery(Some(mac), IpAddr::V4(ipv4("10.0.0.41"))));
    let entry = dir.entry_by_mac(&v4(mac)).unwrap();
    assert!(entry.arp_last_seen.is_some());
    assert!(entry.arp_presence.series(get_f64_timestamp())[23]);
}

#[test]
fn dhcp_lease_clock_recorded_and_renewed_silently() {
    let (dir, mut rx) = directory_with_outlet();
    let mac = [0, 0, 0, 0, 0, 42];
    let ip = ipv4("10.0.0.42");

    dir.apply_ipv4_event(ipv4_allocated_with_lease(mac, ip, None, None, 3600));
    drain(&mut rx); // creation + first address events

    let entry = dir.entry_by_ipv4(&ip).unwrap();
    let lease = entry.dhcp_lease.expect("lease clock recorded");
    assert_eq!(lease.ip, ip);
    assert!((lease.expires - lease.last_request - 3_600_000.0).abs() < 1.0);

    // Renewal: same IP, no observable field moves → silent.
    std::thread::sleep(std::time::Duration::from_millis(20));
    dir.apply_ipv4_event(ipv4_allocated_with_lease(mac, ip, None, None, 3600));
    assert!(drain(&mut rx).is_empty(), "renewal must be silent");

    let entry = dir.entry_by_ipv4(&ip).unwrap();
    let renewed = entry.dhcp_lease.unwrap();
    assert!(renewed.last_request >= lease.last_request);
    assert!(renewed.expires >= lease.expires);
}

#[test]
fn dhcp_lease_clock_cleared_only_for_matching_ip() {
    let dir = directory(&[]);
    let mac = [0, 0, 0, 0, 0, 43];
    let ip1 = ipv4("10.0.0.43");
    let ip2 = ipv4("10.0.0.44");

    dir.apply_ipv4_event(ipv4_allocated_with_lease(mac, ip1, None, None, 3600));
    // The device moves to a new address; the old lease then expires.
    dir.apply_ipv4_event(ipv4_allocated_with_lease(mac, ip2, None, None, 3600));
    dir.apply_ipv4_event(ipv4_expired(mac, ip1, None));
    let entry = dir.entry_by_mac(&v4(mac)).unwrap();
    assert_eq!(entry.dhcp_lease.map(|l| l.ip), Some(ip2), "newer clock survives");

    // Expiry of the current address clears it.
    dir.apply_ipv4_event(ipv4_expired(mac, ip2, None));
    let entry = dir.entry_by_mac(&v4(mac)).unwrap();
    assert_eq!(entry.dhcp_lease, None);
}

#[test]
fn unassigned_enrollment_does_not_seed_or_retain_an_active_binding() {
    let mac = [2, 0, 0, 0, 0, 7];
    let bound = enrolled(Uuid::new_v4(), mac, Some("office"), Some(ipv4("10.0.0.7")));
    let mut unbound = bound.clone();
    unbound.lan_network_id = None;
    let dir = directory(&[unbound.clone()]);
    assert!(dir.entry_by_mac(&v4(mac)).is_none());
    dir.apply_device_event(EnrolledDeviceEvent::Updated {
        old: Some(unbound.clone()),
        new: bound.clone(),
    });
    assert_eq!(dir.entry_by_mac(&v4(mac)).unwrap().device_id, Some(bound.id));
    dir.apply_device_event(EnrolledDeviceEvent::Updated { old: Some(bound), new: unbound });
    let entry = dir.entry_by_mac(&v4(mac)).unwrap();
    assert!(entry.device_id.is_none());
    assert!(entry.ipv4.is_none());
}

/// Run with `cargo test -p landscape-core --release --lib directory_scaling -- --ignored --nocapture`.
/// Time only synchronous directory work, without the projection's debounce or event channels.
#[test]
#[ignore = "manual directory scaling measurement"]
fn directory_scaling() {
    use std::time::Instant;

    for n in [1024_u32, 4096, 16384] {
        let dir = directory(&[]);
        let mac = |i: u32| [2, 0, 0, 0, (i >> 8) as u8, i as u8];
        let ip = |i: u32| Ipv4Addr::from(0x0a00_0000 + i);
        for i in 0..n {
            dir.apply_ipv4_event(ipv4_allocated(mac(i), ip(i), Some(&format!("host-{i}")), None));
            dir.apply_ipv6_event(ipv6_allocated(
                mac(i),
                vec![(Ipv6Addr::from(u128::from(i) + 1), IPv6AssignSource::Slaac)],
                None,
            ));
        }
        let start = Instant::now();
        dir.rebuild_snapshot();
        let initial = start.elapsed();
        assert_eq!(dir.snapshot().entries.len(), n as usize);

        let start = Instant::now();
        for _ in 0..10 {
            for i in 0..n {
                dir.apply_discovery_event(discovery(Some(mac(i)), IpAddr::V4(ip(i))));
            }
        }
        let arp = start.elapsed();
        let start = Instant::now();
        dir.rebuild_snapshot();
        let refresh = start.elapsed();

        let mut sparse = Duration::ZERO;
        for i in 0..20 {
            dir.apply_discovery_event(discovery(Some(mac(i)), IpAddr::V4(ip(i))));
            let start = Instant::now();
            dir.rebuild_snapshot();
            sparse += start.elapsed();
        }
        let future = get_f64_timestamp() + ANONYMOUS_TTL_MS + 1.0;
        let start = Instant::now();
        assert!(dir.sweep_expired(future));
        let gc = start.elapsed();
        let start = Instant::now();
        dir.rebuild_snapshot();
        let publish_gc = start.elapsed();
        assert!(dir.snapshot().entries.is_empty());
        eprintln!(
            "n={n} initial={initial:?} arp_10x={arp:?} refresh={refresh:?} sparse={:?} gc={gc:?} publish_gc={publish_gc:?}",
            sparse / 20
        );
    }
}

// ── Live and published ownership ─────────────────────────────────────

#[test]
fn changing_a_lease_releases_the_old_key_and_ignores_late_expiry() {
    let (dir, mut rx) = directory_with_outlet();
    let mac = [2, 0, 0, 0, 0, 1];
    let first = ipv4("10.0.0.1");
    let second = ipv4("10.0.0.2");
    let third = ipv4("10.0.0.3");
    dir.apply_ipv4_event(ipv4_allocated(mac, first, Some("phone"), None));
    dir.rebuild_snapshot();
    let old = dir.snapshot();
    dir.apply_ipv4_event(ipv4_allocated(mac, second, Some("phone"), None));
    let held = dir.entry_by_ipv4(&second).unwrap();
    dir.apply_ipv4_event(ipv4_allocated(mac, third, Some("phone"), None));
    drain(&mut rx);

    assert!(dir.entry_by_ipv4(&first).is_none());
    assert!(dir.entry_by_ipv4(&second).is_none());
    dir.apply_ipv4_event(ipv4_expired(mac, second, Some("phone")));
    assert!(drain(&mut rx).is_empty());
    let current = dir.entry_by_hostname("phone").unwrap();
    assert_eq!(current.ipv4, Some(third));
    assert!(Arc::ptr_eq(&current, &dir.entry_by_ipv4(&third).unwrap()));
    assert!(Arc::ptr_eq(&old, &dir.snapshot()));

    dir.rebuild_snapshot();
    let new = dir.snapshot();
    assert_eq!(new.by_ipv4.len(), 1);
    assert!(Arc::ptr_eq(&current, &new.by_ipv4[&third]));
    assert_eq!(old.by_hostname["phone"].ipv4, Some(first));
    assert_eq!(held.ipv4, Some(second));
}

#[test]
fn dhcp_cannot_rename_or_expire_an_enrolled_hostname_and_static_ipv4() {
    let (dir, mut rx) = directory_with_outlet();
    let mac = [2, 0, 0, 0, 0, 2];
    let ip = ipv4("10.0.0.2");
    dir.apply_device_event(EnrolledDeviceEvent::Updated {
        old: None,
        new: enrolled(Uuid::new_v4(), mac, Some("München"), Some(ip)),
    });
    dir.rebuild_snapshot();
    drain(&mut rx);
    dir.apply_ipv4_event(ipv4_allocated_with_lease(mac, ip, Some("visitor"), None, 3600));
    assert!(dir.entry_by_hostname("visitor").is_none());
    assert!(dir.entry_by_hostname("münchen").unwrap().hostname_from_enroll);
    dir.apply_ipv4_event(ipv4_expired(mac, ip, Some("MÜNCHEN")));
    let entry = dir.entry_by_hostname("xn--mnchen-3ya").unwrap();
    assert_eq!(entry.ipv4_source, Some(AddressSourceV4::Static));
    assert!(entry.dhcp_lease.is_none());
    assert!(drain(&mut rx).is_empty());
    dir.rebuild_snapshot();
    assert!(Arc::ptr_eq(&entry, &dir.snapshot().by_ipv4[&ip]));
}

#[test]
fn replay_moves_static_keys_even_without_an_old_config_and_respects_mac_conflicts() {
    let mac1 = [2, 0, 0, 0, 0, 1];
    let mac2 = [2, 0, 0, 0, 0, 2];
    let mac3 = [2, 0, 0, 0, 0, 3];
    let ip = ipv4("10.0.0.1");
    let next_ip = ipv4("10.0.0.2");
    let id = Uuid::new_v4();
    let other = Uuid::new_v4();
    let dir = directory(&[enrolled(id, mac1, None, Some(ip)), enrolled(other, mac3, None, None)]);
    let moved = enrolled(id, mac2, None, Some(next_ip));
    dir.apply_device_event(EnrolledDeviceEvent::Updated { old: None, new: moved.clone() });
    assert!(dir.entry_by_mac(&v4(mac1)).is_none());
    assert!(dir.entry_by_ipv4(&ip).is_none());
    dir.apply_device_event(EnrolledDeviceEvent::Updated {
        old: Some(moved),
        new: enrolled(id, mac3, None, Some(next_ip)),
    });
    assert_eq!(dir.entry_by_mac(&v4(mac2)).unwrap().device_id, Some(id));
    assert_eq!(dir.entry_by_mac(&v4(mac3)).unwrap().device_id, Some(other));
    dir.rebuild_snapshot();
    let snap = dir.snapshot();
    assert_eq!(snap.by_mac.len(), 2);
    assert_eq!(snap.by_ipv4.len(), 1);
    assert_eq!(snap.by_device_id[&id].mac, Some(v4(mac2)));
    assert_eq!(snap.by_mac[&v4(mac3)].device_id, Some(other));
}

#[test]
fn replacement_binding_hides_old_device_id_and_ignores_delayed_delete() {
    let mac = [2, 0, 0, 0, 0, 1];
    let old = enrolled(Uuid::new_v4(), mac, Some("old"), None);
    let new = enrolled(Uuid::new_v4(), mac, Some("new"), None);
    let dir = directory(std::slice::from_ref(&old));
    dir.apply_device_event(EnrolledDeviceEvent::Updated { old: None, new: new.clone() });
    assert!(dir.entry_by_device_id(&old.id).is_none());
    dir.apply_device_event(EnrolledDeviceEvent::Deleted { old: old.clone() });
    assert_eq!(dir.entry_by_device_id(&new.id).unwrap().hostname.as_deref(), Some("new"));
    dir.rebuild_snapshot();
    let snap = dir.snapshot();
    assert_eq!(snap.by_device_id.len(), 1);
    assert!(Arc::ptr_eq(&snap.by_device_id[&new.id], &snap.by_hostname["new"]));

    // A subsequent move of the old identity cannot reuse the rebound MAC.
    let moved = enrolled(old.id, [2, 0, 0, 0, 0, 2], None, None);
    dir.apply_device_event(EnrolledDeviceEvent::Updated { old: Some(old), new: moved });
    assert_eq!(dir.entry_by_mac(&v4(mac)).unwrap().device_id, Some(new.id));
}

#[test]
fn flush_creating_a_new_entry_does_not_report_device_activity() {
    let mac = [2, 0, 0, 0, 0, 5];
    let dir = directory(&[]);
    dir.apply_ipv6_event(ipv6_flush(mac, vec![(ipv6("fd00::5"), IPv6AssignSource::Slaac)]));
    let entry = dir.entry_by_mac(&v4(mac)).unwrap();
    assert_eq!(entry.last_active, 0.0);
    assert!(!entry.is_online());
}

#[test]
fn anonymous_flush_survives_gc_without_refreshing_device_activity() {
    let mac = [2, 0, 0, 0, 0, 5];
    let addr = ipv6("fd00::5");
    let dir = directory(&[]);
    let flush = || ipv6_flush(mac, vec![(addr, IPv6AssignSource::Dhcpv6)]);
    dir.apply_ipv6_event(flush());
    dir.rebuild_snapshot();
    let entry = dir.entry_by_ipv6(&addr).unwrap();
    assert_eq!(entry.last_active, 0.0);
    assert!(entry.is_online());
    let next_gc = get_f64_timestamp() + GC_INTERVAL_SECS as f64 * 1000.0;
    assert!(!dir.sweep_expired(next_gc));
    assert!(dir.entry_by_ipv6(&addr).is_some());
    assert!(!dir.sweep_expired(entry.last_nonempty_flush + ANONYMOUS_TTL_MS));
    assert!(dir.sweep_expired(entry.last_nonempty_flush + ANONYMOUS_TTL_MS + 1.0));
    assert!(dir.entry_by_ipv6(&addr).is_none());
    dir.rebuild_snapshot();
    assert!(dir.snapshot().entries.is_empty());

    // A refresh also protects a previously seen but long idle device.
    dir.apply_discovery_event(neighbor(Some(mac), addr));
    let id = dir.entry_by_mac(&v4(mac)).unwrap().entry_id;
    dir.backdate_last_active_for_test(&id, 1.0);
    dir.apply_ipv6_event(flush());
    assert!(!dir.sweep_expired(next_gc));
    assert_eq!(dir.entry_by_ipv6(&addr).unwrap().last_active, 1.0);
    dir.update_entry(&id, |e| e.last_nonempty_flush = 2.0);
    dir.apply_ipv6_event(ipv6_flush(mac, vec![]));
    assert!(dir.entry_by_ipv6(&addr).is_none());
    assert!(!dir.entry_by_mac(&v4(mac)).unwrap().is_online());
    assert!(dir.sweep_expired(next_gc));
}

#[test]
fn reverse_key_swaps_publish_the_same_owners_as_live_lookups() {
    let dir = directory(&[]);
    let a = [2, 0, 0, 0, 0, 1];
    let b = [2, 0, 0, 0, 0, 2];
    let one = (ipv4("10.0.0.1"), ipv6("fd00::1"), "one");
    let two = (ipv4("10.0.0.2"), ipv6("fd00::2"), "two");
    let bind = |mac, (ip, v6, name)| {
        dir.apply_ipv4_event(ipv4_allocated(mac, ip, Some(name), None));
        dir.apply_ipv6_event(ipv6_flush(mac, vec![(v6, IPv6AssignSource::Dhcpv6)]));
    };
    bind(a, one);
    bind(b, two);
    dir.rebuild_snapshot();
    bind(a, two);
    bind(b, one);
    let live = dir.entry_by_hostname("one").unwrap();
    assert_eq!(live.mac, Some(v4(b)));
    assert!(Arc::ptr_eq(&live, &dir.entry_by_ipv6(&one.1).unwrap()));
    dir.rebuild_snapshot();
    let snap = dir.snapshot();
    for (mac, (ip, v6, name)) in [(a, two), (b, one)] {
        let entry = &snap.by_mac[&v4(mac)];
        assert!(Arc::ptr_eq(entry, &snap.by_ipv4[&ip]));
        assert!(Arc::ptr_eq(entry, &snap.by_ipv6[&v6]));
        assert!(Arc::ptr_eq(entry, &snap.by_hostname[name]));
        assert!(Arc::ptr_eq(entry, &snap.entries[&entry.entry_id]));
    }
}

#[test]
fn sweeping_dirty_and_published_entries_allows_reclaim_before_publication() {
    let (dir, mut rx) = directory_with_outlet();
    let enrolled_id = Uuid::new_v4();
    dir.apply_device_event(EnrolledDeviceEvent::Updated {
        old: None,
        new: enrolled(enrolled_id, [2, 0, 0, 0, 0, 0], Some("keep"), None),
    });
    let ip = ipv4("10.0.0.1");
    let addr = ipv6("fd00::1");
    let mac = [2, 0, 0, 0, 0, 1];
    dir.apply_ipv4_event(ipv4_allocated(mac, ip, Some("phone"), None));
    dir.apply_discovery_event(neighbor(Some(mac), addr));
    let original = dir.entry_by_ipv4(&ip).unwrap().entry_id;
    dir.backdate_last_active_for_test(&original, 1.0);
    dir.rebuild_snapshot();
    let old = dir.snapshot();
    let other = [2, 0, 0, 0, 0, 2];
    dir.apply_discovery_event(discovery(Some(other), IpAddr::V4(ipv4("10.0.0.2"))));
    let other_id = dir.entry_by_mac(&v4(other)).unwrap().entry_id;
    dir.backdate_last_active_for_test(&other_id, 1.0);
    drain(&mut rx);
    assert!(!dir.sweep_expired(ANONYMOUS_TTL_MS + 1.0));
    assert!(dir.sweep_expired(ANONYMOUS_TTL_MS + 2.0));
    assert!(!dir.sweep_expired(ANONYMOUS_TTL_MS + 2.0));
    let removed = drain(&mut rx);
    assert_eq!(removed.len(), 2);
    assert!(removed.iter().all(|e| e.change == LanDeviceChange::Removed));
    assert!(dir.entry_by_ipv4(&ip).is_none());
    assert!(dir.entry_by_ipv6(&addr).is_none());
    assert!(dir.entry_by_hostname("phone").is_none());
    assert!(dir.entry_by_mac(&v4(other)).is_none());

    dir.apply_ipv4_event(ipv4_allocated(mac, ip, Some("phone"), None));
    let replacement = dir.entry_by_ipv4(&ip).unwrap();
    assert_ne!(replacement.entry_id, original);
    dir.rebuild_snapshot();
    let snap = dir.snapshot();
    assert_eq!(snap.entries.len(), 2);
    assert!(snap.by_ipv6.is_empty());
    assert_eq!(old.by_ipv6[&addr].entry_id, original);
    assert!(Arc::ptr_eq(&replacement, &snap.by_hostname["phone"]));
    assert!(Arc::ptr_eq(&snap.by_device_id[&enrolled_id], &snap.by_hostname["keep"]));
}

#[tokio::test(start_paused = true)]
async fn event_hub_lag_repairs_ipv6_while_enrollment_retries_independently() {
    use landscape_common::database::error::DbError;
    use landscape_common::event::hub::EventHub;
    use tokio::sync::{broadcast::error::RecvError, mpsc};
    use tokio::time::{Instant, timeout};

    let hub = EventHub::new();
    let devices = hub.enrolled_device_sender();
    let ipv6_tx = hub.ipv6_sender();
    let outlet = hub.lan_device_sender();
    let handle = hub.spawn();
    let device_rx = handle.subscribe_device();
    let ipv6_rx = handle.subscribe_ipv6_assign();
    let mut probe = handle.subscribe_device();
    let mut probe6 = handle.subscribe_ipv6_assign();
    let mut dispatched = handle.subscribe_device();
    let mut dispatched6 = handle.subscribe_ipv6_assign();
    let a = [2, 0, 0, 0, 0, 1];
    let b = [2, 0, 0, 0, 0, 2];
    let id = Uuid::new_v4();
    let old_ip = ipv4("10.0.0.1");
    let new_ip = ipv4("10.0.0.3");
    let old = enrolled(id, a, Some("old"), Some(old_ip));
    let new = enrolled(id, a, Some("new"), Some(new_ip));
    let deleted = enrolled(Uuid::new_v4(), b, Some("deleted"), None);
    let old6 = ipv6("fd00::1");
    let new6 = ipv6("fd01::1");
    let updated = IPv6AssignInfo {
        iface_name: "lan0".into(),
        mac: v4(a),
        ips: vec![Ipv6AssignAddress::dhcpv6(new6)],
        device_id: None,
    };

    // Only the witness readers drain. The two projection readers and
    // probes miss both important events, retaining 64 unrelated events.
    let mut filler = enrolled(Uuid::new_v4(), [2; 6], None, None);
    filler.lan_network_id = None;
    for i in 0..66 {
        let event = match i {
            0 => EnrolledDeviceEvent::Updated { old: Some(old.clone()), new: new.clone() },
            1 => EnrolledDeviceEvent::Deleted { old: deleted.clone() },
            _ => EnrolledDeviceEvent::Updated { old: None, new: filler.clone() },
        };
        devices.send(event).await.unwrap();
        dispatched.recv().await.unwrap();
        let event = match i {
            0 => IPv6AssignEvent::Flush(updated.clone()),
            1 => ipv6_flush(b, vec![]),
            _ => ipv6_flush([2; 6], vec![]),
        };
        ipv6_tx.send(event).await.unwrap();
        dispatched6.recv().await.unwrap();
    }
    assert!(matches!(probe.recv().await, Err(RecvError::Lagged(2))));
    assert!(matches!(probe6.recv().await, Err(RecvError::Lagged(2))));

    let dir = LanDeviceDirectory::new(
        vec![old, deleted.clone()],
        outlet,
        device_rx,
        handle.subscribe_ipv4_assign(),
        ipv6_rx,
        handle.subscribe_lan_discovery(),
    );
    dir.apply_ipv6_event(ipv6_flush(b, vec![(old6, IPv6AssignSource::Dhcpv6)]));
    dir.rebuild_snapshot();
    let before = dir.snapshot();
    let mut watch = dir.subscribe_watch();
    let wait = Duration::from_secs(5);
    // A gap predating registration must still be repaired.
    timeout(wait, watch.changed()).await.unwrap().unwrap();
    assert!(dir.snapshot().by_ipv6.contains_key(&old6));
    let (report, mut attempts) = mpsc::unbounded_channel();
    let fail = std::sync::atomic::AtomicBool::new(true);
    dir.set_resync_provider(move |sources| {
        report.send((sources, Instant::now())).unwrap();
        let first = sources.devices && fail.swap(false, std::sync::atomic::Ordering::Relaxed);
        let state = DirectoryResync {
            devices: vec![new.clone()],
            ipv6: vec![updated.clone()],
            ..Default::default()
        };
        async move {
            if first { Err(DbError::Internal("temporarily offline".into())) } else { Ok(state) }
        }
    });
    let enrollment = LaggedSources { devices: true, ..Default::default() };
    let ipv6 = LaggedSources { ipv6: true, ..Default::default() };
    let (one, first) = timeout(wait, attempts.recv()).await.unwrap().unwrap();
    let (two, _) = attempts.try_recv().unwrap();
    assert!([one, two].contains(&enrollment));
    assert!([one, two].contains(&ipv6));
    // NAT6 sees a repaired snapshot while the enrollment store is offline.
    timeout(wait, watch.changed()).await.unwrap().unwrap();
    let partial = dir.snapshot();
    assert_eq!(partial.by_device_id[&id].ipv4, Some(old_ip));
    assert!(!partial.by_ipv6.contains_key(&old6));
    assert_eq!(partial.ipv6_sets_by_device_id()[&id], [new6].into());
    assert!(attempts.try_recv().is_err());

    timeout(wait, watch.changed()).await.unwrap().unwrap();
    let (retried, second) = attempts.try_recv().unwrap();
    assert_eq!(retried, enrollment);
    assert!(attempts.try_recv().is_err());
    assert!(second - first >= Duration::from_secs(1));
    let snap = dir.snapshot();
    assert_eq!(snap.by_device_id.len(), 1);
    assert!(!snap.by_device_id.contains_key(&deleted.id));
    assert!(!snap.by_ipv4.contains_key(&old_ip));
    assert!(!snap.by_ipv6.contains_key(&old6));
    assert!(!snap.by_hostname.contains_key("old"));
    assert_eq!(snap.by_device_id[&id].entry_id, before.by_device_id[&id].entry_id);
    assert!(Arc::ptr_eq(&snap.by_ipv4[&new_ip], &snap.by_hostname["new"]));
    assert!(Arc::ptr_eq(&snap.by_ipv6[&new6], &dir.entry_by_device_id(&id).unwrap()));
    assert_eq!(snap.ipv6_sets_by_device_id()[&id], [new6].into());
    assert_eq!(before.by_ipv6[&old6].device_id, Some(deleted.id));
}

#[tokio::test(start_paused = true)]
async fn in_flight_reload_cannot_overwrite_a_newer_assignment() {
    use tokio::sync::{broadcast, mpsc, oneshot};
    use tokio::time::timeout;

    let (tx, rx) = broadcast::channel(1);
    let (out, _events) = mpsc::channel(16);
    let mac = [2; 6];
    let old = ipv4("10.0.0.1");
    let new = ipv4("10.0.0.2");
    for _ in 0..2 {
        tx.send(ipv4_allocated(mac, old, None, None)).unwrap();
    }
    let dir = LanDeviceDirectory::new(
        vec![],
        LanDeviceEventSender::new_for_test(out),
        EnrolledDeviceEventReader::new(broadcast::channel(1).1),
        IPv4AssignEventReader::new(rx),
        IPv6AssignEventReader::new(broadcast::channel(1).1),
        LanDiscoveryEventReader::new(broadcast::channel(1).1),
    );
    let mut watch = dir.subscribe_watch();
    let (started, mut attempts) = mpsc::unbounded_channel();
    dir.set_resync_provider(move |sources| {
        assert!(sources.ipv4);
        let (release, gate) = oneshot::channel();
        started.send(release).unwrap();
        async move {
            gate.await.unwrap();
            Ok(DirectoryResync::default())
        }
    });
    let wait = Duration::from_secs(2);
    let stale = timeout(wait, attempts.recv()).await.unwrap().unwrap();
    watch.borrow_and_update();
    tx.send(ipv4_allocated(mac, new, None, None)).unwrap();
    timeout(wait, watch.changed()).await.unwrap().unwrap();
    assert!(dir.snapshot().by_ipv4.contains_key(&new));
    // The stale empty result must be cancelled. A second, fresh empty
    // result really does withdraw the lease.
    assert!(stale.send(()).is_err());
    let fresh = timeout(wait, attempts.recv()).await.unwrap().unwrap();
    assert!(dir.entry_by_ipv4(&new).is_some());
    assert!(!watch.has_changed().unwrap());
    fresh.send(()).unwrap();
    timeout(wait, watch.changed()).await.unwrap().unwrap();
    assert!(dir.snapshot().by_ipv4.is_empty());
}

#[test]
fn lease_recovery_replaces_dhcp_names_after_a_missed_expiry_and_keeps_enrolled_names() {
    let guest = [2; 6];
    let bound = [3; 6];
    let old = ipv4("10.0.0.1");
    let new = ipv4("10.0.0.2");
    let reserved = ipv4("10.0.0.3");
    let dir = directory(&[enrolled(Uuid::new_v4(), bound, Some("nas"), Some(reserved))]);
    dir.apply_ipv4_event(ipv4_allocated_with_lease(guest, old, Some("phone"), None, 60));
    dir.rebuild_snapshot();
    let before = dir.snapshot();
    let lease = |mac, ip| {
        let IPv4AssignEvent::Allocated(info) = ipv4_allocated_with_lease(mac, ip, None, None, 3600)
        else {
            unreachable!()
        };
        (get_f64_timestamp(), info)
    };
    dir.restore(
        LaggedSources { ipv4: true, ..Default::default() },
        DirectoryResync {
            ipv4: vec![lease(guest, new), lease(bound, reserved)],
            ..Default::default()
        },
    );
    assert!(dir.entry_by_hostname("phone").is_none());
    assert!(dir.entry_by_ipv4(&new).unwrap().hostname.is_none());
    assert!(dir.entry_by_hostname("nas").unwrap().hostname_from_enroll);
    dir.rebuild_snapshot();
    let after = dir.snapshot();
    assert!(!after.by_hostname.contains_key("phone"));
    assert!(!after.by_ipv4.contains_key(&old));
    assert_eq!(after.by_ipv4[&new].mac, Some(v4(guest)));
    assert_eq!(after.by_hostname["nas"].ipv4_source, Some(AddressSourceV4::Static));
    assert_eq!(before.by_hostname["phone"].ipv4, Some(old));
}

#[tokio::test(start_paused = true)]
async fn concurrent_recovery_replays_dynamic_lease_after_static_binding_removal() {
    use resync::{Recovery, Source};
    use tokio::sync::broadcast::error::RecvError;
    use tokio::time::timeout;

    let mac = [2; 6];
    let old = ipv4("10.0.0.1");
    let ip = ipv4("10.0.0.2");
    let dir = directory(&[enrolled(Uuid::new_v4(), mac, Some("old"), Some(old))]);
    let IPv4AssignEvent::Allocated(lease) =
        ipv4_allocated_with_lease(mac, ip, Some("phone"), None, 3600)
    else {
        unreachable!()
    };
    dir.set_resync_provider(move |sources| {
        let lease = lease.clone();
        async move {
            let mut state = DirectoryResync::default();
            if sources.devices {
                // The store has deleted the binding, but responds after DHCP.
                tokio::time::sleep(Duration::from_millis(50)).await;
            } else {
                assert!(sources.ipv4);
                state.ipv4.push((get_f64_timestamp(), lease));
            }
            Ok(state)
        }
    });

    let mut recovery = Recovery::default();
    let mut alive = true;
    // Even an IPv4 read started before the enrollment gap must respect it.
    for source in [Source::Ipv4, Source::Devices] {
        recovery.receive(Err(RecvError::Lagged(1)), source, &mut alive, |()| unreachable!());
        recovery.start(&dir);
    }
    for expected in [Source::Devices, Source::Ipv4] {
        let (source, result) = timeout(Duration::from_secs(1), recovery.wait()).await.unwrap();
        assert_eq!(source, expected);
        assert!(recovery.complete(source, result, &dir));
        recovery.start(&dir);
    }
    assert!(!recovery.pending());
    dir.rebuild_snapshot();
    let snapshot = dir.snapshot();
    assert!(!snapshot.by_ipv4.contains_key(&old));
    assert!(!snapshot.by_hostname.contains_key("old"));
    let entry = &snapshot.by_ipv4[&ip];
    assert_eq!(entry.mac, Some(v4(mac)));
    assert_eq!(entry.ipv4_source, Some(AddressSourceV4::Lease));
    assert!(Arc::ptr_eq(entry, &snapshot.by_hostname["phone"]));
}

#[tokio::test(start_paused = true)]
async fn enrollment_lag_replays_live_ack_suppressed_by_a_deleted_static_binding() {
    use resync::{Recovery, Source};
    use tokio::sync::broadcast::error::RecvError;
    use tokio::time::timeout;

    let mac = [2; 6];
    let old = ipv4("10.0.0.1");
    let ip = ipv4("10.0.0.2");
    let dir = directory(&[enrolled(Uuid::new_v4(), mac, Some("old"), Some(old))]);
    let ack = ipv4_allocated_with_lease(mac, ip, Some("phone"), None, 3600);
    let IPv4AssignEvent::Allocated(lease) = ack.clone() else { unreachable!() };
    dir.set_resync_provider(move |sources| {
        let mut state = DirectoryResync::default();
        if sources.ipv4 {
            state.ipv4.push((get_f64_timestamp(), lease.clone()));
        }
        std::future::ready(Ok(state))
    });

    let mut recovery = Recovery::default();
    let mut alive = true;
    // Only enrollment missed an event. The live ACK arrives before the deletion is repaired.
    recovery.receive(Err(RecvError::Lagged(1)), Source::Devices, &mut alive, |()| unreachable!());
    recovery.start(&dir);
    recovery.receive(Ok(ack), Source::Ipv4, &mut alive, |event| dir.apply_ipv4_event(event));
    assert_eq!(dir.entry_by_hostname("old").unwrap().ipv4, Some(old));
    assert!(dir.entry_by_ipv4(&ip).is_none());
    assert!(dir.entry_by_hostname("phone").is_none());

    let (source, result) = timeout(Duration::from_secs(1), recovery.wait()).await.unwrap();
    assert_eq!(source, Source::Devices);
    assert!(recovery.complete(source, result, &dir));
    assert!(dir.entry_by_ipv4(&old).is_none());
    assert!(dir.entry_by_hostname("old").is_none());
    assert!(recovery.pending());

    recovery.start(&dir);
    let (source, result) = timeout(Duration::from_secs(1), recovery.wait()).await.unwrap();
    assert_eq!(source, Source::Ipv4);
    assert!(recovery.complete(source, result, &dir));
    assert!(!recovery.pending());
    dir.rebuild_snapshot();
    let snapshot = dir.snapshot();
    let entry = &snapshot.by_ipv4[&ip];
    assert_eq!(entry.mac, Some(v4(mac)));
    assert_eq!(entry.ipv4_source, Some(AddressSourceV4::Lease));
    assert!(Arc::ptr_eq(entry, &snapshot.by_hostname["phone"]));
}

#[tokio::test(start_paused = true)]
async fn discovery_reload_cannot_resurrect_a_lease_released_after_the_cached_scan() {
    use resync::{Recovery, Source};
    use tokio::sync::broadcast::error::RecvError;
    use tokio::time::timeout;

    let mac = [2; 6];
    let ip = ipv4("10.0.0.1");
    let other = ipv4("10.0.0.2");
    let dir = directory(&[enrolled(Uuid::new_v4(), mac, Some("nas"), None)]);
    let at = get_f64_timestamp() - 1_000.0;
    let IPv4AssignEvent::Allocated(lease) = ipv4_allocated_with_lease(mac, ip, None, None, 3600)
    else {
        unreachable!()
    };
    dir.restore(
        LaggedSources { ipv4: true, ..Default::default() },
        DirectoryResync {
            ipv4: vec![(at - 500.0, lease)],
            ..Default::default()
        },
    );
    dir.rebuild_snapshot();
    assert_eq!(dir.snapshot().by_hostname["nas"].ipv4, Some(ip));
    dir.set_resync_provider(move |sources| async move {
        assert!(sources.discovery);
        Ok(DirectoryResync {
            discovery: vec![
                discovery_at(Some(mac), ip.into(), at),
                discovery_at(Some([3; 6]), other.into(), at),
            ],
            ..Default::default()
        })
    });
    let mut recovery = Recovery::default();
    let mut alive = true;
    recovery.receive(
        Err(RecvError::Lagged(1)),
        Source::Discovery,
        &mut alive,
        |_: LanDiscoveryEvent| unreachable!(),
    );
    recovery.start(&dir);
    recovery.receive(Ok(ipv4_expired(mac, ip, None)), Source::Ipv4, &mut alive, |event| {
        dir.apply_ipv4_event(event);
    });
    // The in-flight read was cancelled. Its replacement still sees the
    // server's cached round, taken after the ACK but before the release.
    assert!(timeout(Duration::from_millis(1), recovery.wait()).await.is_err());
    recovery.start(&dir);
    let (source, result) = recovery.wait().await;
    assert!(recovery.complete(source, result, &dir));
    assert!(!recovery.pending());
    assert!(dir.entry_by_ipv4(&ip).is_none());
    assert!(dir.entry_by_ipv4(&other).is_some());
    let entry = dir.entry_by_hostname("nas").unwrap();
    assert_eq!(entry.ipv4, None);
    assert_eq!(entry.last_active, at - 500.0);
    dir.rebuild_snapshot();
    assert!(!dir.snapshot().by_ipv4.contains_key(&ip));
    assert_eq!(dir.snapshot().by_hostname["nas"].ipv4, None);

    // A real subsequent observation can still claim this address.
    dir.restore(
        LaggedSources { discovery: true, ..Default::default() },
        DirectoryResync {
            discovery: vec![discovery_at(Some(mac), ip.into(), get_f64_timestamp() + 1.0)],
            ..Default::default()
        },
    );
    assert_eq!(dir.entry_by_ipv4(&ip).unwrap().ipv4_source, Some(AddressSourceV4::Arp));
}

#[test]
fn newer_ipv6_activity_does_not_suppress_ipv4_discovery_recovery() {
    let dir = directory(&[]);
    let mac = [2; 6];
    let ip = ipv4("10.0.0.1");
    let ip6 = ipv6("fd00::1");
    let at = get_f64_timestamp() - 1_000.0;
    dir.apply_ipv6_event(ipv6_allocated(mac, vec![(ip6, IPv6AssignSource::Dhcpv6)], None));
    let active = dir.entry_by_ipv6(&ip6).unwrap().last_active;
    let mut reply = discovery_at(Some(mac), ip.into(), at);
    reply.iface_name = "older-lan".into();
    dir.restore(
        LaggedSources { discovery: true, ..Default::default() },
        DirectoryResync { discovery: vec![reply], ..Default::default() },
    );
    let entry = dir.entry_by_ipv4(&ip).unwrap();
    assert_eq!(entry.ipv4_source, Some(AddressSourceV4::Arp));
    assert_eq!(entry.arp_last_seen, Some(at));
    assert_eq!(entry.last_active, active);
    assert_eq!(entry.iface_name.as_deref(), Some("lan0"));
    assert!(Arc::ptr_eq(&entry, &dir.entry_by_ipv6(&ip6).unwrap()));

    // A later ARP move also outranks the old owner's ARP timestamp even
    // when that owner's IPv6 activity is newer than either scan.
    dir.restore(
        LaggedSources { discovery: true, ..Default::default() },
        DirectoryResync {
            discovery: vec![discovery_at(Some([3; 6]), ip.into(), at + 500.0)],
            ..Default::default()
        },
    );
    assert_eq!(dir.entry_by_ipv4(&ip).unwrap().mac, Some(v4([3; 6])));
}

#[test]
fn discovery_recovery_respects_newer_owners_and_missed_expiries() {
    let dir = directory(&[]);
    let mac = [2; 6];
    let lease_ip = ipv4("10.0.0.1");
    let moved_ip = ipv4("10.0.0.2");
    let at = get_f64_timestamp() - 1_000.0;
    dir.apply_ipv4_event(ipv4_allocated_with_lease(mac, lease_ip, None, None, 60));
    let id = dir.entry_by_mac(&v4(mac)).unwrap().entry_id;
    dir.backdate_last_active_for_test(&id, at - 500.0);
    dir.apply_discovery_event(discovery(Some([3; 6]), moved_ip.into()));
    // The lease snapshot is empty. Both answers precede the latest
    // information about their respective addresses.
    dir.restore(
        LaggedSources { ipv4: true, discovery: true, ..Default::default() },
        DirectoryResync {
            discovery: vec![
                discovery_at(Some(mac), lease_ip.into(), at),
                discovery_at(Some([4; 6]), moved_ip.into(), at),
            ],
            ..Default::default()
        },
    );
    assert!(dir.entry_by_ipv4(&lease_ip).is_none());
    assert_eq!(dir.entry_by_ipv4(&moved_ip).unwrap().mac, Some(v4([3; 6])));
}

#[test]
fn restored_leases_and_scan_answers_keep_their_observation_times() {
    let dir = directory(&[]);
    let mac = [2; 6];
    let ip = ipv4("10.0.0.1");
    let IPv4AssignEvent::Allocated(lease) =
        ipv4_allocated_with_lease(mac, ip, Some("camera"), None, 120)
    else {
        unreachable!()
    };
    let at = get_f64_timestamp() - ONLINE_WINDOW_MS - 1_000.0;
    dir.restore(
        LaggedSources { ipv4: true, discovery: true, ..Default::default() },
        DirectoryResync {
            ipv4: vec![(at + 500.0, lease)],
            discovery: vec![discovery_at(Some(mac), ip.into(), at)],
            ..Default::default()
        },
    );
    let entry = dir.entry_by_hostname("camera").unwrap();
    assert_eq!(entry.last_active, at + 500.0);
    assert_eq!(entry.arp_last_seen, Some(at));
    assert_eq!(entry.dhcp_lease.unwrap().expires, at + 120_500.0);
    assert_eq!(entry.ipv4_source, Some(AddressSourceV4::Lease));
    assert!(!entry.is_online());
}

#[tokio::test(start_paused = true)]
async fn projection_publishes_its_last_dirty_window_when_sources_close() {
    use tokio::sync::{broadcast, mpsc};

    let (tx, rx) = broadcast::channel(4);
    let (out, _events) = mpsc::channel(4);
    let dir = LanDeviceDirectory::new(
        vec![],
        LanDeviceEventSender::new_for_test(out),
        EnrolledDeviceEventReader::new(broadcast::channel(1).1),
        IPv4AssignEventReader::new(rx),
        IPv6AssignEventReader::new(broadcast::channel(1).1),
        LanDiscoveryEventReader::new(broadcast::channel(1).1),
    );
    let mut watch = dir.subscribe_watch();
    let ip = ipv4("10.0.0.7");
    tx.send(ipv4_allocated([2, 0, 0, 0, 0, 7], ip, None, None)).unwrap();
    drop(tx);
    tokio::time::timeout(Duration::from_secs(1), watch.changed()).await.unwrap().unwrap();
    assert!(dir.snapshot().by_ipv4.contains_key(&ip));
}

#[test]
fn flush_emits_one_clear_then_each_changed_address_with_the_bound_identity() {
    let (dir, mut rx) = directory_with_outlet();
    let mac = [2, 0, 0, 0, 0, 6];
    let device_id = Uuid::new_v4();
    let first = (ipv6("fd00::1"), IPv6AssignSource::Dhcpv6);
    let second = (ipv6("fd00::2"), IPv6AssignSource::Slaac);
    dir.apply_ipv6_event(ipv6_allocated(mac, vec![first, second], Some(device_id)));
    dir.rebuild_snapshot();
    drain(&mut rx);

    // A flush still clears and replays even when the final set is unchanged.
    // The duplicate within the replay has no observable effect.
    dir.apply_ipv6_event(ipv6_flush(mac, vec![first, first, second]));
    let events = drain(&mut rx);
    assert_eq!(events.len(), 3);
    assert!(events.iter().all(|event| {
        event.change == LanDeviceChange::Addresses && event.device_id == Some(device_id)
    }));
    dir.rebuild_snapshot();
    assert_eq!(dir.snapshot().by_ipv6.len(), 2);
}
