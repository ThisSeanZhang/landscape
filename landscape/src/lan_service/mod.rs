pub mod lan_dhcp4_server;
pub mod lan_dhcp4_service;
pub mod lan_ipv6_server;
pub mod lan_ipv6_service;
pub mod lan_network_service;

use std::{collections::HashMap, sync::Arc};

use landscape_common::database::{error::DbError, store::ConfigStore};
use landscape_common::event::hub::{
    IPv4AssignInfo, IPv6AssignInfo, LanDiscoveryEvent, LanDiscoverySource,
};
use landscape_core::lan_device::{DirectoryResync, LaggedSources, LanDeviceDirectory};
use landscape_database::enrolled_device::repository::EnrolledDeviceRepository;

use self::lan_dhcp4_server::status::DhcpV4AssignStatus;
use self::lan_dhcp4_service::DHCPv4ServerManagerService;
use self::lan_ipv6_service::LanIPv6ManagerService;

/// Recover confirmed leases, static IPv6 bindings and observed addresses.
/// Offers and declined leases must stay out of the directory.
/// Keep only the read handles. Capturing whole services would keep the
/// directory's own EventHub inputs alive after shutdown.
pub fn install_directory_resync(
    directory: &LanDeviceDirectory,
    devices: EnrolledDeviceRepository,
    dhcp: &DHCPv4ServerManagerService,
    ipv6: &LanIPv6ManagerService,
) {
    let dhcp = dhcp.server_starter.iface_status_map.clone();
    let ipv6 = ipv6.status_map.clone();
    directory.set_resync_provider(move |sources| {
        let devices = devices.clone();
        let dhcp = dhcp.clone();
        let ipv6 = ipv6.clone();
        async move {
            let mut state = DirectoryResync::default();
            if sources.devices {
                state.devices = devices.list().await?;
            }
            if sources.ipv6 {
                // Do not hold a DashMap guard while waiting on a server.
                let servers: Vec<_> = ipv6.iter().map(|s| (*s.key(), s.value().clone())).collect();
                let mut assignments = HashMap::new();
                for (id, server) in servers {
                    let status = server.status.lock().await;
                    if !ipv6.get(&id).is_some_and(|s| Arc::ptr_eq(&s.status, &server.status)) {
                        return Err(DbError::Internal(
                            "LAN IPv6 server changed during reload".into(),
                        ));
                    }
                    status.visit_assignments(|mac, addr| {
                        assignments
                            .entry(mac)
                            .or_insert_with(|| IPv6AssignInfo {
                                iface_name: server.iface_name.clone(),
                                mac,
                                ips: vec![],
                                // The enrollment store owns identity during recovery.
                                device_id: None,
                            })
                            .ips
                            .push(addr);
                    });
                }
                state.ipv6 = assignments.into_values().collect();
            }
            if sources.ipv4 || sources.discovery {
                for status in dhcp.read().await.values() {
                    // This future runs on the projection task. A busy or
                    // poisoned DHCP mutex must not block other inputs.
                    let status = status.try_lock().map_err(|_| {
                        DbError::Internal("DHCPv4 server status unavailable during reload".into())
                    })?;
                    collect_ipv4(&status, sources, &mut state);
                }
            }
            Ok(state)
        }
    });
}

fn collect_ipv4(status: &DhcpV4AssignStatus, sources: LaggedSources, state: &mut DirectoryResync) {
    if sources.ipv4 {
        let elapsed = status.relative_boot_time.elapsed().as_secs();
        for (&mac, lease) in &status.offered_ip {
            let Some(secs) = lease.acked_lease_secs else { continue };
            if lease.relative_offer_time + u64::from(secs) <= elapsed {
                continue;
            }
            let at = status.boot_time + lease.relative_offer_time as f64 * 1000.0;
            state.ipv4.push((
                at,
                IPv4AssignInfo {
                    iface_name: status.iface_name.clone(),
                    mac,
                    ip: lease.ip,
                    hostname: lease.hostname.clone(),
                    device_id: None,
                    lease_time_secs: Some(secs),
                },
            ));
        }
    }
    if sources.discovery
        && let Some((observed_at, answers)) = &status.last_scan
    {
        state.discovery.extend(answers.iter().map(|item| LanDiscoveryEvent {
            iface_name: status.iface_name.clone(),
            mac: Some(item.mac),
            ip: item.ip.into(),
            source: LanDiscoverySource::Arp,
            observed_at: *observed_at,
        }));
    }
}

#[cfg(test)]
mod tests {
    use landscape_common::{domain::lan::dhcpv4::status::ArpScanInfoItem, net::MacAddr};

    use super::*;

    #[test]
    fn declined_lease_is_withdrawn_from_recovery_before_expiry() {
        let mut status = DhcpV4AssignStatus::init_for_test(Default::default());
        let mac = MacAddr::from([2; 6]);
        let ip = status.offer_ip(&mac, None).unwrap();
        assert!(status.ack_request(&mac, ip, Some("phone".into()), 3600));
        let sources = LaggedSources { ipv4: true, ..Default::default() };
        let mut state = DirectoryResync::default();
        assert_eq!(status.add_decline_ip(&MacAddr::from([3; 6]), ip), None);
        collect_ipv4(&status, sources, &mut state);
        assert_eq!(state.ipv4.len(), 1);

        assert_eq!(status.add_decline_ip(&mac, ip).as_deref(), Some("phone"));
        let mut state = DirectoryResync::default();
        collect_ipv4(&status, sources, &mut state);
        assert!(state.ipv4.is_empty());
    }

    #[test]
    fn directory_recovers_only_acknowledged_leases_and_the_original_scan_time() {
        let mut status = DhcpV4AssignStatus::init_for_test(Default::default());
        status.iface_name = "lan0".into();
        let mac = MacAddr::from([2; 6]);
        let ip = status.offer_ip(&mac, None).unwrap();
        status.last_scan = Some((123.0, Arc::new(vec![ArpScanInfoItem { mac, ip }])));
        let sources = LaggedSources { ipv4: true, discovery: true, ..Default::default() };
        let mut state = DirectoryResync::default();
        collect_ipv4(&status, sources, &mut state);
        assert!(state.ipv4.is_empty());
        assert_eq!(state.discovery.len(), 1);
        assert_eq!(state.discovery[0].observed_at, 123.0);
        assert_eq!(state.discovery[0].mac, Some(mac));

        assert!(status.ack_request(&mac, ip, Some("phone".into()), 3600));
        let mut state = DirectoryResync::default();
        collect_ipv4(&status, sources, &mut state);
        let (at, lease) = &state.ipv4[0];
        assert_eq!(
            *at,
            status.boot_time + status.offered_ip[&mac].relative_offer_time as f64 * 1000.0
        );
        assert_eq!(lease.ip, ip);
        assert_eq!(lease.hostname.as_deref(), Some("phone"));
        assert_eq!(lease.lease_time_secs, Some(3600));
        status.relative_boot_time -= std::time::Duration::from_secs(3601);
        let mut state = DirectoryResync::default();
        collect_ipv4(&status, sources, &mut state);
        assert!(state.ipv4.is_empty());
    }
}
