use std::{collections::HashSet, net::Ipv4Addr};

use crate::{
    domain::iface::{IfaceZoneType, VLAN_ID_MAX, VLAN_ID_MIN},
    domain::init::InitConfig,
    domain::lan::{
        dhcpv4::config::{DHCPv4ServerConfig, DHCPv4ServiceConfig},
        network::{LanNetworkConfig, LanNetworkMemberConfig, LanNetworkMode, is_switch_iface},
    },
    utils::id::gen_database_uuid,
};

use super::{
    ConfigCliArgs, ConfigCliError, DEFAULT_LAN_IP,
    generate::{external_iface, parse_ipv4_cidr},
};

impl ConfigCliArgs {
    pub(super) fn apply_lan_config(
        &self,
        init: &mut InitConfig,
        enabled: &[&str],
        now: f64,
    ) -> Result<(), ConfigCliError> {
        let Some(name) = &self.lan_name else {
            return Ok(());
        };
        if self.no_lan_dhcp && self.lan_ip.is_some() {
            return Err(ConfigCliError::LanIpWithoutDhcp);
        }
        let mode = match self.lan_vid {
            Some(vid @ VLAN_ID_MIN..=VLAN_ID_MAX) => LanNetworkMode::VlanFiltering { vid, pcp: 0 },
            Some(vid) => return Err(ConfigCliError::InvalidLanVid(vid)),
            None => LanNetworkMode::Interface { iface_name: name.clone(), create_bridge: true },
        };
        let lan_network_id = gen_database_uuid();
        init.lan_networks.push(LanNetworkConfig {
            id: lan_network_id,
            name: name.clone(),
            mode,
            enable_routing: enabled.contains(&"route-lan"),
            mac: None,
            update_at: now,
        });

        let mut seen = HashSet::new();
        for member in &self.lan_member {
            if !seen.insert(member) {
                continue;
            }
            let conflicts_with_lan =
                is_switch_iface(member) || (self.lan_vid.is_none() && member == name);
            if Some(member) == self.wan_iface.as_ref() || conflicts_with_lan {
                return Err(ConfigCliError::InvalidLanMember(member.clone()));
            }

            init.ifaces.push(external_iface(member, IfaceZoneType::Lan, now));
            init.lan_network_members.push(LanNetworkMemberConfig {
                lan_network_id,
                iface_name: member.clone(),
                tagged: false,
                update_at: now,
            });
        }
        if !self.no_lan_dhcp {
            init.dhcpv4_services.push(self.build_dhcp_config(lan_network_id, now)?);
        }
        Ok(())
    }

    fn build_dhcp_config(
        &self,
        lan_network_id: uuid::Uuid,
        now: f64,
    ) -> Result<DHCPv4ServiceConfig, ConfigCliError> {
        let (server_ip, network_mask) =
            parse_ipv4_cidr(self.lan_ip.as_deref().unwrap_or(DEFAULT_LAN_IP))?;
        let (ip_range_start, ip_range_end) = match &self.lan_dhcp_range {
            Some(range) => parse_dhcp_range(range)?,
            None => (default_dhcp_range_start(server_ip, network_mask), None),
        };

        let config = DHCPv4ServerConfig {
            ip_range_start,
            ip_range_end,
            server_ip_addr: server_ip,
            network_mask,
            address_lease_time: self.lan_dhcp_lease,
            custom_options: Vec::new(),
        };
        config.validate().map_err(|e| ConfigCliError::InvalidDhcpConfig(e.to_string()))?;

        Ok(DHCPv4ServiceConfig {
            lan_network_id,
            enable: true,
            config,
            update_at: now,
        })
    }
}

fn parse_dhcp_range(raw: &str) -> Result<(Ipv4Addr, Option<Ipv4Addr>), ConfigCliError> {
    let (start, end) = match raw.split_once('-') {
        Some((start, end)) => (start, Some(end)),
        None => (raw, None),
    };
    let start = start
        .trim()
        .parse::<Ipv4Addr>()
        .map_err(|_| ConfigCliError::InvalidDhcpRange(raw.to_string()))?;
    let end = match end {
        Some(end) => Some(
            end.trim()
                .parse::<Ipv4Addr>()
                .map_err(|_| ConfigCliError::InvalidDhcpRange(raw.to_string()))?,
        ),
        None => None,
    };
    Ok((start, end))
}

fn default_dhcp_range_start(server_ip: Ipv4Addr, network_mask: u8) -> Ipv4Addr {
    let mask_bits = if network_mask == 0 { 0 } else { u32::MAX << (32 - network_mask) };
    let network = u32::from(server_ip) & mask_bits;
    let broadcast = network | !mask_bits;
    let start = network.saturating_add(100);
    if start >= broadcast {
        Ipv4Addr::from(network.saturating_add(2))
    } else {
        Ipv4Addr::from(start)
    }
}
