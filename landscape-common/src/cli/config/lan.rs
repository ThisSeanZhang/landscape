use std::{collections::HashMap, net::Ipv4Addr};

use crate::{
    domain::iface::{IfaceZoneType, VLAN_ID_MAX, VLAN_ID_MIN},
    domain::init::InitConfig,
    domain::lan::{
        dhcpv4::config::{DHCPv4ServerConfig, DHCPv4ServiceConfig},
        ipv6::{
            IPv6ServiceMode, LanIPv6ConfigV2, LanIPv6ServiceConfigV2, LanPrefixGroupConfig,
            PrefixParentSource, RaPrefixConfig,
            config::{default_lifetime, ra_flag_default},
        },
        network::{LanNetworkConfig, LanNetworkMemberConfig, LanNetworkMode, is_switch_iface},
    },
    domain::wan::ipv6_pd::DEFAULT_EXPECTED_PD_LEN,
    utils::id::gen_database_uuid,
};

use super::{
    ConfigCliArgs, ConfigCliError, DEFAULT_LAN_IP, LanIpv6Mode,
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
        if self.no_lan_dhcp {
            if self.lan_ip.is_some() {
                return Err(ConfigCliError::LanIpWithoutDhcp);
            }
            if self.lan_dhcp_range.is_some() {
                return Err(ConfigCliError::DhcpOptionWithoutDhcp("lan-dhcp-range"));
            }
            if self.lan_dhcp_lease.is_some() {
                return Err(ConfigCliError::DhcpOptionWithoutDhcp("lan-dhcp-lease"));
            }
        }
        if !self.lan_tagged_member.is_empty() && self.lan_vid.is_none() {
            return Err(ConfigCliError::MissingLanVid);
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
            source: Default::default(),
            update_at: now,
        });

        let mut seen = HashMap::new();
        let untagged = self.lan_member.iter().map(|name| (name, false));
        let tagged = self.lan_tagged_member.iter().map(|name| (name, true));
        for (member, tagged) in untagged.chain(tagged) {
            if let Some(previous) = seen.insert(member, tagged) {
                if previous != tagged {
                    return Err(ConfigCliError::ConflictingLanMember(member.clone()));
                }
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
                tagged,
                update_at: now,
            });
        }
        if !self.no_lan_dhcp {
            init.dhcpv4_services.push(self.build_dhcp_config(lan_network_id, now)?);
        }
        if let Some(LanIpv6Mode::Slaac) = self.lan_ipv6 {
            init.lan_ipv6s.push(LanIPv6ServiceConfigV2 {
                lan_network_id,
                enable: true,
                config: build_slaac_config(init)?,
                update_at: now,
            });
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
            None => default_dhcp_range(server_ip, network_mask),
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

fn build_slaac_config(init: &InitConfig) -> Result<LanIPv6ConfigV2, ConfigCliError> {
    let link = init
        .wan_links
        .first()
        .filter(|link| link.session.pd_active())
        .ok_or(ConfigCliError::MissingSlaacParent)?;
    let expected_pd_len_snapshot =
        link.session.pd.expected_pd_len.unwrap_or(DEFAULT_EXPECTED_PD_LEN);
    if expected_pd_len_snapshot >= 64 {
        return Err(ConfigCliError::InsufficientPdSpace);
    }
    let lifetime = default_lifetime();
    Ok(LanIPv6ConfigV2 {
        mode: IPv6ServiceMode::Slaac,
        ad_interval: lifetime,
        lifetime,
        ra_flag: ra_flag_default(),
        prefix_groups: vec![LanPrefixGroupConfig {
            group_id: "wan-pd".into(),
            parent: PrefixParentSource::Pd {
                link_id: link.id,
                depend_iface: link.section_iface_name().into(),
                expected_pd_len_snapshot,
            },
            // The first /64 (index 0) belongs to the WAN.
            ra: Some(RaPrefixConfig {
                pool_index: 1,
                preferred_lifetime: lifetime,
                valid_lifetime: lifetime * 2,
            }),
            na: None,
            pd: None,
        }],
        dhcpv6: None,
        rdnss_link_local_only: false,
    })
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

fn default_dhcp_range(server_ip: Ipv4Addr, network_mask: u8) -> (Ipv4Addr, Option<Ipv4Addr>) {
    let mask_bits = if network_mask == 0 { 0 } else { u32::MAX << (32 - network_mask) };
    let network = u32::from(server_ip) & mask_bits;
    let broadcast = network | !mask_bits;
    let start = if broadcast - network > 100 { network + 100 } else { network.saturating_add(2) };
    let gateway = u32::from(server_ip);
    // Preserve the usual pool when possible. Otherwise use the larger side of the gateway.
    if gateway < start {
        return (start.into(), None);
    }
    if broadcast - gateway > gateway - network {
        (gateway.saturating_add(1).into(), None)
    } else {
        (network.saturating_add(1).into(), Some(server_ip))
    }
}
