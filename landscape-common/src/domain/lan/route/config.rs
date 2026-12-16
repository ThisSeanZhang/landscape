use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::database::repository::LandscapeDBStore;
use crate::net::MacAddr;
use crate::route::{LanRouteInfo, LanRouteMode};
use crate::utils::id::gen_database_uuid;
use crate::utils::time::get_f64_timestamp;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct StaticRouteConfig {
    #[serde(default = "gen_database_uuid")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub id: Uuid,
    pub lan_network_id: Option<Uuid>,
    pub enable: bool,
    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub next_hop: IpAddr,
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub subnet: IpAddr,
    pub sub_prefix: u8,
}

impl StaticRouteConfig {
    pub fn to_lan_info(
        &self,
        ifindex: u32,
        vid: u16,
        iface_name: &str,
        mac: Option<MacAddr>,
    ) -> LanRouteInfo {
        LanRouteInfo {
            vid: (vid != 0).then_some(vid),
            ifindex,
            iface_name: iface_name.to_string(),
            iface_ip: self.subnet,
            mac,
            prefix: self.sub_prefix,
            mode: LanRouteMode::NextHop { next_hop_ip: self.next_hop },
        }
    }
}

impl LandscapeDBStore<Uuid> for StaticRouteConfig {
    fn get_id(&self) -> Uuid {
        self.id
    }
    fn get_update_at(&self) -> f64 {
        self.update_at
    }
    fn set_update_at(&mut self, ts: f64) {
        self.update_at = ts;
    }
}

impl crate::database::validator::ValidatableConfig for StaticRouteConfig {
    fn validate(&self) -> Result<(), crate::database::ServiceConfigError> {
        if self.next_hop.is_ipv4() != self.subnet.is_ipv4()
            || self.sub_prefix > if self.subnet.is_ipv4() { 32 } else { 128 }
        {
            return Err(
                crate::domain::lan::network::error::LanNetworkConfigError::InvalidRoute.into()
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    fn route() -> StaticRouteConfig {
        StaticRouteConfig {
            id: Uuid::new_v4(),
            lan_network_id: None,
            enable: true,
            update_at: 0.0,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 168, 50, 199)),
            subnet: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 0)),
            sub_prefix: 24,
        }
    }

    #[test]
    fn to_lan_info_uses_egress_iface_mac() {
        let mac = MacAddr::from([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let info = route().to_lan_info(7, 42, "lan0", Some(mac));

        assert_eq!(info.ifindex, 7);
        assert_eq!(info.vid, Some(42));
        assert_eq!(info.iface_name, "lan0");
        assert_eq!(info.iface_ip, IpAddr::V4(Ipv4Addr::new(10, 88, 0, 0)));
        assert_eq!(info.prefix, 24);
        assert_eq!(info.mac, Some(mac));
        assert_eq!(
            info.mode,
            LanRouteMode::NextHop {
                next_hop_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 50, 199))
            }
        );
    }

    #[test]
    fn to_lan_info_propagates_missing_mac() {
        let info = route().to_lan_info(7, 42, "lan0", None);
        assert_eq!(info.mac, None);
    }
}
