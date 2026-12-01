use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneRequirement {
    WanOnly,
    LanOnly,
    WanOrPpp,
    LanOrUndefined,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceKind {
    RouteWan,
    DhcpV4,
    LanIpv6,
    RouteLan,
    WiFi,
    WanLink,
}

impl std::fmt::Display for ServiceKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RouteWan => write!(f, "Route WAN"),
            Self::DhcpV4 => write!(f, "DHCPv4"),
            Self::LanIpv6 => write!(f, "LAN IPv6"),
            Self::RouteLan => write!(f, "Route LAN"),
            Self::WiFi => write!(f, "WiFi"),
            Self::WanLink => write!(f, "WAN Link"),
        }
    }
}

pub trait ZoneAwareConfig {
    fn iface_name(&self) -> &str;
    fn zone_requirement() -> ZoneRequirement;
    fn service_kind() -> ServiceKind;
}
