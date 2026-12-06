use crate::net::MacAddr;
use libc::{c_char, if_nametoindex};
use serde::{Deserialize, Serialize};
use std::ffi::CString;

pub mod api;
pub mod config;
pub mod error;
pub mod wifi;
pub mod zone;

pub use config::*;
pub use error::{IfaceConfigError, IfaceError, IfaceServiceError};
pub use zone::{ServiceKind, ZoneAwareConfig, ZoneRequirement};

/// 当前硬件状态结构体
#[derive(Debug, Serialize, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LandscapeInterface {
    #[serde(rename = "iface_name")]
    pub name: String,
    pub index: u32,
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>, nullable = false))]
    pub mac: Option<MacAddr>,
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>, nullable = false))]
    pub perm_mac: Option<MacAddr>,
    pub dev_type: DeviceType,
    pub dev_kind: DeviceKind,
    pub dev_status: DevState,
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub controller_id: Option<u32>,
    // 网线是否插入
    pub carrier: bool,
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub netns_id: Option<i32>,
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub peer_link_id: Option<u32>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub vlan_id: Option<u16>,
    pub is_wireless: bool,
}

impl LandscapeInterface {
    pub fn is_virtual_dev(&self) -> bool {
        !matches!(self.dev_kind, DeviceKind::UnKnow)
    }

    /// Whether this interface is a valid target for "adopt into management".
    /// Only physical NICs, bridges and VLANs are manage-able; dynamic L3
    /// interfaces (e.g. PPP) and other virtual links must never be adopted.
    pub fn can_be_managed(&self) -> bool {
        match &self.dev_kind {
            DeviceKind::Bridge | DeviceKind::Vlan => true,
            DeviceKind::UnKnow => matches!(&self.dev_type, DeviceType::Ethernet),
            _ => false,
        }
    }

    pub fn is_lo(&self) -> bool {
        self.name == "lo"
    }

    /// Whether packets on this interface carry a 14-byte Ethernet header
    /// before the L3 payload.  An interface is L2-framed iff it owns a MAC
    /// address; L3-only devices (PPP, tunnels, ...) expose no MAC.
    pub fn has_eth_header(&self) -> bool {
        self.mac.is_some()
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "lowercase")]
#[serde(tag = "t", content = "c")]
pub enum DevState {
    /// Status can't be determined
    #[default]
    Unknown,
    /// Some component is missing
    NotPresent,
    /// Down
    Down,
    /// Down due to state of lower layer
    LowerLayerDown,
    /// In some test mode
    Testing,
    /// Not up but pending an external event
    Dormant,
    /// Up, ready to send packets
    Up,
    /// Place holder for new state introduced by kernel when current crate does
    /// not support so.
    Other(u8),
}

/// 设备类型小类
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "lowercase")]
pub enum DeviceKind {
    Dummy,
    Ifb,
    Bridge,
    Tun,
    Nlmon,
    Vlan,
    Veth,
    Vxlan,
    Bond,
    IpVlan,
    MacVlan,
    MacVtap,
    GreTap,
    GreTap6,
    IpTun,
    SitTun,
    GreTun,
    GreTun6,
    Vti,
    Vrf,
    Gtp,
    Ipoib,
    Wireguard,
    Xfrm,
    MacSec,
    Hsr,
    Other(String),
    #[default]
    UnKnow,
}

/// 设备类型大类
#[derive(Debug, Serialize, Deserialize, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "lowercase")]
pub enum DeviceType {
    UnSupport,
    Loopback,
    Ethernet,
    Ppp,
    Tunnel,
    Tunnel6,
}

pub fn get_interface_index_by_name(iface_name: &str) -> Option<u32> {
    let c_iface_name = match CString::new(iface_name) {
        Ok(c_iface_name) => c_iface_name,
        Err(e) => {
            tracing::error!("Invalid interface name: {:?}", e);
            return None;
        }
    };

    let index = unsafe { if_nametoindex(c_iface_name.as_ptr() as *const c_char) };

    if index == 0 {
        tracing::error!("Interface '{}' not found", iface_name);
        None
    } else {
        Some(index)
    }
}
