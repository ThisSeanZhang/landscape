//! `rt4`/`rt6_lan_map`, `rt4`/`rt6_cache_map`, `rt4`/`rt6_flow_target_map`
//! C anchor: real program skels.

use zerocopy::{FromBytes, Immutable, IntoBytes};

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct Route4LanKey {
    pub prefixlen: u32,
    pub addr: u32,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct Route6LanKey {
    pub prefixlen: u32,
    pub addr: [u8; 16],
}

/// `has_mac` is `_Bool` on the C side; it only appears on the encode path,
/// so only `IntoBytes` is derived.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct Route4LanInfo {
    pub has_mac: bool,
    pub mac_addr: [u8; 6],
    pub route_type: u8,
    pub ifindex: u32,
    pub addr: u32,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct Route6LanInfo {
    pub has_mac: bool,
    pub mac_addr: [u8; 6],
    pub route_type: u8,
    pub ifindex: u32,
    pub addr: [u8; 16],
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct Route4CacheKey {
    pub local_addr: u32,
    pub remote_addr: u32,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct Route6CacheKey {
    pub local_addr: [u8; 16],
    pub remote_addr: [u8; 16],
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct Route4CacheValue {
    pub mark_value: u32,
    pub has_mac: u8,
    pub is_docker: u8,
    pub xdp_redirect_able: u8,
    pub _pad: u8,
    pub ifindex: u32,
    pub link_chain_id: u16,
    pub _pad_tail: [u8; 2],
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct Route6CacheValue {
    pub mark_value: u32,
    pub has_mac: u8,
    pub is_docker: u8,
    pub xdp_redirect_able: u8,
    pub _pad: u8,
    pub ifindex: u32,
    pub link_chain_id: u16,
    pub _pad_tail: [u8; 2],
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct Route4TargetInfo {
    pub ifindex: u32,
    pub has_mac: u8,
    pub is_docker: u8,
    pub link_chain_id: u16,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct Route6TargetInfo {
    pub ifindex: u32,
    pub has_mac: u8,
    pub is_docker: u8,
    pub link_chain_id: u16,
}

pub(crate) const ROUTE_MAX_TARGETS: usize = 16;

/// One selector-bank entry per possible `flow_id` (the default flow 0 plus
/// every mark-encoded flow id).
pub(crate) const ROUTE_FLOW_TARGET_MAX_ENTRIES: u32 = landscape_common::flow::MAX_FLOW_ID + 1;

/// Per-flow A/B selector zone: cumulative cut thresholds followed by the
/// forwarding targets. 200 bytes, matching `struct route*_target_selector`.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct RouteTargetSelector {
    pub n: u32,
    pub _pad: u32,
    pub cut: [u32; ROUTE_MAX_TARGETS],
    pub target: [Route4TargetInfo; ROUTE_MAX_TARGETS],
}

/// First u64: bit0 type, bits 1.. version. Active zone = `(header >> 1) & 1`.
/// 408 bytes, matching `struct route*_target_bank`.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct RouteTargetBank {
    pub header: u64,
    pub zone: [RouteTargetSelector; 2],
}

#[cfg(test)]
mod tests {
    use std::mem::{offset_of, size_of};

    use super::*;
    use crate::skel::xdp_wan_route::types as share;

    #[test]
    fn route_layouts_match_skel() {
        assert_size!(Route4LanKey, share::route4_lan_key);
        assert_field!(Route4LanKey, share::route4_lan_key, prefixlen);
        assert_field!(Route4LanKey, share::route4_lan_key, addr);

        assert_size!(Route6LanKey, share::route6_lan_key);
        assert_field!(Route6LanKey, share::route6_lan_key, prefixlen);
        assert_field!(Route6LanKey, share::route6_lan_key, addr);

        assert_size!(Route4LanInfo, share::route4_lan_info);
        assert_field!(Route4LanInfo, share::route4_lan_info, has_mac);
        assert_field!(Route4LanInfo, share::route4_lan_info, mac_addr);
        assert_field!(Route4LanInfo, share::route4_lan_info, route_type);
        assert_field!(Route4LanInfo, share::route4_lan_info, ifindex);
        assert_field!(Route4LanInfo, share::route4_lan_info, addr);

        assert_size!(Route6LanInfo, share::route6_lan_info);
        assert_field!(Route6LanInfo, share::route6_lan_info, has_mac);
        assert_field!(Route6LanInfo, share::route6_lan_info, mac_addr);
        assert_field!(Route6LanInfo, share::route6_lan_info, route_type);
        assert_field!(Route6LanInfo, share::route6_lan_info, ifindex);
        assert_field!(Route6LanInfo, share::route6_lan_info, addr);

        assert_eq!(size_of::<Route4CacheKey>(), 8);
        assert_eq!(size_of::<Route6CacheKey>(), 32);
        assert_eq!(size_of::<Route4CacheValue>(), 16);
        assert_eq!(size_of::<Route6CacheValue>(), 16);
        assert_eq!(offset_of!(Route4CacheValue, link_chain_id), 12);
        assert_eq!(offset_of!(Route6CacheValue, link_chain_id), 12);

        assert_eq!(size_of::<RouteTargetSelector>(), 200);
        assert_eq!(size_of::<RouteTargetBank>(), 408);
        assert_eq!(offset_of!(RouteTargetBank, header), 0);
        assert_eq!(offset_of!(RouteTargetBank, zone), 8);
        assert_eq!(offset_of!(RouteTargetSelector, n), 0);
        assert_eq!(offset_of!(RouteTargetSelector, cut), 8);
        assert_eq!(offset_of!(RouteTargetSelector, target), 72);

        assert_size!(Route4TargetInfo, share::route4_target_info);
        assert_field!(Route4TargetInfo, share::route4_target_info, ifindex);
        assert_field!(Route4TargetInfo, share::route4_target_info, has_mac);
        assert_field!(Route4TargetInfo, share::route4_target_info, is_docker);
        assert_field!(Route4TargetInfo, share::route4_target_info, link_chain_id);

        assert_size!(Route6TargetInfo, share::route6_target_info);
        assert_field!(Route6TargetInfo, share::route6_target_info, ifindex);
        assert_field!(Route6TargetInfo, share::route6_target_info, has_mac);
        assert_field!(Route6TargetInfo, share::route6_target_info, is_docker);
        assert_field!(Route6TargetInfo, share::route6_target_info, link_chain_id);
    }
}
