//! `rt4`/`rt6_lan_map`, `rt_cache_arena`/`rt_cache_ctrl_map`, `rt4`/`rt6_flow_target_map`
//! C anchor: real program skels.

use landscape_common::route::RouteTargetKind;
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
    pub vid: u16,
    pub _pad: u16,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, Immutable, PartialEq, Eq)]
pub(crate) struct Route4LanInfoRaw {
    pub has_mac: u8,
    pub mac_addr: [u8; 6],
    pub route_type: u8,
    pub ifindex: u32,
    pub addr: u32,
    pub vid: u16,
    pub _pad: u16,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct Route6LanInfo {
    pub has_mac: bool,
    pub mac_addr: [u8; 6],
    pub route_type: u8,
    pub ifindex: u32,
    pub addr: [u8; 16],
    pub vid: u16,
    pub _pad: u16,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, Immutable, PartialEq, Eq)]
pub(crate) struct Route6LanInfoRaw {
    pub has_mac: u8,
    pub mac_addr: [u8; 6],
    pub route_type: u8,
    pub ifindex: u32,
    pub addr: [u8; 16],
    pub vid: u16,
    pub _pad: u16,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct Route4CacheKey {
    pub local_addr: u32,
    pub remote_addr: u32,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct Route6CacheKey {
    pub local_addr: [u8; 16],
    pub remote_addr: [u8; 16],
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct Route4CacheValue {
    pub mark_value: u32,
    pub has_mac: u8,
    pub target_kind: u8,
    pub xdp_redirect_able: u8,
    pub is_pinned: u8,
    pub ifindex: u32,
    pub link_chain_id: u16,
    pub qos: u8,
    pub _pad_tail: [u8; 1],
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct Route6CacheValue {
    pub mark_value: u32,
    pub has_mac: u8,
    pub target_kind: u8,
    pub xdp_redirect_able: u8,
    pub is_pinned: u8,
    pub ifindex: u32,
    pub link_chain_id: u16,
    pub qos: u8,
    pub _pad_tail: [u8; 1],
}

pub(crate) const RT_CACHE_SLOTS: usize = 65536;
pub(crate) const RT_CACHE_WAYS: usize = 8;
pub(crate) const RT_CACHE_BUCKETS: usize = RT_CACHE_SLOTS / RT_CACHE_WAYS;
pub(crate) const RT_CACHE_TABLES: usize = 4;

pub(crate) const RT_CACHE_TBL_V4_L1: usize = 0;
#[allow(dead_code)]
pub(crate) const RT_CACHE_TBL_V4_L2: usize = 1;
pub(crate) const RT_CACHE_TBL_V6_L1: usize = 2;
#[allow(dead_code)]
pub(crate) const RT_CACHE_TBL_V6_L2: usize = 3;

pub(crate) const RT_CACHE_OFF_V4_L1: usize = 0;
pub(crate) const RT_CACHE_OFF_V4_L2: usize = RT_CACHE_SLOTS * 32;
pub(crate) const RT_CACHE_OFF_V6_L1: usize = RT_CACHE_OFF_V4_L2 + RT_CACHE_SLOTS * 32;
pub(crate) const RT_CACHE_OFF_V6_L2: usize = RT_CACHE_OFF_V6_L1 + RT_CACHE_SLOTS * 64;
pub(crate) const RT_CACHE_ARENA_BYTES: usize = RT_CACHE_OFF_V6_L2 + RT_CACHE_SLOTS * 64;
pub(crate) const RT_CACHE_ARENA_PAGES: u32 = (RT_CACHE_ARENA_BYTES / 4096) as u32;

#[allow(dead_code)]
pub(crate) const RT_SLOT_FLAG_PINNED: u8 = 0x01;
pub(crate) const RT_SLOT_FLAG_HAS_MAC: u8 = 0x02;
pub(crate) const RT_SLOT_FLAG_TARGET_KIND_LOW: u8 = 0x04;
pub(crate) const RT_SLOT_FLAG_XDP_REDIRECT: u8 = 0x08;
pub(crate) const RT_SLOT_FLAG_TARGET_KIND_HIGH: u8 = 0x80;

pub(crate) const ROUTE_TARGET_KIND_WAN_LINK: u8 = 0;
pub(crate) const ROUTE_TARGET_KIND_THIRD_PARTY_CONTAINER: u8 = 1;
pub(crate) const ROUTE_TARGET_KIND_NATIVE_CONTAINER: u8 = 2;

pub(crate) const fn target_kind_to_u8(kind: RouteTargetKind) -> u8 {
    match kind {
        RouteTargetKind::WanLink => ROUTE_TARGET_KIND_WAN_LINK,
        RouteTargetKind::ThirdPartyContainer => ROUTE_TARGET_KIND_THIRD_PARTY_CONTAINER,
        RouteTargetKind::NativeContainer => ROUTE_TARGET_KIND_NATIVE_CONTAINER,
    }
}

pub(crate) const fn target_kind_from_u8(kind: u8) -> RouteTargetKind {
    match kind {
        ROUTE_TARGET_KIND_THIRD_PARTY_CONTAINER => RouteTargetKind::ThirdPartyContainer,
        ROUTE_TARGET_KIND_NATIVE_CONTAINER => RouteTargetKind::NativeContainer,
        _ => RouteTargetKind::WanLink,
    }
}

pub(crate) const fn target_kind_from_flags(flags: u8) -> u8 {
    let low = if (flags & RT_SLOT_FLAG_TARGET_KIND_LOW) != 0 { 1 } else { 0 };
    let high = if (flags & RT_SLOT_FLAG_TARGET_KIND_HIGH) != 0 { 1 } else { 0 };
    (high << 1) | low
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn set_target_kind_flags(flags: &mut u8, kind: u8) {
    *flags &= !(RT_SLOT_FLAG_TARGET_KIND_LOW | RT_SLOT_FLAG_TARGET_KIND_HIGH);
    if (kind & 1) != 0 {
        *flags |= RT_SLOT_FLAG_TARGET_KIND_LOW;
    }
    if (kind & 2) != 0 {
        *flags |= RT_SLOT_FLAG_TARGET_KIND_HIGH;
    }
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct Ipv4RtCacheSlot {
    pub local_addr: u32,
    pub remote_addr: u32,
    pub local_port: u16,
    pub remote_port: u16,
    pub proto: u8,
    pub flags: u8,
    pub link_chain_id: u16,
    pub mark_value: u32,
    pub ifindex: u32,
    pub slot_gen: u32,
    pub last_seen: u32,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct Ipv6RtCacheSlot {
    pub local_addr: [u8; 16],
    pub remote_addr: [u8; 16],
    pub local_port: u16,
    pub remote_port: u16,
    pub proto: u8,
    pub flags: u8,
    pub link_chain_id: u16,
    pub mark_value: u32,
    pub ifindex: u32,
    pub slot_gen: u32,
    pub last_seen: u32,
    pub _pad: u64,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct RtCacheCfg {
    pub lan_gen: u32,
    pub wan_gen: u32,
    pub lan_ttl: u32,
    pub wan_ttl: u32,
    pub refresh_ticks: u32,
    pub lan_rule_seq: u32,
    pub _pad: [u32; 2],
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct RtCacheCtrlBucket {
    pub tags: u64,
    pub seq: u64,
}

#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable)]
pub(crate) struct RtCacheCtrlState {
    pub cfg: RtCacheCfg,
    pub buckets: [RtCacheCtrlBucket; RT_CACHE_TABLES * RT_CACHE_BUCKETS],
    pub l2_cnt_v4: [u32; RT_CACHE_BUCKETS],
    pub l2_cnt_v6: [u32; RT_CACHE_BUCKETS],
    pub ref_masks: [u8; RT_CACHE_TABLES * RT_CACHE_BUCKETS],
}

pub(crate) const RT_CACHE_CTRL_STATE_BYTES: u32 = std::mem::size_of::<RtCacheCtrlState>() as u32;

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct Route4TargetInfo {
    pub ifindex: u32,
    pub has_mac: u8,
    pub target_kind: u8,
    pub link_chain_id: u16,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct Route6TargetInfo {
    pub ifindex: u32,
    pub has_mac: u8,
    pub target_kind: u8,
    pub link_chain_id: u16,
}

pub(crate) const ROUTE_MAX_TARGETS: usize = 16;

/// One selector-bank entry per possible `flow_id` (the default flow 0 plus
/// every mark-encoded flow id).
pub(crate) const ROUTE_FLOW_TARGET_MAX_ENTRIES: u32 =
    landscape_common::domain::flow::MAX_FLOW_ID + 1;

/// Per-flow A/B selector zone: cumulative cut thresholds followed by the
/// forwarding targets. 200 bytes, matching `struct route*_target_selector`.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct RouteTargetSelector {
    pub n: u32,
    /// Userspace trace metadata in the C selector's reserved _pad word.
    /// The eBPF reader takes its existing single-target path for failover.
    pub failover: u32,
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
        assert_field!(Route4LanInfo, share::route4_lan_info, vid);
        assert_size!(Route4LanInfoRaw, share::route4_lan_info);
        assert_field!(Route4LanInfoRaw, share::route4_lan_info, vid);

        assert_size!(Route6LanInfo, share::route6_lan_info);
        assert_field!(Route6LanInfo, share::route6_lan_info, has_mac);
        assert_field!(Route6LanInfo, share::route6_lan_info, mac_addr);
        assert_field!(Route6LanInfo, share::route6_lan_info, route_type);
        assert_field!(Route6LanInfo, share::route6_lan_info, ifindex);
        assert_field!(Route6LanInfo, share::route6_lan_info, addr);
        assert_field!(Route6LanInfo, share::route6_lan_info, vid);
        assert_size!(Route6LanInfoRaw, share::route6_lan_info);
        assert_field!(Route6LanInfoRaw, share::route6_lan_info, vid);

        assert_eq!(size_of::<Route4CacheKey>(), 8);
        assert_eq!(size_of::<Route6CacheKey>(), 32);
        assert_eq!(size_of::<Route4CacheValue>(), 16);
        assert_eq!(size_of::<Route6CacheValue>(), 16);
        assert_eq!(offset_of!(Route4CacheValue, link_chain_id), 12);
        assert_eq!(offset_of!(Route6CacheValue, link_chain_id), 12);

        assert_eq!(size_of::<Ipv4RtCacheSlot>(), 32);
        assert_eq!(size_of::<Ipv6RtCacheSlot>(), 64);
        assert_size!(RtCacheCfg, share::rt_cache_cfg);
        assert_field!(RtCacheCfg, share::rt_cache_cfg, lan_rule_seq);
        assert_size!(RtCacheCtrlBucket, share::rt_cache_ctrl_bucket);
        assert_size!(RtCacheCtrlState, share::rt_cache_ctrl_state);
        assert_field!(RtCacheCtrlState, share::rt_cache_ctrl_state, cfg);
        assert_field!(RtCacheCtrlState, share::rt_cache_ctrl_state, buckets);
        assert_field!(RtCacheCtrlState, share::rt_cache_ctrl_state, l2_cnt_v4);
        assert_field!(RtCacheCtrlState, share::rt_cache_ctrl_state, l2_cnt_v6);
        assert_field!(RtCacheCtrlState, share::rt_cache_ctrl_state, ref_masks);

        assert_eq!(size_of::<RouteTargetSelector>(), 200);
        assert_eq!(size_of::<RouteTargetBank>(), 408);
        assert_eq!(offset_of!(RouteTargetBank, header), 0);
        assert_eq!(offset_of!(RouteTargetBank, zone), 8);
        assert_eq!(offset_of!(RouteTargetSelector, n), 0);
        assert_eq!(offset_of!(RouteTargetSelector, failover), 4);
        assert_eq!(offset_of!(RouteTargetSelector, cut), 8);
        assert_eq!(offset_of!(RouteTargetSelector, target), 72);

        assert_size!(Route4TargetInfo, share::route4_target_info);
        assert_field!(Route4TargetInfo, share::route4_target_info, ifindex);
        assert_field!(Route4TargetInfo, share::route4_target_info, has_mac);
        assert_field!(Route4TargetInfo, share::route4_target_info, target_kind);
        assert_field!(Route4TargetInfo, share::route4_target_info, link_chain_id);

        assert_size!(Route6TargetInfo, share::route6_target_info);
        assert_field!(Route6TargetInfo, share::route6_target_info, ifindex);
        assert_field!(Route6TargetInfo, share::route6_target_info, has_mac);
        assert_field!(Route6TargetInfo, share::route6_target_info, target_kind);
        assert_field!(Route6TargetInfo, share::route6_target_info, link_chain_id);
    }

    #[test]
    fn target_kind_flags_round_trip_all_kinds() {
        for kind in [
            RouteTargetKind::WanLink,
            RouteTargetKind::ThirdPartyContainer,
            RouteTargetKind::NativeContainer,
        ] {
            assert_eq!(target_kind_from_u8(target_kind_to_u8(kind)), kind);
        }
        assert_eq!(target_kind_from_u8(3), RouteTargetKind::WanLink);

        let preserved =
            RT_SLOT_FLAG_PINNED | RT_SLOT_FLAG_HAS_MAC | RT_SLOT_FLAG_XDP_REDIRECT | (5u8 << 4);
        for raw in [
            ROUTE_TARGET_KIND_WAN_LINK,
            ROUTE_TARGET_KIND_THIRD_PARTY_CONTAINER,
            ROUTE_TARGET_KIND_NATIVE_CONTAINER,
        ] {
            let mut flags = preserved | RT_SLOT_FLAG_TARGET_KIND_HIGH;
            set_target_kind_flags(&mut flags, raw);
            assert_eq!(target_kind_from_flags(flags), raw);
            assert_eq!(flags & preserved, preserved);
            assert_eq!(
                flags & (RT_SLOT_FLAG_TARGET_KIND_LOW | RT_SLOT_FLAG_TARGET_KIND_HIGH),
                rt_slot_target_kind_flags_for_test(raw)
            );
        }
    }

    fn rt_slot_target_kind_flags_for_test(kind: u8) -> u8 {
        match kind {
            ROUTE_TARGET_KIND_THIRD_PARTY_CONTAINER => RT_SLOT_FLAG_TARGET_KIND_LOW,
            ROUTE_TARGET_KIND_NATIVE_CONTAINER => RT_SLOT_FLAG_TARGET_KIND_HIGH,
            _ => 0,
        }
    }
}
