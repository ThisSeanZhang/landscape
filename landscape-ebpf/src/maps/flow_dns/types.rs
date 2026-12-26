//! Per-flow DNS rule keys/values (`flow4_dns_map` / `flow6_dns_map` inner
//! hash maps).

use zerocopy::{FromBytes, Immutable, IntoBytes};

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct FlowDnsIpv4MatchKey {
    pub addr: u32,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct FlowDnsIpv6MatchKey {
    pub addr: [u8; 16],
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct FlowDnsIpv4MatchValue {
    pub mark: u32,
    pub priority: u16,
    pub qos: u8,
    pub _pad: [u8; 1],
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct FlowDnsIpv6MatchValue {
    pub mark: u32,
    pub priority: u16,
    pub qos: u8,
    pub _pad: [u8; 1],
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::skel::xdp_wan_route::types as share;

    #[test]
    fn flow_dns_layouts_match_skel() {
        assert_size!(FlowDnsIpv4MatchKey, share::flow_dns_match_key_v4);
        assert_field!(FlowDnsIpv4MatchKey, share::flow_dns_match_key_v4, addr);

        assert_size!(FlowDnsIpv6MatchKey, share::flow_dns_match_key_v6);
        assert_field!(FlowDnsIpv6MatchKey, share::flow_dns_match_key_v6, addr);

        assert_size!(FlowDnsIpv4MatchValue, share::flow_dns_match_value_v4);
        assert_field!(FlowDnsIpv4MatchValue, share::flow_dns_match_value_v4, mark);
        assert_field!(FlowDnsIpv4MatchValue, share::flow_dns_match_value_v4, priority);
        assert_field!(FlowDnsIpv4MatchValue, share::flow_dns_match_value_v4, qos);

        assert_size!(FlowDnsIpv6MatchValue, share::flow_dns_match_value_v6);
        assert_field!(FlowDnsIpv6MatchValue, share::flow_dns_match_value_v6, mark);
        assert_field!(FlowDnsIpv6MatchValue, share::flow_dns_match_value_v6, priority);
        assert_field!(FlowDnsIpv6MatchValue, share::flow_dns_match_value_v6, qos);
    }
}
