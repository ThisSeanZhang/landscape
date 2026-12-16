pub mod ip6_dao_event;
pub mod stage;
pub mod tc_lan_member;
pub mod tc_lan_route;
pub mod tc_wan_route;
pub mod wan_ctrl;
pub mod wan_link;
pub mod xdp_lan_member;
pub mod xdp_wan_route;

// Both hooks must see the same cache epochs, flow rules and SVI neighbours.
// The two generated skeletons have different Rust types for these maps.
macro_rules! reuse_lan_maps {
    ($rt:ident, $open:ident) => {{
        macro_rules! reuse {
            ($name:ident) => {
                crate::bpf_ctx!(
                    crate::landscape::pin_and_reuse_map(&mut $open.maps.$name, &$rt.paths.$name),
                    "reuse LAN {}",
                    stringify!($name)
                )?
            };
        }
        reuse!(flow_match_map);
        reuse!(rt4_lan_map);
        reuse!(rt6_lan_map);
        reuse!(rt4_flow_target_map);
        reuse!(rt6_flow_target_map);
        reuse!(flow4_dns_map);
        reuse!(flow6_dns_map);
        reuse!(flow4_ip_map);
        reuse!(flow6_ip_map);
        reuse!(flow_l4_rule_map);
        reuse!(ip4_vmac);
        reuse!(ip6_vmac);
        reuse!(xdp_redirect_able);
        reuse!(frag4_cache_lan);
        reuse!(frag6_cache_lan);
        $rt.backbone()
            .reuse_route_cache(&mut $open.maps.rt_cache_ctrl_map, &mut $open.maps.rt_cache_arena)?;
    }};
}
pub(crate) use reuse_lan_maps;
