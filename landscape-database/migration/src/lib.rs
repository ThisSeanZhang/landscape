pub use sea_orm_migration::prelude::*;

pub mod runner;

mod m20250511_170500_dns_rule;
mod m20250517_083437_iface_config;
mod m20250518_081203_dhcp_v4_server;
mod m20250519_004726_dhcp_v6_client;
mod m20250519_070236_firewall;
mod m20250519_074411_flow_wan;
mod m20250519_081012_mss_clamp;
mod m20250519_083637_nat_service;
mod m20250519_094250_pppd;
mod m20250519_125555_ipv6_ra;
mod m20250520_013248_iface_ip;
mod m20250520_055039_wifi;
mod m20250521_095934_firewall_rule;
mod m20250521_130018_flow_rule;
mod m20250521_150250_dst_ip_rule;
mod m20250525_030646_geo_site;
mod m20250530_142817_geo_ip;
mod m20250706_165958_route_lan;
mod m20250706_170000_route_wan;
mod m20250814_084024_static_nat_mapping;
mod m20250901_031230_dns_redirect;
mod m20250903_112656_dns_upstream;
mod m20251003_123332_add_mac_match_in_flow;
mod m20251009_051553_multiple_ra;
mod m20251013_144933_add_ip_validation_to_dns_upstream;
mod m20251025_064017_add_ac_in_pppd;
mod m20251216_141215_lan_static_route;
mod m20260122_125946_multiple_nat_ports;
mod m20260124_140950_dns_bind_addr;
mod m20260126_111753_enrolled_device;
mod m20260222_154411_geo_source_type;
mod m20260222_171753_firewall_blacklist;
mod m20260226_001739_pppd_plugin;
mod m20260227_040525_lan_ipv6;
mod m20260302_060012_cert_management;
mod m20260308_101225_gateway_http_upstream;
mod m20260314_120000_dns_redirect_answer_mode;
mod m20260405_160000_dns_provider_profiles;
mod m20260405_170000_ddns;
mod m20260408_120000_lan_ipv6_v2;
mod m20260419_085215_flow_target_weights;
mod m20260502_073125_dhcp_v4_custom_options;
mod m20260502_080437_enrolled_device_dhcp_options;
mod m20260503_213507_static_nat_lan_target;
mod m20260504_000000_flow_device_match;
mod m20260620_000000_split_static_nat_v4_v6;
mod m20260625_000000_enrolled_device_hostname;
mod m20260721_000000_wan_pd_expected_len;
mod m20260728_000000_add_name_in_flow;
mod m20260813_000000_dns_redirect_block_metadata;
mod m20260815_000000_dns_upstream_bind;
mod m20260914_000000_add_names_to_config_resources;
mod m20260927_000000_add_use_experimental_pool_to_dns_upstream;
mod m20261008_095616_wan_links;
mod m20261008_235359_wan_link_chain_id;
mod m20261008_240001_wan_link_health_check;
mod m20261031_053957_ddns_per_record_limit;
mod m20261127_000000_wan_link_pd_default_router;
mod m20261127_000001_flow_balance_mode;
mod m20261204_000000_iface_create_dev_type_json;
mod m20261207_000000_wan_link_vlan;
mod m20261210_000000_wan_link_shaper;
mod m20261210_000001_flow_rule_qos;
mod m20261211_000000_container_network;
mod m20261211_000001_container;
mod m20261216_000000_lan_networks;
mod m20261216_000001_lan_service_bindings;
mod m20261216_000002_static_routes;
mod m20261216_000003_dashboard_layout;
mod m20261220_000000_iface_lifecycle;
mod m20261220_000001_lan_pending_detaches;
mod m20261221_000000_wan_session;
mod m20261221_000001_enrolled_device_topology;
mod m20261224_000000_lan_network_source;
mod m20261225_000000_container_registries;
mod m20261226_000000_container_display_name;
mod m20261226_000001_wan_link_portal;
mod m20261226_000002_auth_users_and_settings;
mod tables;

pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20250511_170500_dns_rule::Migration),
            Box::new(m20250517_083437_iface_config::Migration),
            Box::new(m20250518_081203_dhcp_v4_server::Migration),
            Box::new(m20250519_004726_dhcp_v6_client::Migration),
            Box::new(m20250519_070236_firewall::Migration),
            Box::new(m20250519_074411_flow_wan::Migration),
            Box::new(m20250519_081012_mss_clamp::Migration),
            Box::new(m20250519_083637_nat_service::Migration),
            Box::new(m20250519_094250_pppd::Migration),
            Box::new(m20250519_125555_ipv6_ra::Migration),
            Box::new(m20250520_013248_iface_ip::Migration),
            Box::new(m20250520_055039_wifi::Migration),
            Box::new(m20250521_095934_firewall_rule::Migration),
            Box::new(m20250521_130018_flow_rule::Migration),
            Box::new(m20250521_150250_dst_ip_rule::Migration),
            Box::new(m20250525_030646_geo_site::Migration),
            Box::new(m20250530_142817_geo_ip::Migration),
            Box::new(m20250706_165958_route_lan::Migration),
            Box::new(m20250706_170000_route_wan::Migration),
            Box::new(m20250814_084024_static_nat_mapping::Migration),
            Box::new(m20250901_031230_dns_redirect::Migration),
            Box::new(m20250903_112656_dns_upstream::Migration),
            Box::new(m20251003_123332_add_mac_match_in_flow::Migration),
            Box::new(m20251009_051553_multiple_ra::Migration),
            Box::new(m20251013_144933_add_ip_validation_to_dns_upstream::Migration),
            Box::new(m20251025_064017_add_ac_in_pppd::Migration),
            Box::new(m20251216_141215_lan_static_route::Migration),
            Box::new(m20260122_125946_multiple_nat_ports::Migration),
            Box::new(m20260124_140950_dns_bind_addr::Migration),
            Box::new(m20260126_111753_enrolled_device::Migration),
            Box::new(m20260222_154411_geo_source_type::Migration),
            Box::new(m20260222_171753_firewall_blacklist::Migration),
            Box::new(m20260226_001739_pppd_plugin::Migration),
            Box::new(m20260227_040525_lan_ipv6::Migration),
            Box::new(m20260302_060012_cert_management::Migration),
            Box::new(m20260308_101225_gateway_http_upstream::Migration),
            Box::new(m20260314_120000_dns_redirect_answer_mode::Migration),
            Box::new(m20260405_160000_dns_provider_profiles::Migration),
            Box::new(m20260405_170000_ddns::Migration),
            Box::new(m20260408_120000_lan_ipv6_v2::Migration),
            Box::new(m20260419_085215_flow_target_weights::Migration),
            Box::new(m20260502_073125_dhcp_v4_custom_options::Migration),
            Box::new(m20260502_080437_enrolled_device_dhcp_options::Migration),
            Box::new(m20260503_213507_static_nat_lan_target::Migration),
            Box::new(m20260504_000000_flow_device_match::Migration),
            Box::new(m20260620_000000_split_static_nat_v4_v6::Migration),
            Box::new(m20260625_000000_enrolled_device_hostname::Migration),
            Box::new(m20260721_000000_wan_pd_expected_len::Migration),
            Box::new(m20260728_000000_add_name_in_flow::Migration),
            Box::new(m20260813_000000_dns_redirect_block_metadata::Migration),
            Box::new(m20260815_000000_dns_upstream_bind::Migration),
            Box::new(m20260914_000000_add_names_to_config_resources::Migration),
            Box::new(m20260927_000000_add_use_experimental_pool_to_dns_upstream::Migration),
            Box::new(m20261008_095616_wan_links::Migration),
            Box::new(m20261008_235359_wan_link_chain_id::Migration),
            Box::new(m20261008_240001_wan_link_health_check::Migration),
            Box::new(m20261031_053957_ddns_per_record_limit::Migration),
            Box::new(m20261127_000000_wan_link_pd_default_router::Migration),
            Box::new(m20261127_000001_flow_balance_mode::Migration),
            Box::new(m20261204_000000_iface_create_dev_type_json::Migration),
            Box::new(m20261207_000000_wan_link_vlan::Migration),
            Box::new(m20261210_000000_wan_link_shaper::Migration),
            Box::new(m20261210_000001_flow_rule_qos::Migration),
            Box::new(m20261211_000000_container_network::Migration),
            Box::new(m20261211_000001_container::Migration),
            Box::new(m20261216_000000_lan_networks::Migration),
            Box::new(m20261216_000001_lan_service_bindings::Migration),
            Box::new(m20261216_000002_static_routes::Migration),
            Box::new(m20261216_000003_dashboard_layout::Migration),
            Box::new(m20261220_000000_iface_lifecycle::Migration),
            Box::new(m20261220_000001_lan_pending_detaches::Migration),
            Box::new(m20261221_000000_wan_session::Migration),
            Box::new(m20261221_000001_enrolled_device_topology::Migration),
            Box::new(m20261224_000000_lan_network_source::Migration),
            Box::new(m20261225_000000_container_registries::Migration),
            Box::new(m20261226_000000_container_display_name::Migration),
            Box::new(m20261226_000001_wan_link_portal::Migration),
            Box::new(m20261226_000002_auth_users_and_settings::Migration),
        ]
    }
}
