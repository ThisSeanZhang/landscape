export default {
  "lan_ipv6.config_conflict": "LAN IPv6 配置已被他人修改，请刷新后重试",
  "lan_ipv6.prefix_conflict.wan_reserved":
    "接口 {iface_name}（组 {group_id}）的 {service_kind} 前缀索引 {index_range}（/{pool_len}）占用了 WAN 保留的 /64 槽位 0",
  "lan_ipv6.prefix_conflict.overlap":
    "LAN IPv6 /64 槽位 {slot_range} 冲突：接口 {left_iface_name}（组 {left_group_id}）的 {left_service_kind} 索引 {left_index_range}（/{left_pool_len}）与接口 {right_iface_name}（组 {right_group_id}）的 {right_service_kind} 索引 {right_index_range}（/{right_pool_len}）重叠",
  "lan_ipv6.missing_pd_wan_link":
    "PD 父前缀必须关联有效的 WAN 链路（缺少 link_id）",
  "lan_ipv6.ia_na_invalid_max_prefix_len":
    "IA_NA 最大前缀长度 ({len}) 必须在 1 到 127 之间",
  "lan_ipv6.ia_na_pool_start_exceeds_bound":
    "IA_NA 地址池起始值 ({pool_start}) 必须保持 IID 第 63 位为 0",
  "lan_ipv6.ia_na_invalid_pool_range":
    "IA_NA 地址池结束值 ({pool_end}) 必须大于起始值 ({pool_start})",
  "lan_ipv6.ia_na_pool_end_exceeds_bound":
    "IA_NA 地址池结束值 ({pool_end}) 不能超过 LAN IID 上限 ({max})",
  "lan_ipv6.ia_na_zero_valid_lifetime": "IA_NA 有效生命周期必须大于 0",
  "lan_ipv6.ia_na_preferred_exceeds_valid_lifetime":
    "IA_NA 首选生命周期不能大于有效生命周期",
  "lan_ipv6.ia_pd_invalid_delegate_prefix_len":
    "IA_PD 委派前缀长度 ({len}) 必须在 1 到 128 之间",
  "lan_ipv6.ia_pd_zero_valid_lifetime": "IA_PD 有效生命周期必须大于 0",
  "lan_ipv6.ia_pd_preferred_exceeds_valid_lifetime":
    "IA_PD 首选生命周期不能大于有效生命周期",
  "lan_ipv6.empty_group_id": "前缀组 ID 不能为空",
  "lan_ipv6.invalid_static_parent_prefix_len":
    "静态父前缀长度 ({len}) 必须在 56 到 63 之间",
  "lan_ipv6.invalid_pd_expected_len":
    "PD 期望前缀长度 ({len}) 必须在 1 到 127 之间",
  "lan_ipv6.pd_parent_missing_config": "PD 父链路 '{link_id}' 未配置 IPv6 PD",
  "lan_ipv6.invalid_pd_pool_len":
    "PD 子网池长度 ({pool_len}) 必须在 1 到 64 之间",
  "lan_ipv6.invalid_pd_index_range":
    "PD 子网结束索引 ({end_index}) 必须大于或等于起始索引 ({start_index})",
  "lan_ipv6.reserved_wan_subnet_index":
    "{kind} 子网索引 ({index}) 必须 >= 1（子网 0 保留给 WAN 使用）",
  "lan_ipv6.parent_prefix_too_specific_for_64":
    "{kind} 要求父前缀长度 ({parent_len}) 小于 64",
  "lan_ipv6.pool_index_exceeds_capacity":
    "{kind} 子网索引 ({pool_index}) 超出可用容量",
  "lan_ipv6.ia_pd_pool_len_not_greater_than_parent":
    "IA_PD 子网池长度 ({pool_len}) 必须大于父前缀长度 ({parent_len})",
  "lan_ipv6.ia_pd_range_exceeds_capacity":
    "IA_PD 索引范围 {start_index}-{end_index} 超出 /{pool_len} 可用容量",
  "lan_ipv6.duplicate_group_id": "前缀组 ID '{group_id}' 重复",
  "lan_ipv6.prefix_group_conflict": "同一父前缀下的前缀组分配范围存在冲突",
  "lan_ipv6.invalid_lifetime":
    "生命周期 ({lifetime}) 必须在 60 到 {max} 秒之间",
  "lan_ipv6.slaac_requires_ra_group": "SLAAC 模式至少需要配置一个 RA 前缀组",
  "lan_ipv6.slaac_requires_m_flag_zero": "SLAAC 模式要求 M 标志位为 0",
  "lan_ipv6.slaac_disallows_dhcpv6": "SLAAC 模式不允许启用 DHCPv6",
  "lan_ipv6.stateful_requires_na_group":
    "Stateful 模式至少需要配置一个 IA_NA 前缀组",
  "lan_ipv6.mode_requires_m_and_o_flags": "{mode} 模式要求 M=1 且 O=1",
  "lan_ipv6.mode_requires_dhcpv6_config": "{mode} 模式需要配置 DHCPv6",
  "lan_ipv6.mode_requires_dhcpv6_enabled": "{mode} 模式需要启用 DHCPv6",
  "lan_ipv6.slaac_dhcpv6_requires_ra_group":
    "SLAAC+DHCPv6 模式至少需要配置一个 RA 前缀组",
  "lan_ipv6.slaac_dhcpv6_ra_must_be_ula":
    "SLAAC+DHCPv6 模式要求 RA 前缀组使用 ULA (fc00::/7)，当前为 {base_prefix}",
  "lan_ipv6.slaac_dhcpv6_requires_dhcpv6_group":
    "SLAAC+DHCPv6 模式至少需要配置一个 DHCPv6 前缀组（NA 或 PD）",
  "lan_ipv6.internal": "LAN IPv6 配置更新失败",
};
