export default {
  "dhcp.config_not_found": "找不到 '{id}' 的 DHCPv4 服务配置",
  "dhcp.ip_conflict":
    "DHCP IP 地址范围与 LAN '{conflict_network_id}' 冲突: {range_start} - {range_end}",
  "dhcp.invalid_network_mask": "子网掩码长度 ({mask}) 必须在 1 到 30 之间",
  "dhcp.invalid_server_ip":
    "服务端 IP ({ip}) 不是 /{mask} 子网内的可用主机地址",
  "dhcp.range_start_out_of_subnet": "地址池起始 IP ({ip}) 不在 /{mask} 子网内",
  "dhcp.range_start_equals_server_ip":
    "地址池起始 IP ({ip}) 不能与服务端 IP 相同",
  "dhcp.range_includes_server_ip": "DHCP 地址池不能包含服务端 IP ({ip})",
  "dhcp.range_end_out_of_subnet": "地址池结束 IP ({ip}) 不在 /{mask} 子网内",
  "dhcp.invalid_range_order":
    "地址池结束 IP ({end}) 必须大于或等于起始 IP ({start})",
  "dhcp.zero_lease_time": "地址租期必须大于 0",
  "dhcp.empty_option_value": "{option} 不能为空",
  "dhcp.non_ascii_option_value": "{option} 仅允许包含 ASCII 字符",
  "dhcp.option_value_too_long": "{option} 长度过长（{len} 字节，上限 {max}）",
  "dhcp.invalid_ntp_servers": "选项 42 需要 1 至 63 个有效的单播 IPv4 地址",
  "dhcp.invalid_vendor_hex": "VendorExtensions 必须是偶数长度的十六进制字符串",
  "dhcp.invalid_relay_agent_info":
    "RelayAgentInformation 内容为空或超过 255 字节上限",
  "dhcp.invalid_dnr_domain": "无效的 DNR 域名 '{domain}'",
  "dhcp.invalid_dnr_ipv4": "无效的 DNR IPv4 地址 '{ip}'",
  "dhcp.invalid_dnr_port": "DNR 端口必须在 1 到 65535 之间",
  "dhcp.invalid_dnr_doh_path": "DNR DoH 路径必须是以 '/' 开头的 ASCII 路径",
  "dhcp.duplicate_custom_option": "自定义 DHCP 选项代码 {code} 重复",
  "dhcp.protocol_reserved_filter_option":
    "DHCP 选项代码 {code} ({name}) 为协议保留项，不可过滤",
  "dhcp.server_managed_filter_option":
    "DHCP 选项代码 {code} ({name}) 由服务端托管，不可过滤",
  "dhcp.duplicate_filter_option": "过滤 DHCP 选项代码 {code} 重复",
};
