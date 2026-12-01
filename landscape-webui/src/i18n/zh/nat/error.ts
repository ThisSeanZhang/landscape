export default {
  "static_nat.not_found": "找不到静态 NAT 映射 (ID: {0})",
  "static_nat.device_not_found": "静态 NAT 配置中引用的设备不存在 (ID: {0})",
  "static_nat.device_missing_ipv4": "设备没有 IPv4 地址 (ID: {0})",
  "static_nat.device_missing_ipv6": "设备没有 IPv6 地址 (ID: {0})",
  "static_nat.invalid_target": "静态 NAT 目标必须解析为有效目标: {0}",
  "static_nat.empty_port_mappings": "启用静态 NAT 映射时端口映射列表不能为空",
  "static_nat.missing_lan_target": "启用静态 NAT 映射时必须指定内网目标",
  "static_nat.empty_device_target": "设备目标至少需要选择一个有效的已注册设备",
  "static_nat.invalid_device_target": "设备目标必须选择有效的已注册设备",
  "static_nat.duplicate_device_target": "设备目标不能包含重复设备",
  "static_nat.zero_port": "{field}[{index}] 端口不能为 0",
  "static_nat.duplicate_port": "第 {index} 项端口 {port} 重复",
  "static_nat.invalid_protocol":
    "第 {index} 项协议 {protocol} 必须为 6 (TCP) 或 17 (UDP)",
  "static_nat.target_missing_ipv4_address":
    "启用 IPv4 静态 NAT 映射需要支持 IPv4 的目标地址",
  "static_nat.target_missing_ipv6_address":
    "启用 IPv6 静态 NAT 映射需要支持 IPv6 的目标地址",
  "static_nat.local_target_all_ports_unsupported": "本机目标不支持开放全部端口",
  "static_nat.port_conflict":
    "静态 NAT 端口 {port} 与接口 '{iface_name}' 的动态范围冲突 (协议 {protocol}, 范围 {start}-{end})",
  "static_nat.port_in_dynamic_range":
    "静态 NAT 映射 {mapping_id} 端口 {port} 与动态协议 {protocol} 范围 {start}-{end} 重叠",
  "static_nat.static_port_conflict":
    "静态 NAT 端口 {port} (协议 {protocol}) 已被启用的映射 {other_id} 使用",
  "static_nat.internal": "静态 NAT 服务器内部错误",
  "nat.port_start_zero": "{name} 起始端口必须大于 0",
  "nat.port_range_invalid":
    "{name} 起始端口 ({start}) 必须小于结束端口 ({end})",
};
