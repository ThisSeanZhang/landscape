export default {
  "enrolled_device.not_found": "找不到已登记设备 (ID: {0})",
  "enrolled_device.invalid_icon":
    "设备图标必须是最大 128 × 128 像素、64 KiB 的静态 PNG 图片",
  "enrolled_device.tag_ids_required": "请先创建标签，再使用标签 ID 保存设备",
  "enrolled_device.empty_tag_name": "标签名称不能为空",
  "enrolled_device.tag_name_conflict": "标签「{name}」已存在",
  "enrolled_device.invalid_tag_color": "请使用六位十六进制颜色值",
  "enrolled_device.tag_not_found": "找不到标签，请刷新后重试",
  "enrolled_device.empty_hostname": "主机名不能为空",
  "enrolled_device.invalid_hostname": "无效的主机名: '{hostname}'",
  "enrolled_device.hostname_too_long": "主机名 '{hostname}' 超出 DNS 长度限制",
  "enrolled_device.hostname_conflict": "主机名 '{hostname}' 已被其他设备使用",
  "enrolled_device.mac_conflict": "MAC 地址 {mac} 已存在绑定记录",
  "enrolled_device.invalid_ipv4": "无效的 IPv4 地址: '{ipv4}'",
  "enrolled_device.reserved_ipv4":
    "IPv4 地址 {ipv4} 为保留地址，不能用于静态绑定",
  "enrolled_device.ipv4_out_of_range":
    "IPv4 地址 {ipv4} 不在 LAN '{lan_network_id}' 的 DHCP 范围内",
  "enrolled_device.ipv4_conflict":
    "IPv4 地址 {ipv4} 已分配给 MAC {existing_mac}",
  "enrolled_device.reserved_ipv6": "IPv6 地址 :: 为保留地址，不能用于静态绑定",
  "enrolled_device.ipv6_not_host_suffix":
    "静态 IPv6 '{ipv6}' 必须是 /64 主机后缀（如 ::100），不能包含前缀",
  "enrolled_device.ipv6_invalid_lan_iid":
    "静态 IPv6 主机后缀 '{ipv6}' 的第 63 位必须为 0（如 ::7fff:ffff:ffff:ffff）",
  "enrolled_device.ipv6_conflict":
    "IPv6 地址 {ipv6} 已分配给 MAC {existing_mac}",
};
