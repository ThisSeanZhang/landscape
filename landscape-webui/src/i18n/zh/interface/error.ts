export default {
  "iface.not_found": "找不到网卡 '{0}'",
  "iface.zone_mismatch":
    "服务 '{service_name}' 不能配置在网卡 '{iface_name}' 上：网络区域不匹配",
  "iface.empty_bridge_name": "网桥名称不能为空",
  "iface.invalid_bridge_name":
    "网桥名称 '{name}' 无效（仅允许 1～{max_len} 位 ASCII 字母、数字、'-' 或 '_'，不能为 lo 且不能有首尾空格）",
  "iface.bridge_already_exists": "网卡 '{name}' 已存在",
  "iface.not_a_bridge": "网卡 '{name}' 不是受管网桥，不能按网桥删除",
  "iface.invalid_cpu_balance_mask": "无效的 {field} CPU 掩码 '{value}'",
  "iface.empty_name": "{field} 不能为空",
  "iface.name_too_long": "{field} '{name}' 超过最大长度限制（{max_len} 字节）",
  "iface.invalid_name": "{field} '{name}' 不是有效的 Linux 网卡名称",
  "iface.self_controller": "网卡 '{name}' 不能将自身设为上级网桥",
  "iface.duplicate_config": "网卡配置 '{name}' 重复",
  "iface.invalid_vlan_id":
    "VLAN ID 必须在 {min} 到 {max} 之间，当前为 {vlan_id}",
  "iface.vlan_self_parent": "VLAN 子接口 '{name}' 不能将自身设为父级网卡",
  "iface.vlan_already_exists": "网卡 '{name}' 已存在",
  "iface.duplicate_vlan_tuple":
    "父级网卡 '{parent_dev_name}' 上的 VLAN ID {vlan_id} 已被 '{existing_name}' 使用",
  "iface.vlan_parent_cycle": "VLAN 子接口 '{name}' 的父级依赖链存在环路",
  "iface.vlan_loopback_parent": "回环接口不能作为 VLAN 父级网卡",
  "iface.not_a_vlan": "网卡 '{name}' 不是受管 VLAN 子接口",
  "iface.kernel_not_a_vlan": "内核接口 '{name}' 不是 VLAN 设备（{dev_kind}）",
  "iface.has_child_vlans":
    "无法删除网卡 '{name}'：子 VLAN '{child_name}' 仍依赖该接口",
  "iface.create_bridge_failed": "创建网桥 '{name}' 失败",
  "iface.delete_bridge_failed": "删除网桥 '{name}' 失败",
  "iface.create_vlan_failed": "创建 VLAN 子接口 '{name}' 失败",
  "iface.delete_vlan_failed": "删除 VLAN 子接口 '{name}' 失败",
  "iface.set_controller_failed": "更新网卡 '{iface_name}' 的主控网桥失败",
  "iface.change_status_failed": "切换网卡 '{iface_name}' 启停状态失败",
  "iface.change_wifi_mode_failed": "切换网卡 '{iface_name}' 的 Wi-Fi 模式失败",
  "iface.set_cpu_balance_failed":
    "设置网卡 '{iface_name}' 的 CPU 软中断均衡失败",
};
