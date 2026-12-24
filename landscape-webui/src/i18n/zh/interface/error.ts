export default {
  "iface.external_bridge_members":
    "网桥“{name}”有外部成员（{members}），请先解除挂载。",
  "iface.unmanaged": "请先纳管网卡“{name}”。",
  "iface.external_device": "Landscape 不能创建或删除外部设备“{name}”。",
  "iface.in_use": "请先解除网卡“{name}”的服务和端口关联。",
  "iface.not_found": "找不到网卡 '{0}'",
  "iface.zone_mismatch":
    "服务 '{service_name}' 不能配置在网卡 '{iface_name}' 上：网络区域不匹配",
  "iface.empty_bridge_name": "网桥名称不能为空",
  "iface.invalid_bridge_name":
    "网桥名称 '{name}' 无效。请使用 1～{max_len} 位 ASCII 字母、数字、短横线或下划线。外部网桥还允许使用点号。不能使用 lo、. 或 ..。",
  "iface.bridge_already_exists": "网卡 '{name}' 已存在",
  "iface.not_a_bridge": "网卡 '{name}' 不是受管网桥，不能按网桥删除",
  "iface.empty_vlan_name": "VLAN 网卡名称不能为空",
  "iface.invalid_vlan_name":
    "VLAN 网卡名称 '{name}' 无效（仅允许 1～{max_len} 位 ASCII 字母、数字、'.'、'-' 或 '_'，不能为 lo 且不能有首尾空格）",
  "iface.invalid_vlan_id": "无效的 VLAN ID {vlan_id}（有效范围为 1～4094）",
  "iface.vlan_parent_zone":
    "请选择 LAN 或未分区网卡作为 VLAN 父接口，并确认网卡“{name}”未加入自定义网桥。",
  "iface.has_vlan_children":
    "网卡“{name}”仍有 VLAN 子接口“{child}”，请先移除子接口。",
  "iface.invalid_vlan_parent": "无效的 VLAN 父网卡 '{name}'",
  "iface.vlan_already_exists": "VLAN 网卡 '{name}' 已存在",
  "iface.not_a_vlan": "网卡 '{name}' 不是受管 VLAN 网卡，不能按 VLAN 删除",
  "iface.cannot_create_dev":
    "网卡 '{name}' 不是可创建的内核虚拟设备（仅支持网桥和 VLAN）",
  "iface.still_present": "网卡 '{name}' 仍存在于系统中，不能作为离线配置删除",
  "iface.not_manageable":
    "网卡 '{name}' 不能纳入管理（仅支持物理网卡、网桥和 VLAN 网卡）",
  "iface.invalid_cpu_balance_mask": "无效的 {field} CPU 掩码 '{value}'",
  "iface.create_bridge_failed": "创建网桥 '{name}' 失败",
  "iface.delete_bridge_failed": "删除网桥 '{name}' 失败",
  "iface.vlan.create_vlan_kernel_unsupported":
    "创建 VLAN 网卡 '{name}' 失败：当前内核未启用 VLAN 支持（缺少 8021q 模块或 CONFIG_VLAN_8021Q），请在宿主机执行 modprobe 8021q 或更换内核。",
  "iface.vlan.create_vlan_permission_denied":
    "创建 VLAN 网卡 '{name}' 失败：权限不足（{detail}），请确认以 root 权限运行。",
  "iface.vlan.create_vlan_already_exists":
    "创建 VLAN 网卡 '{name}' 失败：同名网卡已存在。",
  "iface.vlan.create_vlan_parent_not_found":
    "创建 VLAN 网卡 '{name}' 失败：父接口不存在。",
  "iface.vlan.create_vlan_parent_down":
    "创建 VLAN 网卡 '{name}' 失败：父接口处于 down 状态。",
  "iface.vlan.create_vlan_failed": "创建 VLAN 网卡 '{name}' 失败：{detail}",
  "iface.delete_vlan_failed": "删除 VLAN 网卡 '{name}' 失败",
  "iface.set_controller_failed": "更新网卡 '{iface_name}' 的主控网桥失败",
  "iface.change_status_failed": "切换网卡 '{iface_name}' 启停状态失败",
  "iface.change_wifi_mode_failed": "切换网卡 '{iface_name}' 的 Wi-Fi 模式失败",
  "iface.set_cpu_balance_failed":
    "设置网卡 '{iface_name}' 的 CPU 软中断均衡失败",
};
