export default {
  "lan_network.duplicate_id": "LAN 标识 {id} 重复。",
  "lan_network.duplicate_member": "网卡 {iface_name} 在 LAN {id} 中重复出现。",
  "lan_network.invalid_route":
    "请检查下一跳和子网的地址族是否一致，以及前缀长度是否有效。",
  "lan_network.apply_pending": "LAN 配置已保存，暂未生效，系统将自动重试。",
  "lan_network.duplicate_untagged":
    "网卡 {iface_name} 已有一个普通接入网络，无法再选。",
  "lan_network.too_many_tagged":
    "网卡 {iface_name} 最多可加入 {max} 个带标签的网络。",
  "lan_network.invalid_id": "请选择有效的 LAN。",
  "lan_network.invalid_iface_name": "网卡名称 {iface_name} 无效。",
  "lan_network.unsupported_interface":
    "接口 {iface_name} 无法用于 LAN。请选择具有非零单播 MAC 地址的以太网接口。",
  "lan_network.invalid_mac": "请输入非零的单播 MAC 地址。",
  "lan_network.invalid_member": "网卡 {iface_name} 无法加入此 LAN。",
  "lan_network.invalid_pcp": "PCP {pcp} 超出范围，请输入 0 到 7。",
  "lan_network.invalid_vid": "VID {vid} 超出范围，请输入 1 到 4094。",
  "lan_network.untagged_only": "网卡 {iface_name} 仅支持普通接入。",
  "lan_network.vid_in_use": "VID {vid} 已被 {owner} 使用。",
  "lan_network.iface_in_use": "网卡 {iface_name} 仍在 LAN 中使用。",
  "lan_network.orphan_not_found": "该孤儿配置已被处理，请刷新页面。",
  "lan_network.service_exists": "目标 LAN 已有同类服务配置，请选择其他 LAN。",
  "lan_network.unknown_network": "找不到指定的 LAN，请重新选择。",
  "lan_network.managed_by_container":
    "该 LAN 由原生容器网络自动管理，请在容器网络页面进行修改或删除。",
};
