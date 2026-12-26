export default {
  "wan_link.portal_profile_in_use":
    "下列 WAN 仍引用此模板，请先解除绑定。{links}",
  "wan_link.portal_profile_not_found": "找不到认证模板 {id}",
  "wan_link.portal_profile_conflict": "认证模板名称 {name} 已存在",
  "wan_link.portal.profile_version_conflict":
    "认证模板已变更。请重新核对并确认最新的请求目标地址。",
  "wan_link.portal.bindings_changed":
    "关联的 WAN 已变更。请重新核对关联列表并确认后再保存。",
  "wan_link.invalid_portal": "Portal 配置无效，{reason}",
  "wan_link.not_found": "找不到 WAN 链路 (ID: {0})",
  "wan_link.runtime_status_not_found": "找不到 WAN 链路的运行时状态 (ID: {0})",
  "wan_link.in_use":
    "WAN 链路“{link}”仍在使用，请先解除或修改以下引用：{references}。",
  "wan_link.unknown_reference": "引用的 WAN 链路 '{link_id}' 不存在",
  "wan_link.empty_attach_iface": "挂载网卡名称不能为空",
  "wan_link.invalid_attach_iface": "WAN 接口名称 '{iface_name}' 无效或已被保留",
  "wan_link.gateway_equals_address": "WAN 静态 IPv4 地址 {ip} 不能与网关相同",
  "wan_link.lan_address_conflict": "WAN 静态 IPv4 地址 {ip} 已分配给 LAN",
  "wan_link.attach_iface_missing": "找不到挂载网卡 '{iface_name}'",
  "wan_link.invalid_chain_id":
    "link_chain_id ({chain_id}) 必须为 0（未分配）或介于 {min}～{max} 之间",
  "wan_link.empty_ppp_iface": "PPPoE 接口名称不能为空",
  "wan_link.invalid_ppp_iface":
    "PPPoE 接口名称 '{iface_name}' 无效或已被保留（仅允许 1～{max_len} 位 ASCII 字母、数字、'-' 或 '_'，且不能有首尾空格）",
  "wan_link.ppp_same_as_attach":
    "PPPoE 接口名称 '{iface_name}' 不能与挂载物理网卡相同",
  "wan_link.empty_ppp_field": "PPPoE 字段 '{field}' 不能为空",
  "wan_link.ppp_field_too_long":
    "PPPoE 字段 '{field}' 长度不能超过 {max_len} 个字符",
  "wan_link.ppp_field_forbidden_chars":
    "PPPoE 字段 '{field}' 包含非法字符（换行或双引号）",
  "wan_link.invalid_expected_pd_len":
    "expected_pd_len ({len}) 必须介于 56～64 之间",
  "wan_link.invalid_mss_clamp_size":
    "clamp_size ({clamp_size}) 必须介于 536～1500 之间",
  "wan_link.health_check.nothing_to_probe":
    "启用健康检查时必须配置探测目标或开启网关探测",
  "wan_link.health_check.too_many_targets":
    "健康检查 ICMP 目标数量不能超过 {max} 个",
  "wan_link.health_check.invalid_reliability":
    "健康检查可靠性阈值 ({reliability}) 必须介于 1～100 之间",
  "wan_link.health_check.reliability_exceeds_targets":
    "健康检查可靠性阈值 ({reliability}) 不能超过探测目标总数 ({target_count})",
  "wan_link.health_check.zero_interval": "健康检查探测间隔不能为 0",
  "wan_link.health_check.invalid_timeout":
    "健康检查超时时间 ({timeout_ms}ms) 必须介于 1～10000 毫秒之间",
  "wan_link.health_check.timeout_ge_interval":
    "健康检查超时时间 ({timeout_ms}ms) 必须小于探测间隔 ({interval_secs}s)",
  "wan_link.health_check.invalid_threshold":
    "健康检查阈值 {field} ({value}) 必须介于 1～100 之间",
  "wan_link.duplicate_ethernet_link":
    "挂载网卡 '{iface_name}' 已存在以太网类型的 WAN 链路",
  "wan_link.pppoe_mode_conflict":
    "网卡 '{iface_name}' 不能同时启用原生 PPPoE 与基于 PPPD 的 PPPoE",
  "wan_link.ppp_iface_in_use": "PPPoE 接口名称 '{ppp_iface_name}' 已被使用",
  "wan_link.attach_is_ppp_device":
    "挂载网卡 '{iface_name}' 不能是已有的 PPP 接口",
  "wan_link.ppp_iface_conflict":
    "PPPoE 接口 '{ppp_iface_name}' 与现有网卡名称冲突",
  "wan_link.vlan.invalid_vid": "VLAN {field} ({vid}) 必须介于 1～4094 之间",
  "wan_link.vlan.invalid_pcp": "VLAN {field} ({pcp}) 必须介于 0～7 之间",
  "wan_link.vlan.invalid_tpid":
    "QinQ outer_tpid ({tpid}) 必须为 0x88a8 (802.1ad) 或 0x8100 (802.1Q)",
  "wan_link.vlan.nested":
    "VLAN 网卡“{iface_name}”已处理标签，WAN 链路不能再配置 VLAN 封装。",
  "wan_link.vlan.unsupported_for_pppd":
    "WAN 链路在 PPPD 模式下不支持原生 VLAN；请将 PPPD 挂载到内核 VLAN 接口",
  "wan_link.delete_enabled_pppd": "请先停用 PPPD 链路 (ID: {0}) 后再删除",
  "wan_shaper.not_found": "找不到 WAN 链路限速配置 '{0}'",
  "wan_shaper.unknown_reference": "引用的 WAN 链路 '{link_id}' 不存在",
  "wan_shaper.duplicate_link": "WAN 链路 '{link_id}' 已配置过限速规则",
  "wan_shaper.invalid_egress_kbps":
    "启用限速时 egress_kbps ({value}) 必须介于 1～{max} 之间",
  "wan_shaper.invalid_overhead": "overhead ({value}) 必须介于 -64～256 之间",
  "wan_shaper.invalid_mpu": "mpu ({value}) 不能超过 256",
};
