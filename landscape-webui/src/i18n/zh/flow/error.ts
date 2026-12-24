export default {
  "flow_rule.not_found": "找不到流规则 (ID: {0})",
  "flow_rule.flow_id_not_found": "流 {0} 不存在",
  "flow_rule.duplicate_flow_id": "流 ID {0} 已被占用",
  "flow_rule.duplicate_entry": "入口匹配规则存在重复项: {0}",
  "flow_rule.conflict_entry":
    "入口规则 '{rule}' 与流 '{flow_remark}' (ID: {flow_id}) 冲突",
  "flow_rule.invalid_target_weight": "至少需要一个已配置的流量目标具有正权重",
  "flow_rule.too_many_targets":
    "流规则最多只能有 16 个目标（负载均衡使用 16 个槽位）",
  "flow_rule.device_not_found": "流设备目标不存在 (ID: {0})",
  "flow_rule.reserved_flow_id": "流 ID {0} 为默认流保留，不能用于流配置",
  "flow_rule.flow_id_out_of_range": "流 ID {flow_id} 必须 <= {max}",
  "flow_rule.invalid_prefix_len":
    "入口匹配规则前缀长度 ({prefix_len}) 必须 <= {max_prefix_len}（{ip}）",
};
