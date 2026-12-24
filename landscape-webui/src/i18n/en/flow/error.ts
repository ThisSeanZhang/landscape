export default {
  "flow_rule.not_found": "Flow rule not found (ID: {0})",
  "flow_rule.flow_id_not_found": "Flow {0} does not exist",
  "flow_rule.duplicate_flow_id": "Flow ID {0} is already in use",
  "flow_rule.duplicate_entry": "Duplicate entry match rule: {0}",
  "flow_rule.conflict_entry":
    "Entry rule '{rule}' conflicts with flow '{flow_remark}' (ID: {flow_id})",
  "flow_rule.invalid_target_weight":
    "At least one configured flow target must have a positive weight",
  "flow_rule.too_many_targets":
    "Flow rule cannot have more than 16 targets (load balancing uses 16 slots)",
  "flow_rule.device_not_found": "Flow device target not found (ID: {0})",
  "flow_rule.reserved_flow_id":
    "Flow ID {0} is reserved for the default flow and cannot be used by a flow config",
  "flow_rule.flow_id_out_of_range": "Flow ID {flow_id} must be <= {max}",
  "flow_rule.invalid_prefix_len":
    "Flow entry rule prefix_len ({prefix_len}) must be <= {max_prefix_len} for {ip}",
};
