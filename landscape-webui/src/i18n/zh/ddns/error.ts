export default {
  "ddns.job_not_found": "找不到 DDNS 任务 (ID: {0})",
  "ddns.task_in_progress": "该 DDNS 任务 (ID: {0}) 已有同步在进行，请先取消",
  "ddns.provider_profile_not_found": "找不到 DNS 服务商配置 (ID: {0})",
  "ddns.empty_zone_name": "DNS 区域名称不能为空",
  "ddns.zone_name_wildcard": "DNS 区域名称不能包含通配符",
  "ddns.invalid_zone_name": "无效的 DNS 区域名称 '{zone_name}'",
  "ddns.empty_record_name": "DDNS 记录名称不能为空",
  "ddns.invalid_record_name": "无效的 DDNS 记录名称 '{name}'",
  "ddns.wildcard_not_leading_label":
    "通配符 DDNS 记录 '{name}' 只能出现在最前面的标签",
  "ddns.invalid_wildcard_record": "无效的通配符 DDNS 记录 '{name}'",
  "ddns.zero_ttl": "设置 TTL 时必须大于 0",
  "ddns.zero_max_ips_per_record": "每条记录最大 IP 数量必须大于 0",
  "ddns.empty_records": "至少需要配置一条 DDNS 记录",
  "ddns.empty_sources": "至少需要配置一个 DDNS 地址来源",
  "ddns.duplicate_source": "不允许配置重复的 DDNS 地址来源",
  "ddns.duplicate_record":
    "区域 '{zone_name}' 下存在重复的 DDNS 记录 '{record}'",
  "ddns.provider_unavailable": "DNS 服务商不可用: {0}",
  "ddns.zone_access_denied": "无法访问 DNS 区域: {0}",
};
