export default {
  "geo_site.not_found": "找不到 GeoSite 配置 (ID: {0})",
  "geo_site.config_not_found": "找不到 GeoSite 配置 ({0})",
  "geo_site.cache_not_found": "找不到 GeoSite 缓存 (key: {0})",
  "geo_site.file_not_found": "上传中未找到 GeoSite 文件",
  "geo_site.file_read_error": "GeoSite 文件读取错误",
  "geo_site.dat_decode_error": "GeoSite DAT 文件解析错误",
  "geo_site.invalid_lookup_domain": "无效的 GeoSite 查询域名：{0}",
  "geo_ip.not_found": "找不到 GeoIP 配置 (ID: {0})",
  "geo_ip.unsupported_key_options":
    "GeoIP 不支持反向匹配或属性筛选，请将 inverse 设为 false，attribute_key 设为 null",
  "geo_ip.cache_not_found": "找不到 GeoIP 缓存 (key: {0})",
  "geo_ip.file_not_found": "上传中未找到 GeoIP 文件",
  "geo_ip.file_read_error": "GeoIP 文件读取错误",
  "geo_ip.config_not_found": "找不到 GeoIP 配置 ({0})",
  "geo_ip.source_request_failed": "GeoIP 数据源请求失败：{0}",
  "geo_ip.dat_decode_error": "GeoIP DAT 文件解析错误",
  "geo_ip.no_valid_cidr": "GeoIP TXT 文件中没有合法的 CIDR 条目",
  "geo_ip.invalid_lookup_address": "无效的 GeoIP 查询地址：{0}",
  "geo.raw_dat_missing": "找不到 Geo 源文件，请先刷新该数据源",
  "geo.raw_dat_not_ready": "Geo 源文件尚未就绪，已开始后台下载",
  "geo.raw_dat_download_running": "Geo 源文件正在下载中",
  "geo.raw_dat_read_failed": "读取 Geo 源文件失败",
  "geo.task_already_running": "当前数据源已有任务正在运行",
  "geo.task_cancelled": "Geo 任务已取消",
  "dst_ip_rule.not_found": "找不到目标 IP 规则 (ID: {0})",
  "dst_ip_rule.cannot_change_flow":
    "目标 IP 规则 '{0}' 不能移动到其他流；请在目标流中删除并新建规则",
  "dst_ip_rule.invalid_port_range":
    "端口规则范围 {start_port}-{end_port} 无效（要求 1 <= 起始端口 <= 结束端口）",
  "dst_ip_rule.port_rule_index_out_of_range":
    "端口规则优先级索引 {index} 超出范围（要求小于 {max}）",
  "dst_ip_rule.too_many_port_entries":
    "该规则包含 {count} 条去重端口条目（单流上限 {max} 条）",
  "dst_ip_rule.flow_port_rule_limit_exceeded":
    "流 {flow_id} 已启用 {count} 条去重端口规则（上限 {max} 条）",
};
