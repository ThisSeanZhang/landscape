export default {
  "dns_service.doh_port_conflict":
    "DoH 端口 {port} 已保留给 DNS/UDP 和 DNS/TCP",
  "dns_check.flow_not_found": "找不到 DNS Flow 运行时 (Flow: {0})",
  "dns_check.refresh_requires_rule":
    "当前域名没有匹配到可刷新的上游 DNS 规则: {0}",
  "dns_check.refresh_redirected":
    "当前域名命中了 DNS 重定向，不能执行回源刷新: {0}",
  "dns_check.refresh_failed": "DNS 回源刷新失败: {0}",
  "dns_service.protocol": "DNS 上游返回协议错误: {0}",
  "dns_service.timeout": "DNS 上游查询超时",
  "dns_service.internal": "DNS 服务内部错误",
  "dns_service.io": "DNS 服务输入输出错误",
  "dns_service.cache": "DNS 缓存错误",
  "dns_service.config_source": "DNS 运行时配置加载失败",
  "dns_domain.invalid": "无效的域名: '{domain}'",
  "dns_rule.not_found": "找不到 DNS 规则 (ID: {0})",
  "dns_rule.index_conflict":
    "流 {flow_id} 中的 DNS 规则优先级 {index} 已被占用。请选择其他优先级，停用的规则也会保留优先级。",
  "dns_rule.cannot_change_flow":
    "DNS 规则 '{0}' 不能移动到其他流；请在目标流中删除并新建规则",
  "dns_upstream.not_found": "找不到 DNS 上游配置 (ID: {0})",
  "dns_redirect.not_found": "找不到 DNS 重定向规则 (ID: {0})",
};
