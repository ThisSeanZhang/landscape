export default {
  "dns_service.doh_port_conflict":
    "DoH port {port} is reserved for DNS/UDP and DNS/TCP",
  "dns_check.flow_not_found": "DNS flow runtime not found (Flow: {0})",
  "dns_check.refresh_requires_rule":
    "No upstream DNS rule matched for refresh: {0}",
  "dns_check.refresh_redirected":
    "DNS refresh is unavailable because this domain is redirected: {0}",
  "dns_check.refresh_failed": "DNS upstream refresh failed: {0}",
  "dns_service.protocol": "DNS upstream returned a protocol error: {0}",
  "dns_service.timeout": "DNS upstream lookup timed out",
  "dns_service.internal": "DNS service internal error",
  "dns_service.io": "DNS service I/O error",
  "dns_service.cache": "DNS cache error",
  "dns_service.config_source": "Failed to load DNS runtime configuration",
  "dns_domain.invalid": "Invalid domain name '{domain}'",
  "dns_rule.not_found": "DNS rule not found (ID: {0})",
  "dns_rule.index_conflict":
    "DNS rule priority {index} is already in use in flow {flow_id}. Choose a different priority. Disabled rules keep their priority.",
  "dns_rule.cannot_change_flow":
    "DNS rule '{0}' cannot be moved to another flow; delete it and create a new rule in the target flow instead",
  "dns_upstream.not_found": "DNS upstream config not found (ID: {0})",
  "dns_redirect.not_found": "DNS redirect rule not found (ID: {0})",
};
