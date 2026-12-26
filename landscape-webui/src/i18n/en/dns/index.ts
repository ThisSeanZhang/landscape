export default {
  rule_edit: {
    title: "Rule Editor",
    priority: "Priority",
    qos: "QoS class",
    remark: "Remark",
    filter_result: "Filter result",
    upstream_select: "DNS upstream",
    match_mode: "Match mode",
    match_mode_conditional: "Match specific domains",
    match_mode_catch_all: "Catch-all (all domains)",
    catch_all_alert_title: "Catch-all rule (matches all remaining domains)",
    catch_all_alert_desc:
      'This rule handles any domain not matched by earlier rules. To route specific domains separately, keep this catch-all rule unchanged and click "Add Rule" to create a new rule with a smaller priority number.',
    priority_in_use:
      "Priority {index} is in use. Disabled rules keep their priority.",
    recheck_priority: "Recheck",
    recheck_failed: "Could not refresh flow rules. Try again.",
    load_failed: "Failed to load this rule. Try reloading.",
    reload: "Reload",
    stale_version_warning:
      "This rule was updated elsewhere. Copy any edits you want to keep, then reload before saving.",
    save_network_error:
      "No response from the router while saving. Reload to verify the current config before retrying.",
    invalid_source_import:
      "Clipboard does not contain a valid list of domain match rules. Existing entries were left unchanged.",
    shadowed:
      "An enabled catch-all comes before this rule. Equal priorities are ordered by ascending UUID.",
    shadows_others:
      "This catch-all comes before other enabled rules. To put it last, use a priority number larger than all the others.",
    source_rules_title: "Domain match rules (rule order is ignored)",
    err_upstream_required: "Please select a DNS upstream",
    err_sources_required:
      'Add at least one domain match rule in conditional mode, or switch to "Catch-all (all domains)" to match all domains',
    err_empty_config_value:
      "One or more domain match entries are empty. Fill them in or remove empty rows (an empty keyword rule matches all domains)",
    err_empty_geo_key:
      "One or more Geo Set entries are empty. Select a geo key or remove empty rows",
    confirm_catch_all_change_title: "Confirm catch-all rule change",
    confirm_catch_all_save: "Save anyway",
    confirm_losing_last_catch_all_mode:
      "This is the only enabled catch-all rule in this flow. Switching it to conditional matching will cause unmatched domains to return empty responses (NODATA). To route specific domains, cancel and add a new rule instead. Save anyway?",
    confirm_losing_last_catch_all_disable:
      "This is the only enabled catch-all rule in this flow. Disabling it will cause unmatched domains to return empty responses (NODATA). Disable and save anyway?",
    confirm_converting_catch_all_mode:
      "This rule is currently a catch-all rule (matching all remaining domains). Switching it to conditional matching removes its catch-all behavior. To route specific domains, cancel and add a new rule instead. Save anyway?",
    copy: "Copy",
    paste_replace: "Paste Replace",
    paste_append: "Paste Append",
    add_geo: "+Geo Set",
    add_full: "+Exact Match",
    add_domain: "+Domain Match",
    add_plain: "+Keyword Match",
    add_regex: "+Regex Match",
    add_source_rule: "Add a rule source",
    select_match_type: "Select match type",
    invalid_priority: "Enter a whole number from 0 to 4294967295.",
    source_style_full: "Exact Match",
    source_style_domain: "Domain Match",
    source_style_regex: "Regex Match",
    source_style_plain: "Keyword Match",
    filter_unfilter: "No filter",
    filter_ipv4: "IPv4 only",
    filter_ipv6: "IPv6 only",
    resolve_redirect: "Redirect",
    resolve_upstream: "Custom Upstream",
    resolve_cloudflare: "Cloudflare",
  },
  redirect_edit: {
    title: "DNS Redirect Config",
    remark: "Remark",
    apply_flows: "Applied flows (empty means all flows)",
    apply_flows_placeholder: "Select flow IDs",
    answer_mode: "Answer mode",
    answer_mode_static_ips: "Static IP list",
    answer_mode_all_local_ips: "All local IPs",
    block_metadata_queries: "Deny metadata",
    block_metadata_queries_desc_1:
      "When enabled (default), NS/SOA/TXT/MX/CAA queries matching this rule are intercepted too.",
    block_metadata_queries_desc_2:
      "Disable to pass them through to the upstream resolver, e.g. when certificate issuance (ACME dns-01 validation) runs on the LAN and needs NS records.",
    block_metadata_queries_desc_3:
      "The router's own certificate issuance is not affected.",
    block_metadata_queries_on: "Intercept",
    block_metadata_queries_off: "Pass through",
    redirect_result: "Redirected result",
    all_local_ips_desc:
      "Return all current local IPs visible to the route layer at runtime. A returns IPv4, AAAA returns IPv6, and the client chooses.",
    enter_ip: "Enter IP",
    enter_ip_v46: "Enter an IPv4 or IPv6 address",
    match_rules: "Domain match rules",
    match_rules_header: "Configure domain match rules",
    copy: "Copy",
    paste_replace: "Paste Replace",
    paste_append: "Paste Append",
    default_flow: "Default Flow",
    err_ip_required: "IP address is required",
    err_ip_invalid: "Please enter a valid IPv4 or IPv6 address",
    err_match_rules_required: "At least one domain match rule is required",
  },
  upstream_edit: {
    title: "DNS Upstream Config",
    copy: "Copy",
    paste: "Paste",
    remark: "Remark",
    remark_placeholder: "Used to differentiate upstreams in DNS rule selection",
    ip_validation: "Filter invalid results",
    ip_validation_desc_1:
      "When enabled, private/loopback and other invalid addresses from upstream responses will be filtered.",
    ip_validation_desc_2:
      "If your custom upstream intentionally returns private IPs, keep it disabled.",
    ip_validation_on: "Filter",
    ip_validation_off: "Do not filter",
    exp_pool: "Experimental pool",
    exp_pool_desc_1:
      "When enabled, this upstream uses the experimental self-managed connection pool engine: connection reuse and concurrent scheduling for TCP/UDP/DoT/DoQ/DoH.",
    exp_pool_desc_2:
      "Experimental feature, not yet validated at scale; disable it if you hit issues.",
    exp_pool_on: "On",
    exp_pool_off: "Off",
    preset_fill: "Click buttons to apply presets",
    request_mode: "Upstream request mode",
    type_plaintext: "Plaintext",
    port: "Port",
    unusual_port:
      "{protocol} usually uses port {usual}. Confirm that your upstream serves {protocol} on port {port}.",
    confirm_port: "Confirm upstream port",
    save_custom_port: "Save with this port",
    domain: "Domain",
    domain_placeholder: "Do not include https:// or trailing /dns-query",
    url: "URL",
    url_placeholder: "e.g. /dns-query",
    server_ips: "DNS Server IPs",
    enter_ip: "Enter IP",
    enter_ip_v46: "Enter an IPv4 or IPv6 address",
    err_ip_required: "IP address is required",
    err_ip_invalid: "Please enter a valid IPv4 or IPv6 address",
    err_ips_required: "At least one DNS server IP is required",
    err_domain_required: "Upstream domain is required",
    err_domain_invalid: "Please enter a valid domain",
    warn_default_endpoint:
      "Empty value will fallback to `/dns-query` (warning can be ignored)",
    warn_empty_endpoint_fill: "URL is empty, fallback to `/dns-query`",
  },
  upstream_card: {
    no_config: "No config",
    no_remark: "No remark",
    no_upstream: "No DNS upstream {rule_id}",
    request_mode: "Request Mode",
    request_port: "Request Port",
    domain_addr: "Domain Address",
    upstream_ip: "Upstream IP",
    edit: "Edit",
    delete: "Delete",
    confirm_delete: "Confirm deletion?",
  },
  rule_card: {
    answer_filter: "Answer filter",
    upstream_config: "Upstream",
    match_rules: "Match Rules",
    no_match_rules: "Matches all domains",
    catch_all_badge: "Catch-All",
    shadowed_warning:
      "An earlier catch-all matches the remaining domains first. Equal priorities are ordered by ascending rule UUID.",
    confirm_delete_last_catch_all:
      "This is the only enabled catch-all DNS rule in this flow. Deleting it will cause unmatched domains to return empty responses (NODATA). Delete anyway?",
  },
  rule_drawer: {
    title_default: "Edit Default DNS Rules",
    title_flow: "Edit DNS Rules for Flow: {flow_id}",
    add_rule: "Add Rule",
    export_clipboard: "Export Rules to Clipboard",
    import_clipboard: "Import Rules from Clipboard",
    confirm_import: "Confirm import from clipboard?",
    invalid_import:
      "Could not read a valid array of DNS rules from the clipboard.",
    import_conflict:
      "Priority {index} is in use or repeated in this batch. No rules were imported.",
    import_missing_upstream:
      "Upstream {upstream_id} does not exist on this router. No rules were imported.",
    import_preflight_error:
      "Could not load current rules or upstreams. No rules were imported.",
    import_stale_retry:
      "Rules in this flow just changed. Run the import again to validate against the latest list.",
    import_network_error:
      "No response from the router while importing. Reload the list to verify before retrying.",
    import_refresh_failed:
      "DNS rules were imported, but refreshing the list failed. Reopen the drawer to view them.",
    import_success: "DNS rules imported.",
    legacy_priorities:
      "Existing rules share priorities ({indices}). Rules with the same priority match in ascending UUID order. Assign distinct priorities as you update them.",
    missing_catch_all_title: "No enabled catch-all DNS rule",
    missing_catch_all_desc:
      "This flow has no enabled catch-all rule, so domains not matched by existing rules will return empty responses (NODATA). Keep or add an enabled catch-all rule with a larger priority number (e.g. 10000).",
  },
  check_domain: {
    matched_rule: "Matched DNS rule",
    matched_redirect: "Matched redirect rule",
    baidu: "Baidu",
    ustc: "USTC",
    run_query: "Run DNS query",
    query_result: "DNS Query Results",
    no_records: "No records returned",
    cache_miss: "No cache entry",
    enter_domain: "Enter domain to query",
    test_flow_query: "Test flow: {flow_id} domain query (results not cached)",
    query_instruction:
      "Enter a domain, then click the button on the right or press Enter",
    diagnostic_hint:
      "Regular query is diagnostic only and does not write runtime cache",
    delete_cache: "Delete Cache",
    refresh_cache: "Force refresh cache",
    confirm_delete_cache: "Delete the cache entry for this query result?",
    confirm_refresh_cache:
      "Query upstream again and overwrite the cache entry for this result?",
    delete_cache_success: "DNS cache entry deleted",
    refresh_cache_success: "DNS cache refreshed from upstream",
    query_filtered_hint:
      "This record type is filtered by rule, so runtime will not serve or store cache for it",
    upstream_result: "DNS Upstream Query Results",
    cache_result: "DNS Internal Cache Results",
    redirect_result: "Domain Redirect Results",
  },
  redirect_card: {
    apply_to: "Applied to",
    default_flow: "Default Flow",
    all_flows: "All Flows",
    answer_mode: "Answer mode",
    answer_mode_static_ips: "Static IP list",
    answer_mode_all_local_ips: "All local IPs",
    block_metadata_queries: "Metadata queries",
    block_metadata_queries_on: "Intercepted",
    block_metadata_queries_off: "Passed through",
    response_info: "Response Info",
    response_all_local_ips: "Return all current local IPs at runtime",
    response_block: "Empty result, treated as block",
  },
  select_upstream: {
    redirect_flow_id: "Redirect Flow ID",
    default_ali: "Aliyun",
  },
};
