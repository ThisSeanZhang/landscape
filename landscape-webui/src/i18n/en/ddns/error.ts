export default {
  "ddns.job_not_found": "DDNS job not found (ID: {0})",
  "ddns.task_in_progress":
    "A sync task is already running for this DDNS job (ID: {0}); cancel it first",
  "ddns.provider_profile_not_found": "DNS provider profile not found (ID: {0})",
  "ddns.empty_zone_name": "DNS zone name must not be empty",
  "ddns.zone_name_wildcard":
    "DNS zone name must not contain wildcard characters",
  "ddns.invalid_zone_name": "Invalid DNS zone name '{zone_name}'",
  "ddns.empty_record_name": "DDNS record name must not be empty",
  "ddns.invalid_record_name": "Invalid DDNS record name '{name}'",
  "ddns.wildcard_not_leading_label":
    "Wildcard DDNS record '{name}' must only appear as the leading label",
  "ddns.invalid_wildcard_record": "Invalid wildcard DDNS record '{name}'",
  "ddns.zero_ttl": "TTL must be greater than 0 when provided",
  "ddns.zero_max_ips_per_record": "max_ips_per_record must be greater than 0",
  "ddns.empty_records": "At least one DDNS record is required",
  "ddns.empty_sources": "At least one DDNS source is required",
  "ddns.duplicate_source": "Duplicate DDNS source is not allowed",
  "ddns.duplicate_record":
    "Duplicate DDNS record '{record}' under zone '{zone_name}'",
  "ddns.provider_unavailable": "DNS provider is not available: {0}",
  "ddns.zone_access_denied": "Cannot access DNS zone: {0}",
};
