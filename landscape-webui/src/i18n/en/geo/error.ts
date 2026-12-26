export default {
  "geo_site.not_found": "GeoSite config not found (ID: {0})",
  "geo_site.config_not_found": "GeoSite config not found ({0})",
  "geo_site.cache_not_found": "GeoSite cache not found (key: {0})",
  "geo_site.file_not_found": "GeoSite file not found in upload",
  "geo_site.file_read_error": "GeoSite file read error",
  "geo_site.dat_decode_error": "GeoSite DAT file decode error",
  "geo_site.invalid_lookup_domain": "Invalid GeoSite lookup domain: {0}",
  "geo_ip.not_found": "GeoIP config not found (ID: {0})",
  "geo_ip.unsupported_key_options":
    "GeoIP keys do not support inverse=true or a non-null attribute_key",
  "geo_ip.cache_not_found": "GeoIP cache not found (key: {0})",
  "geo_ip.file_not_found": "GeoIP file not found in upload",
  "geo_ip.file_read_error": "GeoIP file read error",
  "geo_ip.config_not_found": "GeoIP config not found ({0})",
  "geo_ip.source_request_failed": "GeoIP source request failed: {0}",
  "geo_ip.dat_decode_error": "GeoIP DAT file decode error",
  "geo_ip.no_valid_cidr": "GeoIP TXT file contains no valid CIDR entries",
  "geo_ip.invalid_lookup_address": "Invalid GeoIP lookup address: {0}",
  "geo.raw_dat_missing": "Geo source file not found, refresh the source first",
  "geo.raw_dat_not_ready": "Geo source not ready, background download started",
  "geo.raw_dat_download_running": "Geo source download already running",
  "geo.raw_dat_read_failed": "Failed to read Geo source file",
  "geo.task_already_running": "A Geo task is already running for this source",
  "geo.task_cancelled": "Geo task cancelled",
  "dst_ip_rule.not_found": "Destination IP rule not found (ID: {0})",
  "dst_ip_rule.cannot_change_flow":
    "Destination IP rule '{0}' cannot be moved to another flow; delete it and create a new rule in the target flow instead",
  "dst_ip_rule.invalid_port_range":
    "Port rule range {start_port}-{end_port} is invalid (require 1 <= start_port <= end_port)",
  "dst_ip_rule.port_rule_index_out_of_range":
    "Port rule index {index} is out of range (require index < {max})",
  "dst_ip_rule.too_many_port_entries":
    "Port rule defines {count} distinct port entries (maximum {max} per flow)",
  "dst_ip_rule.flow_port_rule_limit_exceeded":
    "Flow {flow_id} has {count} enabled distinct port rules (maximum {max})",
};
