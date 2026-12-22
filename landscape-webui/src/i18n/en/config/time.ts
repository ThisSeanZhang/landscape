export default {
  time_title: "Time Synchronization",
  save_time: "Save Time Config",
  time_enabled: "Enable Time Sync",
  time_server_enabled: "Serve NTP",
  time_server_desc:
    "Requires time sync. Listens on UDP port 123 on all interfaces. Configure option 42 separately in DHCPv4.",
  time_server_running: "NTP server running",
  time_server_waiting:
    "Listening. Requests will be ignored until the clock is synchronized.",
  time_server_failed: "NTP server failed ({error})",
  time_server_unavailable: "NTP server status unavailable",
  time_servers: "Time Servers",
  time_servers_desc:
    "One server per line (hostname:port). Leave empty to use the default servers shown above.",
  time_interval: "Sync Interval (seconds)",
  time_timeout: "Request Timeout (seconds)",
  time_threshold: "Step Threshold (ms)",
  time_samples: "Samples per Server",
};
