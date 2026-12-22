export default {
  time_title: "时间同步配置",
  save_time: "保存时间同步配置",
  time_enabled: "启用时间同步",
  time_server_enabled: "提供 NTP 授时",
  time_server_desc:
    "需启用时间同步。监听所有接口的 UDP 123 端口。请在 DHCPv4 服务中单独配置选项 42。",
  time_server_running: "授时服务运行中",
  time_server_waiting: "正在监听，校时成功前不响应请求",
  time_server_failed: "授时服务启动失败（{error}）",
  time_server_unavailable: "无法获取授时服务状态",
  time_servers: "时间服务器",
  time_servers_desc:
    "每行一个服务器（主机名:端口）；留空使用上方提示中的默认服务器。",
  time_interval: "同步间隔（秒）",
  time_timeout: "请求超时（秒）",
  time_threshold: "校时阈值（毫秒）",
  time_samples: "每个服务器采样数",
};
