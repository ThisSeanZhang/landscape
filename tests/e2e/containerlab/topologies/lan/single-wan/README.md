# 单 WAN 的 LAN 到 WAN 拓扑

本场景验证一个 LAN 客户端通过 Landscape 的 IPv4 路由和 NAT 访问 WAN。路由器使用默认 TC 模式。实验节点只有下列数据链路，脚本在路由器容器内经回环地址调用管理 API。

```text
client:eth1 ─── lan0 [ Landscape ] wan0 ─── eth1:wan
```

| 接口 | 地址或用途 |
| --- | --- |
| client 的 eth1 | 静态用例使用 192.0.2.10/24。DHCP 用例从无 IPv4 地址、无默认路由开始 |
| router 的 ld_sw.10 | 192.0.2.1/24，作为客户端的网关和 DHCP 下发的 DNS 服务器 |
| router 的 wan0 | 198.51.100.2/24，转发流量的 NAT 源地址 |
| wan 的 eth1 | 198.51.100.1/24，在 TCP 8080 提供 HTTP 服务并记录请求来源 |

节点和接线见[场景拓扑](topology.clab.yml)。默认入口 `run_single_wan_lab` 在路由器容器内运行 `landscape-webserver config --stdout`，使用[单 WAN 参数](config.sh)生成带版本号的完整配置。路由器和宿主机上的 DHCP 探针读取同一份配置。每轮生成的 UUID 都可能变化，探针应通过配置或 API 获取关联 ID。

拓扑通过 `--disable firewall,time` 显式关闭 WAN 防火墙和时间同步，避免系统默认值变化影响实验。从仓库根目录用 Bash 查看生成结果时，可使用本地构建的同版本二进制。

```bash
source tests/e2e/containerlab/topologies/lan/single-wan/config.sh
target/debug/landscape-webserver config --stdout "${single_wan_config_args[@]}"
```

[VLAN 父接口](../../../cases/lan/vlan-parent/README.md)用例通过 `run_single_wan_lab --external-iface trunk0` 登记额外的未分区接口，启动后再用 API 绑定外部网桥。

[IPv6](../../../cases/lan/ipv6/README.md) 和 [DNS 负缓存](../../../cases/dns/negative-cache/README.md)用例也使用同一入口，启动后通过 API 配置 SLAAC 和 DNS。前者按 VID 10 查询 LAN UUID，后者使用创建上游时返回的 UUID。[多 LAN 拓扑](../multi/README.md)、[双 WAN 拓扑](../../wan/dual-wan/README.md)和 [Gateway 拓扑](../../gateway/wan-to-lan/README.md)也复用这组 CLI 参数。

入口先通过管理 API 确认 lan0 和 wan0 存在，确认 ld_sw.10 已配置网关地址，再检查两个接口上 Landscape 的 TC ingress 程序。使用此拓扑的可运行用例包括[静态 IPv4 转发](../../../cases/lan/static-forward/README.md)、[DHCPv4 首次获租](../../../cases/lan/dhcp-acquire/README.md)、[DHCPv4 续租](../../../cases/lan/dhcp-renew/README.md)、[SLAAC 与 IPv6 DNS](../../../cases/lan/ipv6/README.md)和[ACME DNS-01 签发](../../../cases/acme/dns-01/README.md)。

## 失败定位

拓扑部署开始后，失败的运行会在清理前向标准错误输出客户端地址、路由和 DNS，路由器地址、路由和 TC 过滤器，以及路由器、WAN 服务的日志。DHCP 用例还输出 LAN 设备和租约快照，可以用客户端 MAC 对照。若清理失败，脚本会打印保留的拓扑路径和重试命令。
