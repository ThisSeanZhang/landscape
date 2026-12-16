# 多 LAN 的 Access 与 Trunk 混合拓扑

[拓扑](topology.clab.yml)复用[单 WAN 初始化配置](../single-wan/landscape_init.toml)。[附加配置](extra.toml)增加两个成员口和 VID 20、30 的 DHCP、SLAAC 与路由服务。三个网关分别位于 `ld_sw.10`、`ld_sw.20` 和 `ld_sw.30`。

| 路由器接口 | 对端 | 线上标签 | IPv4 网段或用途 |
| --- | --- | --- | --- |
| lan0 | client 的 eth1 | 无，PVID 10 | 192.0.2.0/24 |
| lan1 | trunk 的 eth1 | 无，PVID 10 | 192.0.2.0/24 |
| lan1 | trunk 的 v20 中的 eth1.20 | 20 | 10.0.20.0/24 |
| lan1 | trunk 的 v30 中的 eth1.30 | 30 | 10.0.30.0/24 |
| lan2 | access 的 eth1 | 无，PVID 20 | 10.0.20.0/24 |
| wan0 | wan 的 eth1 | 无 | 198.51.100.1 提供 HTTP |
| proxy0 | proxy 的 eth1 | Docker 分流标签 | 接收转发帧 |

[多 LAN 用例](../../../cases/lan/multi/README.md)在 trunk 容器中创建独立的网络命名空间 v20 和 v30。两个客户端有独立的路由表和 MAC，跨 VID 请求必须经过路由器。抓包点放在 trunk 的 eth1 上，同一链路上可以看到入站和出站两份帧。
