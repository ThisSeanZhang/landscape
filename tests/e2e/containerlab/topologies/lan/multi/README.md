# 多 LAN 的 Access 与 Trunk 混合拓扑

[拓扑](topology.clab.yml)使用独立的[初始化配置](landscape_init.toml)，包含 VID 10、20、30 的 DHCP、SLAAC 与路由服务，以及用于测试重新分配的孤儿配置。三个网关分别位于 `ld_sw.10`、`ld_sw.20` 和 `ld_sw.30`。用例启动前会追加[分流配置](../../../cases/lan/multi/policy.toml)，其中的 WAN 引用依赖固定的链路 UUID。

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
