# 多 LAN 的 Access 与 Trunk 混合拓扑

[拓扑](topology.clab.yml)复用[单 WAN 参数](../single-wan/config.sh)，通过 `--lan-member lan1 --external-iface lan2` 增加 VID 10 的成员口并登记备用接口。管理 API 只能查询、分配和删除孤儿服务，因此首次导入时保留[两条孤儿 DHCP 配置](../../../cases/lan/multi/orphans.toml)，它们不引用本轮生成的网络 UUID。

启动后，[用例脚本](../../../cases/lan/multi/run.sh)通过 API 在 `lan1` 上添加 VID 20、30 和对应的 DHCP 服务。[探针](../../../cases/lan/multi/probe.py)将 `lan2` 以无标签方式加入 VID 20，再按本轮的 LAN 和 WAN UUID 配置 SLAAC、分流与 DNS 规则。三个网关分别位于 `ld_sw.10`、`ld_sw.20` 和 `ld_sw.30`。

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
