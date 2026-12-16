# 双 WAN 拓扑

```text
                              wan0 ─── eth1:wan
client:eth1 ─── lan0 [ Landscape ]
                              wan1 ─── eth1:backup
```

[拓扑](topology.clab.yml)包含四个隔离节点。[路由器配置](landscape_init.toml)使用 LAN 10、静态 IPv4 WAN 和两条 DHCPv6-PD 链路。[主备用例](../../../cases/wan/flow-failover/README.md)启动两端的 PD 应答器并配置客户端。

| 节点 | IPv4 地址 | IPv6 地址或委派前缀 |
| --- | --- | --- |
| client | 192.0.2.10/24 | 2001:db8:1000:1::2/64 |
| router 的 ld_sw.10 | 192.0.2.1/24 | 2001:db8:1000:1::1/64 |
| wan 对接 wan0 | 网关 198.51.100.1，路由器 198.51.100.2 | 2001:db8:1000::/56 |
| backup 对接 wan1 | 网关 203.0.113.1，路由器 203.0.113.2 | 2001:db8:2000::/56 |

两个 WAN 节点使用各自的链路本地地址作为 IPv6 网关。主线额外挂载可独立移除的健康检查地址 198.51.100.9/32。
