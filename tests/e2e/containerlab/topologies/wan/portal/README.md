# WAN Portal 拓扑

四节点纯 Linux 拓扑，在 Landscape WAN 与模拟互联网服务器之间插入一台运行 `dnsmasq` 与 `nftables` 的开源 Portal 接入网关（AC）：

```text
client ── lan0 [router] wan0 ── eth1 [portal] eth2 ── eth1 [wan]
```

## 节点角色

| 节点 | 说明 |
| --- | --- |
| `client` | LAN 客户端，验证未认证时被内核防火墙拦截、认证后真实经 Landscape NAT 访问 `wan` |
| `router` | Landscape 路由器，`lan0` 接 LAN，`wan0` 通过 DHCPv4 获取地址和上游 DNS |
| `portal` | Portal 网关（`eth1` `198.51.100.1/24`，`eth2` `203.0.113.1/24`），提供 DHCP/DNS、内核 `nftables` 拦截/放行与多协议认证服务端 |
| `wan` | 模拟互联网测试站点（`203.0.113.2/24`），提供 `http://probe.test/ok`（200）和 `/generate_204`（204） |

所有节点均复用本仓库自建的 `landscape-e2e`（`wan-portal` stage）镜像，不依赖闭源镜像或 KVM。通过 [wan/portal](../../../cases/wan/portal/README.md) 启动。
