# 单 LAN 的 SLAAC、RA 与 IPv6 DNS

在仓库根目录运行 `just e2e-lan-ipv6`。用例在[单 WAN 拓扑](../../../topologies/lan/single-wan/README.md)上加载 [IPv6 配置](slaac.toml)，通过 LAN UUID 把 SLAAC 服务绑定到 VID 10。

1. 等待 `ld_sw.10` 上出现全局 IPv6 地址，重新启用客户端接口以请求 RA。
2. 确认客户端从 `2001:db8:10:1::/64` 获得已完成 DAD 的地址，且默认路由来自 RA。
3. 通过 IPv6 UDP 向网关的 53 端口查询 `v6.example.org`，核对事务 ID 与 AAAA 记录 `2001:db8:10::53`。本地 DNS 规则提供应答，运行时无需外部网络。
