# lan/single-arm

[拓扑](../../../topologies/lan/single-arm)中路由器只有一个数据口 `lan0`。交换机通过这根链路连接两个 LAN 客户端和一个上游 HTTP 服务。

| 流量 | 交换机到路由器的链路 | 路由器接口 |
| --- | --- | --- |
| 本地客户端 | 不带标签，PVID 10 | `ld_sw.10` |
| 访客客户端 | VLAN 20 | `ld_sw.20` |
| 上游 | VLAN 41 | `wan0@lan0` |

运行 `just e2e-lan-single-arm` 验证 TC。运行 `just e2e-lan-single-arm-xdp` 还会在 `lan0` 上启用并检查 XDP，WAN 子接口仍使用 TC。XDP 用例需要支持 BPF 的 clang 和支持原生 XDP 的 veth。

- 首次启动时，CLI 只配置 `lan0` 上的 VID 10。[脚本](run.sh)等待 LAN 就绪后，通过 API 添加带标签的 VID 20 和 DHCP 服务，再在 `lan0` 上创建独立的 VLAN 41 网卡 `wan0`，配置静态地址、路由和 NAT。
- 两个客户端分别发出 HTTP 请求并核对响应。上游必须记录 NAT 后的源地址 `198.51.100.2`。
- 交换机应在 VLAN 41 的 trunk 端口学到 WAN MAC，路由器的 LAN 网桥在 `lan0` 上不应接入 VID 41。
- 另建 `lan0.42` 并关闭开机启用。停止 Landscape，移除内核中的 `wan0` 和 `lan0.42`，再用原数据库启动。检查自动重建的 `lan0.42` 仍处于 DOWN 状态，并用新的请求重复验证 `wan0` 转发。
