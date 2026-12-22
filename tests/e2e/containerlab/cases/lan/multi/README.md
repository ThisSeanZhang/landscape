# 多 LAN 转发、邻居变化和分流

在仓库根目录运行 `just e2e-lan-multi`。[脚本](run.sh)通过 CLI 生成基础配置，首次启动时一并导入[两条孤儿 DHCP 配置](orphans.toml)。[探针](probe.py)通过 API 配置[多 LAN 拓扑](../../../topologies/lan/multi/README.md)的 SLAAC、分流和 DNS 规则，并核对实际报文、内核状态及 BPF 表。重启后只做验证，不重复下发配置。

| 场景 | 通过条件 |
| --- | --- |
| 接入 | 三个成员口均挂载 TC。五个客户端从各自的 DHCP 池获租并获得正确的默认路由 |
| 转发 | 同 LAN 二层通信、跨 LAN IPv4 和 IPv6、同一 Trunk 的 VID 20 与 30 互访成功。WAN 看到 NAT 后的源地址，回程按成员模式带一个正确标签或不带标签 |
| 邻居回退 | 已知出口的 IPv4 报文直接到成员口。保留邻居但删除 FDB 后在 `ld_sw.20` 抓到回退报文。删除邻居后再次访问能恢复直转 |
| 漂移与重建 | 同一 IP 和 MAC 从 lan2 移到 lan1 后出口和标记随之变化。删除、加回 lan2 不影响 Trunk。重建 `ld_sw.20` 后旧 ifindex 的邻居消失 |
| 分流 | 查询 `split.example.org` 时，默认、MAC、源 IP 三条规则分别返回 `192.0.2.100`、`192.0.2.107`、`192.0.2.108`。MAC 命中 flow 7 的两个 UDP 报文到达 proxy，线上只带 VID 3079。源 IP 命中 flow 8 后通过 WAN 访问 HTTP |
| 重复链路本地地址 | VID 20 和 30 同时使用 `fe80::9`，查询相同网关链路本地地址时，按 MAC 分别得到 `192.0.2.100` 和 `192.0.2.107`。路由器能按接口访问两端，删除 VID 20 的邻居后 VID 30 仍然可达 |
| 逐项保存 | 分别创建两个 LAN 并添加成员，拒绝占用中的 VID 和过期版本。通过空闲 VID 完成交换，检查端口标签，逐个删除后恢复原拓扑 |
| 挂载状态 | 比较状态 API 和内核中的 TC、XDP、ifindex，并核对共享端口实际启用路由的 VID |
| 路由转发 | 切换 LAN 的路由开关，检查共享接口上参与转发的 VID |
| 孤儿配置 | 拒绝覆盖已有 DHCPv4 配置，重新分配后检查启用状态。删除另一条配置，重启后确认孤儿列表为空 |
| 端口限制 | 拒绝第二个 Native。批量配置一个 Native 加八个 Tagged 后拒绝第九个 Tagged，已有配置及转发保持正常 |
| 重启 | 发送 SIGTERM 并使用原 SQLite 重启 Landscape，检查 Trunk 成员、WAN、跨 LAN、VMAC 和 MAC 分流 DNS |

Docker 用例使用真实 proxy 容器及其 veth，通过 Landscape 的注册 socket 传递容器 ID 和接口索引。[本地模拟接口](docker_info.py)仅提供实验容器的身份信息和空网络列表，宿主机 Docker socket 不挂入路由器。测试范围到 proxy 接收报文为止，未覆盖 Docker 守护进程事件、代理应用处理或代理回程。

## 原生 XDP 与混合模式

运行 `just e2e-lan-multi-xdp` 会用全新拓扑执行两遍上述用例。默认的 `just e2e-lan-multi` 仍只启用 TC。

| 运行方式 | 预期的驱动模式 XDP 入口 |
| --- | --- |
| `E2E_LAN_XDP=1 just e2e-lan-multi` | lan0、lan1、lan2 和 wan0 |
| `E2E_LAN_XDP=mixed just e2e-lan-multi` | 仅 lan1，WAN 和 Access 口保留 TC |

探针核对实际挂载的程序、XDP 重定向能力表、成员移除和恢复，以及进程重启后的状态。所有成员口仍需挂载 `tc_lan_member`。路由器通过 `xdp_lan_member` 识别网关 MAC 和 VLAN，再按内层协议选择共享的 IPv4 或 IPv6 路由程序。

这组用例需要宿主机支持 veth 原生 XDP。脚本将实验链路的 MTU 设为 1500，使用项目的 Clang 在对端安装只返回 `XDP_PASS` 的程序，让 veth 能接收 XDP 重定向。显式要求原生 XDP 的用例会在实际回退到 TC 时失败。
