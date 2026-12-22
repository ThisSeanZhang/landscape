# lan/vlan-parent

运行 `just e2e-lan-vlan-parent`。用例复用[单 WAN 拓扑](../../../topologies/lan/single-wan)。脚本先在路由器容器内创建 Dummy 接口 `trunk0`，再用 `--external-iface trunk0` 将它登记为未分区的外部接口。它用来测试 VLAN 父接口的状态和分区限制，转发流量仍走 `lan0` 和 `wan0`。

路由器启动后，脚本通过 LAN API 分别绑定 `br-ext`、`br-boot`、`br-cpu` 和 `br-zone`。这四个网桥在显式纳管前应保持未纳管，`br-free` 始终不绑定 LAN。

- 在 WAN 口 `wan0` 创建独立 VLAN，或在 LAN 口 `lan0` 复用 LAN 的 VID 10，均应返回 409。内核和配置中均不应残留子接口。
- 已加入 LAN 网桥的 `lan0` 可以创建独立的 `lan0.41`，新建和手动重建后子接口均应处于 UP 状态。离开 LAN 前仍须解除原有 LAN 关联。加入自定义网桥的接口不能创建 VLAN。
- 手动停用 `trunk0` 后创建 VLAN，父子接口均应保持 DOWN。启用父口后可单独启用子接口。
- 未纳管的直连网桥 `br-zone` 显式纳管时应写入 LAN 配置，重复请求保留原版本和 LAN 绑定。空闲网桥 `br-free` 直接切区应返回 409。
- 外部网桥已直接绑定 LAN，显式纳管后修改开机启用设置或清除 CPU 队列配置时，均应保留 LAN 归属。
- 用 VID 43 的子接口占用 `lan0.41` 的名称，删除原 VLAN 的请求应返回 422，并保留同名设备。用网桥删除接口操作未纳管的 VLAN 应返回 409。
- 在 `trunk0` 创建两个自定义名称的 VLAN 子接口，分别设为 WAN 和 LAN。父口可在 LAN 和未分区之间切换，子接口的标签和区域保持不变。
- 在 VLAN 子接口上提交带标签的 WAN Link 应返回 422。
- 只要还有子接口（包括未纳管的 VLAN），将父口切换到 WAN 就应返回 409。删除最后一个子接口后可以切换。
- 原有 LAN 客户端仍可通过 TC 和 IPv4 NAT 访问 WAN。
