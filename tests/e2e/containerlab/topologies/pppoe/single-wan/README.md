# 单 WAN PPPoE 接入

`client:eth1 ── lan0 [Landscape] wan0 ── eth1:wan`

[拓扑](topology.clab.yml)中的 `lan0` 以 Untagged 方式加入 VID 10，网关地址为 `ld_sw.10` 上的 `192.0.2.1/24`。WAN 节点充当 PPPoE 接入端，通过 PAP 认证和 IPCP 分配 IPv4 地址。宿主机需支持 PPP 并提供 `/dev/ppp`。

[共用脚本](../../../lib/pppoe.sh)在路由器容器内运行 `landscape-webserver config --stdout`，配置 LAN、DHCPv4、WAN 路由和 NAT，并显式关闭防火墙、时间同步与 MSS 钳制。

- 原生拨号用例先用 `--wan-mode none` 登记 `wan0`。路由器就绪后，脚本通过 WAN Link API 一次写入拨号参数、1 秒重拨退避基数和用例所需的 VLAN 或 PD 配置，再发起首次拨号。用例覆盖[重拨后 UDP 恢复](../../../cases/pppoe/redial-udp/README.md)、[VLAN 41](../../../cases/pppoe/vlan/README.md)、[双拨](../../../cases/pppoe/native-multi/README.md)和[双栈 XDP](../../../cases/pppoe/xdp/README.md)。
- [外部 pppd 脚本](../../../lib/pppd.sh)使用 `--wan-mode pppd --pppd-iface pppoe --pppd-plugin pppoe`，启动时直接拨号。[默认路由恢复](../../../cases/pppoe/pppd-default-route/README.md)和[DoH 拨号切换](../../../cases/pppoe/mode-switch-dns/README.md)通过 API 创建各自的 DNS 上游，再用返回的 UUID 绑定解析规则。

从仓库根目录运行 `just e2e-pppoe` 验证原生拨号和外部 pppd 默认路由。DoH 拨号切换需单独运行 `just e2e-pppoe-mode-switch-dns`。
