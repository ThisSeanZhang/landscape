# Containerlab E2E 用例索引

按功能查找用例。每个用例的说明包含所用拓扑、执行步骤和通过条件。运行前可先查看[环境要求](../README.md#运行环境)。

## 可直接运行

| 用例目录 | 测什么 |
| --- | --- |
| [lan/static-forward](lan/static-forward/README.md) | 使用静态 IPv4 的 LAN 客户端经 TC 和 NAT 访问 WAN |
| [container/flow-egress](container/flow-egress/README.md) | 内网客户端通过 Flow 目标将流量交给原生容器 Tproxy 边缘并完成 TCP 回显 |
| [lan/vlan-parent](lan/vlan-parent/README.md) | 验证独立 VLAN 的父接口区域限制和拒绝操作后的转发 |
| [lan/single-arm](lan/single-arm/README.md) | 在同一 LAN 父口承载无标签 LAN、带标签 LAN 和独立 WAN VLAN，重启后验证恢复和 NAT 回程 |
| [lan/dhcp-acquire](lan/dhcp-acquire/README.md) | LAN 客户端首次获租，应用网关和 DNS 配置，随后访问 WAN |
| [lan/dhcp-renew](lan/dhcp-renew/README.md) | 同一客户端续租后地址保持一致、租约延长、WAN 仍可达 |
| [lan/ipv6](lan/ipv6/README.md) | LAN 客户端通过 SLAAC 获址、接收 RA 默认路由并经 IPv6 查询 DNS |
| [lan/multi](lan/multi/README.md) | Access 与 Trunk 混合接入、跨 LAN 与 WAN 转发、邻居变化、分流、端口上限和服务重启 |
| [wan/flow-failover](wan/flow-failover/README.md) | 双 WAN 的 IPv4、IPv6 主备联动、恢复回切和关闭健康检查 |
| [wan/gateway-arp](wan/gateway-arp/README.md) | 抓包验证 IPv4 下一跳、网关 MAC 刷新、探测超时和显式关闭后的清理 |
| [wan/gateway-ns](wan/gateway-ns/README.md) | 通过 scapy PD 应答器分配前缀，抓包验证 IPv6 网关 NS 探测、转发 MAC、超时和关闭清理 |
| [wan/dhcp-client](wan/dhcp-client/README.md) | 通过 WAN 侧 `dnsmasq` 验证 WAN DHCPv4 客户端初始 DORA 获取、LAN→WAN NAT 转发和单播 T1 续租 |
| [wan/portal](wan/portal/README.md) | 通过纯开源 `dnsmasq` + `nftables` 接入网关验证通用 HTTP、Dr.COM（GBK/JSONP/跨端口 Cookie）、深澜 SRun 4000 和锐捷 ePortal（RSA）的拦截、登录、LAN 放行、超时重登及注销 |
| [wan/dhcp-vlan](wan/dhcp-vlan/README.md) | 通过 API 热切换为原生 eBPF VLAN 41 + DHCPv4，验证无内核 `wan0.41` 设备下的 DORA、VLAN 网关 ARP、NAT 转发与单播 T1 续租 |
| [wan/dhcp-qinq](wan/dhcp-qinq/README.md) | 通过 API 热切换为原生 eBPF 802.1ad QinQ（`0x88a8` S-VID 100 + C-VID 41）+ DHCPv4，验证无内核 VLAN 设备下的双层标签 DORA、网关 ARP、NAT 转发与单播 T1 续租 |
| [wan/pd-vlan](wan/pd-vlan/README.md) | 通过 API 热切换 VLAN 和 DHCPv6-PD，验证网关 NS、IPv6 转发和邻居清理。另用 CLI 首次启动，验证带标签 LAN 的 SLAAC 获址与 WAN 的 VID、PCP |
| [wan/shaper](wan/shaper/README.md) | 通过 API 为 WAN 链路建立 CAKE 出口整形，核对 HTB+cake 树、限速，以及删除链路后自动拆除 tc |
| [dns/negative-cache](dns/negative-cache/README.md) | LAN 查询 CNAME 指向的空答案，核对负缓存命中及到期后的 A 记录 |
| [pppoe/native-multi](pppoe/native-multi/README.md) | 同口原生 PPPoE 双拨，分别验证 TC 与 XDP 下的分流和独立重拨 |
| [pppoe/redial-udp](pppoe/redial-udp/README.md) | 接入端强制断开会话，重拨换址后已有 UDP 流恢复 |
| [pppoe/pppd-default-route](pppoe/pppd-default-route/README.md) | 外部 pppd 重拨、同一设备恢复 IPv4 地址、内核默认路由被删除后，验证 LAN 转发和 DNS 自动恢复 |
| [pppoe/mode-switch-dns](pppoe/mode-switch-dns/README.md) | 使用真实 TLS 和 HTTP/2，对照外部 pppd 重拨和切换原生 PPPoE 后的 DoH 连接复用、发送队列与恢复时间 |
| [pppoe/xdp](pppoe/xdp/README.md) | 原生 PPPoE 双端 XDP，核对 IPv4 / IPv6 封装、LAN 邻居缺失时的二层地址和 LCP 保活 |
| [pppoe/vlan](pppoe/vlan/README.md) | 原生 eBPF VLAN 41 + 原生 PPPoE（无内核 `wan0.41` 设备），验证拨号、UDP NAT 转发与强制重拨恢复 |
| [acme/dns-01](acme/dns-01/README.md) | 通过实验 DNS 提供商向本地 Pebble 申请普通域名和通配符证书，并核对 TXT 清理 |
| [gateway/https-path-rewrite](gateway/https-path-rewrite/README.md) | Gateway 使用生成的证书终止 TLS，向后端转发去前缀且保留查询参数的请求 |
| [gateway/sni-passthrough](gateway/sni-passthrough/README.md) | 按 SNI 选择 TLS 透传或本地终止，在 WAN 核对证书指纹 |
| [gateway/live-upstream-update](gateway/live-upstream-update/README.md) | 通过 API 更新上游，确认同一域名的新连接切换到新后端 |
| [gateway/ipv6-upstream-tls](gateway/ipv6-upstream-tls/README.md) | 通过指定接口连接链路本地 IPv6 上游，核对证书 IP 匹配和不匹配时的响应 |
