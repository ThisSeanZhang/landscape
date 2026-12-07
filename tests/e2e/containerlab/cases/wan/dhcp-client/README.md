# WAN DHCPv4 客户端 E2E（dnsmasq）

从仓库根目录运行 `just e2e-wan-dhcp-client`。用例复用单 WAN 拓扑，在 WAN 对端（`198.51.100.1/24`）运行标准 `dnsmasq` 作为 DHCPv4 服务端（地址池 `198.51.100.50-198.51.100.60`，2 分钟租期并显式设置 T1=8 秒 / T2=16 秒），验证：

1. 通过 Router API 将 `wan0` 切换为 `dhcp_client` 模式，经由 `WanCtrlHub`（`wan_ctrl_ringbuf`）+ TX-only `AF_PACKET` 完成初始 DORA 握手并获取租约；
2. LAN 客户端通过 NAT 正常访问 WAN 侧 HTTP 服务；
3. 经过 T1（8 秒）后，续租 `UdpSocket`（携带 `SkipRouteAndStage` mark）完成单播 `DHCPREQUEST -> DHCPACK` 续租，且转发持续正常。
