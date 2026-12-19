# pppoe/xdp

在仓库根目录执行 `just e2e-pppoe-xdp`。该用例也随 `just e2e-pppoe` 运行。
宿主机需要支持 BPF 的 clang、支持原生 XDP 的 veth 和可用的 `/dev/ppp`。

复用 `pppoe/single-wan` 拓扑。接入端运行 pppoe-server、pppd 和 DHCPv6-PD
服务，路由器使用原生 PPPoE。脚本确认 LAN 和 WAN 都已挂载 XDP 程序。
两侧广播域保持隔离，直接用抓包检查错误的源 MAC，避免制造二层环路。

1. 确认路由器尚未解析客户端的 IPv6 邻居，从 WAN 发送首个入站 UDP 探测包。
   LAN 抓到的每个探测包都必须使用 LAN 网关的源 MAC 和客户端的目的 MAC。
2. 客户端分别发起 IPv4 和 IPv6 出站探测。三个方向都必须连续收到五次正确回包。
3. 在接入端核对 PPPoE 会话 ID、两端 MAC、长度及 PPP 协议号。双栈流量通过后
   还需收到两次不同编号的 LCP Echo-Reply，全程只允许一次会话建立且不能发生拆线。
