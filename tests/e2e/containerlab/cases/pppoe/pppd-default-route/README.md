# 外部 pppd 重拨后的 IPv4 默认路由和 DNS

用 [PPPoE 三节点拓扑](../../../topologies/pppoe/single-wan/topology.clab.yml)、[外部 pppd 配置](../../../topologies/pppoe/single-wan/pppd.toml)和[本用例 DNS 配置](landscape_init.toml)运行仓库里的 Landscape。路由器通过外部 pppd 建立名为 `pppoe` 的内核设备。运行条件见[环境要求](../../../README.md#运行环境)，宿主机需提供 `/dev/ppp`。

## 运行

从仓库根目录运行 `just e2e-pppoe` 可覆盖全部 PPPoE 用例。也可分别运行以下三个场景。测试要求 Landscape 自行恢复，脚本不会补写默认路由。

```bash
just e2e-pppoe-pppd-default-route
just e2e-pppoe-pppd-default-route --address-cycle
just e2e-pppoe-pppd-default-route --drop-default
```

## 故障注入

- 默认在接入端结束本次会话的 pppd 子进程。保持 PPPoE 接入服务和 Landscape 运行，核对同名设备的 ifindex 已改变，IPCP 分配地址从 `198.51.100.2` 变为 `198.51.100.3`，对端仍为 `198.51.100.1`。
- `--address-cycle` 在路由器上删除 PPP 设备的最后一个 IPv4 地址，等待 3 秒后恢复同一地址及对端。核对设备 ifindex 不变。这个场景单独检查只按接口编号判断是否需要重写路由的局限。
- `--drop-default` 保持会话和地址不变，只删除实验路由器的 IPv4 默认路由，模拟地址变化发生在两次轮询之间的情况。

## 检查点

WAN 节点的 `203.0.113.53/32` 提供 UDP 回显和 DNS。它位于 PPP 对端的直连主机路由之外，避免默认路由丢失时仍能通过对端路由访问上游。

1. 首次拨号后，检查 LAN 发往该 IP 的 UDP 回包、内核默认路由、路由器上标记为 `0x8000` 和 `0x8001` 的 UDP socket 选源，以及 LAN 经 `192.0.2.1:53` 的 DNS 查询。每次使用不同域名，上游的 A 记录返回实际看到的 PPP 源地址。
2. 故障注入后要求 LAN 仍能以当前 PPP 地址完成 UDP 回显。随后检查默认路由，重拨和地址恢复场景最多等待 10 秒，单独删除路由时最多等待 35 秒以覆盖一次 30 秒的同步周期。
3. 重新检查两个带标记的 socket 和新域名的 DNS 应答。返回地址必须匹配本次会话。

这里使用隔离的 UDP DNS 上游。两个标记用于检查本机 IPv4 路由查找，实验中没有部署 Mihomo 或公网 DoH 服务。

## 对照旧版本

在未修复的版本上可追加 `--reproduce`。脚本等待 35 秒，只有默认路由仍然缺失、两种标记都返回 `ENETUNREACH`、客户端收到 `SERVFAIL`，才在实验路由器上执行 `ip route replace default nexthop dev pppoe weight 1` 并检查恢复。修复后此模式预期报告无法复现。
