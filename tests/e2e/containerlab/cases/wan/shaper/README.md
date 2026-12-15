# WAN 出口 CAKE 整形与 QoS 分类

复用[单 WAN 的 LAN 到 WAN 拓扑](../../../topologies/lan/single-wan/README.md)（默认 TC 数据面）。通过 REST API 为 WAN 链路建立 CAKE 整形，并加一条目的地 IP 规则把发往 WAN 对端的流量标为 `voice`，然后在路由器与链路两端核对 tc 状态、实际吞吐和 tin 归属。

## 步骤

1. 等管理 API 与 LAN/WAN TC 程序就绪，给客户端配置静态地址与默认路由。
2. `GET services/wan-links` 取得 WAN 链路的 `id` 与 `link_chain_id`。
3. `POST services/wan-link-shapers` 建立整形：`egress_kbps=10000`、`diffserv=diffserv4`。
4. 核对 `tc qdisc show dev wan0`：存在 HTB 根（`4c53:`）、叶子 `cake`（handle `0x100+chain_id`、`parent 4c53:<chain_id>`、`diffserv4`），以及 `fw` 分发过滤器。
5. `POST flow/dst_ip_rules` 加一条 `qos=voice`、目的 `198.51.100.1/32` 的规则；用一次小上传确认规则已在数据面生效（cake Voice tin 增长）。
6. 从 LAN 客户端向 WAN 上传 4 MiB（方向经 `wan0` egress），按耗时核对出口被限速。
7. 读取 `tc -s qdisc show dev wan0` 的 cake 每 tin 字节计数，断言增量落在 **Voice**，Best Effort 不增长。
8. `DELETE services/wan-links/{id}` 后核对 `tc qdisc show dev wan0` 不再有 `htb`/`cake`，验证删链路触发的热重装/拆除。

## 运行

```bash
just e2e-wan-shaper
```

## 通过条件

- 整形建立后存在 HTB 根 + 叶子 cake 与 `fw` 过滤器。
- 4 MiB 上传速率明显低于未整形 veth（断言 < 2 MB/s，约 < 16 Mbit），且能完成传输。
- cake 每 tin 字节计数显示本段流量进入 **Voice** tin，Best Effort 无增长（证明 `qos=voice → skb->priority → tin` 生效）。
- 删除 WAN 链路后 tc 整形树被自动移除，无需重启。
