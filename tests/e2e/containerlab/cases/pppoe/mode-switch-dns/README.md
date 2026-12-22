# PPPoE 拨号模式切换后的 DoH 恢复

复查 [Issue #243](https://github.com/ThisSeanZhang/landscape/issues/243)。在 [PPPoE 三节点拓扑](../../../topologies/pppoe/single-wan/README.md)中，让默认 flow 通过真实的 TLS 和 HTTP/2 访问隔离 DoH 上游。测试不重启 Landscape，也不重写路由。宿主机需提供 `/dev/ppp`，详见[运行环境](../../../README.md#运行环境)。

## 运行

从仓库根目录执行。默认从外部 pppd 切换到原生 PPPoE，使用默认的 Hickory 解析器和单个上游 IP。下列选项可以组合使用。

```bash
just e2e-pppoe-mode-switch-dns
just e2e-pppoe-mode-switch-dns --dual
just e2e-pppoe-mode-switch-dns --dual --native-pool
just e2e-pppoe-mode-switch-dns --dual --redial
just e2e-pppoe-mode-switch-dns --dual --redial --native-pool
just e2e-pppoe-mode-switch-dns --dual --native-pool --burst
```

- `--redial` 仅断开接入端当前 PPP 会话，让外部 pppd 自动重拨。
- `--native-pool` 将 DNS 上游的 `use_experimental_pool` 设为 true，独立于 PPPoE 的拨号方式。
- `--dual` 让同一个实验 DoH 服务监听两个测试地址 `203.0.113.53` 和 `203.0.113.54`，模拟同一域名的两个上游 IP。
- `--burst` 在切换前后各发送 128 个不同名称的 A 查询，分别统计返回码和超时。任何一轮未全部成功，用例都会在后续恢复检查结束后以非零状态退出。

## 观测方法

1. [共用脚本](../../../lib/pppd.sh)通过 CLI 配置外部 pppd。[用例脚本](run.sh)通过 API 为 `wan0` 启用路由，按参数配置 DoH 上游和解析规则。WAN 节点临时签发实验域名的证书，只有路由器容器加入实验 CA。WAN 节点记录 HTTP/2 连接号、流号、目的 IP、请求源和查询名，以实际源 IP 作为 DNS 答案。
2. LAN 向 `192.0.2.1` 查询三个不同名称。至少两个名称必须在同一 HTTP/2 连接上出现。初始答案应为 `198.51.100.2`。
3. 通过 WAN Link API 切换拨号方式或触发重拨。确认 `ip route get` 在标记 `0x8000` 下选择 `198.51.100.3`。切换前后均从路由器另建带相同标记的连接，直接请求每个 DoH 地址。独立探针最多尝试三次，失败会单独报告。其耗时不计入 LAN 查询时延。
4. 在 LAN 发起新查询前，用 `ss` 检查 Landscape 在 3 秒内已释放旧源地址上的已建立连接。内核中仍在关闭的 `FIN-WAIT` 连接不影响通过。首次查询较慢时再采样发送队列。普通模式在 60 秒内尝试新名称，记录每次失败。恢复后再用新名称确认，并校验上游看到了新源地址以及 Landscape 进程仍在运行。突发模式先测并发，再做普通恢复检查。

旧地址出现在 `ss` 中只能证明套接字尚存。判断是否影响解析，还要看发送队列、独立探针、LAN 查询结果和 WAN 实际收到的请求。此实验使用当前工作树和隔离上游，无法还原原帖的版本、网络时延及业务请求分布。
