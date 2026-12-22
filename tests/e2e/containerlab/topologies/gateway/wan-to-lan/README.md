# Gateway 的 WAN 到 LAN 拓扑

```text
wan:eth1 ─── wan0 [ Landscape ] lan0 ─── eth1:backend
```

| 节点 | 接口与角色 |
| --- | --- |
| wan | eth1 使用 198.51.100.1/24，作为外部访问者和实验 WAN 下一跳 |
| router | Landscape 配置 wan0 为 198.51.100.2/24。ld_sw.10 使用 192.0.2.1/24 |
| backend | eth1 使用 192.0.2.10/24，运行用例指定的上游服务 |

[拓扑](topology.clab.yml)使用两条点对点链路。[共用脚本](../../../lib/gateway.sh)在路由器容器内运行 `landscape-webserver config --stdout`，复用[单 WAN 参数](../../lan/single-wan/config.sh)并追加 `--disable nat`。WAN 防火墙和时间同步也保持关闭。LAN DHCP 服务登记直连网段，后端静态地址位于地址池之外。

路由器启动后，脚本通过回环地址调用管理 API。用例先写入初始代理规则，再由 `start_gateway` 读取当前配置和版本哈希，启用 Gateway 并调用 `POST /api/v1/gateway/restart` 启动监听。规则热更新用例在 HTTP 监听就绪后才创建第一条规则，切换上游时不会重启 Gateway。

从仓库根目录运行 `just e2e-gateway` 可验证全部四个用例。

使用此拓扑的用例包括 [HTTPS 路径改写](../../../cases/gateway/https-path-rewrite/README.md)、[SNI 透传](../../../cases/gateway/sni-passthrough/README.md)、[规则热更新](../../../cases/gateway/live-upstream-update/README.md)和 [IPv6 上游证书校验](../../../cases/gateway/ipv6-upstream-tls/README.md)。
