# 原生容器 Flow 出口

验证内网客户端命中 Flow 规则后，流量经宿主机注入的 `tproxy_ingress` 转发到原生容器内的透明测试服务，并能完成 TCP 建联和回程。

从仓库根目录运行：

```bash
just e2e-container-flow-egress
# 或
./tests/e2e/containerlab/cases/container/flow-egress/run.sh
```

用例使用[专用单 WAN 拓扑](../../../topologies/container/flow-egress/topology.clab.yml)：与[单 WAN 拓扑](../../../topologies/lan/single-wan/README.md)相同，但路由器开启 `cgroupns-mode: host`，以便在实验容器内运行原生容器运行时。路由器容器内会离线预置一个只有 `redirect_demo_server` 的最小原生容器镜像。测试脚本通过 API 创建并启动 `network_mode: veth` 的容器，配置 `flow_edge` 为 `tproxy` 模式，再创建匹配客户端 MAC 的 Flow 规则，目标指向该原生容器（`t: "native_container"`）。

验收条件：

- Flow trace 只有一个 `native_container` 候选并被选中，候选接口名为 `ldv-*`
- 容器 netns 的 `eth0` ingress 存在 `tproxy_ingress`
- 客户端 TCP 连接 `198.51.100.1:8080`，发送标记后收到相同 echo，证明建联和回程成功
- 容器日志记录原始 `local: 198.51.100.1:8080` 和 `peer: 192.0.2.10:*`
- 停止容器后 netns、TC filter 和 WAN route target 被清理；重新启动后可再次建联

测试服务不实现上游代理或转发，只做本地透明监听和原样回显，用于验证 Flow 出口数据路径。
