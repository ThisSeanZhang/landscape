# WAN Portal 端到端测试

从仓库根目录运行 `just e2e-wan-portal`，也可随 `just e2e` 执行。用例使用[四节点纯 Linux 拓扑](../../../topologies/wan/portal/README.md)，通过 `dnsmasq`（DHCP/DNS）与内核 `nftables`（未认证 DNAT 拦截与转发丢弃、认证后按 WAN IP 写入白名单并支持原生超时回收）构建真实数据面 Portal 网关，全程无闭源依赖、无需 KVM。

所有认证请求都由实验拓扑内的模拟服务处理。每次运行时生成临时账号和密码，域名使用 `.test` 或 `.invalid`。挑战值和密钥仅供测试，不要将测试密钥用于实际部署。

## 覆盖场景

1. **基础网络与内核拦截**。WAN 通过 DHCPv4 获取 IP 和上游 DNS `198.51.100.1`。检查带有 WAN 标记的流量能直接到达同网段主机。未认证时 LAN 客户端请求 `http://probe.test/ok` 被内核 `nftables` 重定向到 Portal。
2. **通用 `http` 模式**：302 Location 参数提取、表单登录、LAN 实际转发通过、8 秒 `nftables` 会话过期自动重登、修改共享模板热重载、关闭 Portal 主动注销。
3. **Dr.COM ePortal（通用 `http` 模式）**：无 `charset` 头的 GBK 编码 JSONP 探测与登录、`:80` 与 `:801` 同主机跨端口 Cookie 传递、`params` 运营商覆盖（`${param.isp}`）、`${wan.mac_plain}` 12 位无冒号 MAC 以及注销。
4. **深澜 SRun 4000（内置模式）**：`server_ip` 直连覆盖（保留原 `Host`）、`ac_id` 参数覆盖、服务端核验 `xencode` + 定制 Base64 + `HMAC-MD5` + `SHA1` 签名、放行 LAN 及主动注销。
5. **锐捷 ePortal（内置模式）**：HTTP 200 HTML `<script>location.href='.../index.jsp?...'</script>` 拦截、`pageInfo` 获取 RSA 公钥、服务端私钥解密校验 `password>mac`、`service` 参数覆盖、放行 LAN 及携带 `userIndex` 注销。

## 排障

可用 `E2E_KEEP_LAB=1 just e2e-wan-portal` 保留现场，检查 `portal` 容器里的 `nft list ruleset` 和 `/tmp/portal_ac.log`。
