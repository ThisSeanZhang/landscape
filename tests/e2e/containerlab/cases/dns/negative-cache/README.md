# CNAME 负缓存到期

从仓库根目录运行 `just e2e-dns-negative-cache`。用例通过 CLI 生成[单 WAN 拓扑](../../../topologies/lan/single-wan/README.md)的基础配置。路由器启动后，[脚本](run.sh)通过 API 将负缓存上限设为 5 秒，创建启用自研上游池的 WAN DNS 上游，再用返回的 UUID 为默认 flow 添加 `cache.example.org` 解析规则。

LAN 客户端向路由器查询 A 记录。WAN 上游返回 TTL 为 40 秒的 CNAME，目标首次返回无 SOA 的 NODATA，随后即可返回 A 记录。立即重查时，客户端应只收到剩余 TTL 至多 5 秒的 CNAME。5 秒后再次查询时，应同时收到 CNAME 和新的 A 记录。WAN 日志应只出现两组别名和目标查询。[客户端和上游](probe.py)
