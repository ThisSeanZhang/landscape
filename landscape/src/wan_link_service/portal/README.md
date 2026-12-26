# WAN Portal 认证

在「网络拓扑」顶部点击「Portal 模板管理」，新建或导入模板（可参考[多步示例](example.json)），按实际 Portal 修改名称、模式和请求参数。保存后返回拓扑页，选中 WAN 链路，打开「Portal 认证」，选择模板并填写账号、密码、可选参数覆盖、IPv4 DNS 和探测周期。

多个 WAN 可以引用同一模板。修改模板配置后，各链路独立结束旧认证会话并重新探测，WAN 无需重新拨号。只改模板名称或备注不会中断会话。停用 Portal 会保留绑定，删除模板前请在所有引用它的 WAN 上清空模板选择并保存。

Portal 的 HTTP、HTTPS 和 DNS 请求都绑定当前 WAN 的接口和源 IPv4 地址。已分配链 ID 的 WAN 使用 `SO_MARK` 选择该链的 `SkipRoute` 策略路由表。同网段的主机通过表内的直连路由访问。

域名解析优先使用链路上指定的 DNS，留空时使用当前 WAN 的上游 DNS。两者都不可用时，客户端跳过需要解析域名的请求，不向系统 DNS 查询。直接访问 IP 或为目标域名指定了 `server_ip` 的请求仍可发送。

## 支持的模板模式（`config.t`）

1. **`http`（通用多步 HTTP）**：适用于标准表单、MikroTik HotSpot、Dr.COM ePortal（支持 JSONP、GBK 编码响应和同主机跨端口 Cookie）、锐捷明文版、华为 / H3C 等。
2. **`srun4000`（深澜 SRun 4000）**：内置 `get_challenge` + `HMAC-MD5` + `xencode`/自定义 Base64 + `SHA1` + `srun_portal` 登录与注销，支持 `server_ip` 直连覆盖（保留 HTTPS SNI）和可选自定义探测。
3. **`ruijie_eportal`（锐捷 ePortal）**：内置 `InterFace.do?method=pageInfo|login|logout`，支持 `plain`、`rsa_with_mac`（默认）和 `rsa` 三种密码模式，以及 302 或 HTML 跳转页 `queryString` 提取。

## API 配置

将模板提交到 `POST /api/v1/services/portal-profiles`，从响应的 `data.id` 取得模板 ID，然后合入 WAN Link 配置并通过 `PUT /api/v1/services/wan-links/{id}` 保存（更新时需保留 `update_at`）：

```json
{
  "portal": {
    "enable": true,
    "profile_id": "aa2e40eb-d3cd-41cf-b63b-40b3df783ca1",
    "credentials": { "username": "demo", "password": "example-only" },
    "params": { "isp": "unicom" },
    "dns_servers": [],
    "interval_secs": 60,
    "retry_interval_secs": 15
  }
}
```

## 通用 `http` 模式字段

| 字段 | 格式 |
| --- | --- |
| `params` | 可选默认参数表（如 `{"isp":"unicom"}`），模板中用 `${param.isp}` 引用，可在各 WAN 链路覆盖 |
| `method`、`url` | GET 或 POST，固定 HTTP(S) 地址，不自动跟随重定向 |
| `headers`、`query` | 键值均为字符串。查询参数由客户端编码 |
| `body` | 省略或使用 `{"t":"form","fields":{}}`、`{"t":"json","value":{}}`、`{"t":"raw","content_type":"text/plain","content":""}` |
| `extract` 的值 | `{"t":"location_query","key":"ssid"}`、`{"t":"header","name":"x-region"}`、`{"t":"json","path":"/data/realm"}`（自动兼容 JSONP）、`{"t":"body_regex","pattern":"index\\.jsp\\?([^'\"]+)","group":1}` |
| `online`、`login_required`、`expect`、`rejected` | `{"t":"status","code":204}`、`{"t":"body_contains","text":"online"}`、`{"t":"json_eq","path":"/code","value":0}`（自动兼容 JSONP） |

可用内置变量包括 `${wan.ipv4}`、`${wan.mac}`（`aa:bb:cc:dd:ee:ff`）、`${wan.mac_plain}`（`aabbccddeeff`）、`${timestamp}`（Unix 秒）和 `${param.<key>}`。登录阶段还可使用 `${username}`、`${password}` 和 `${步骤名.字段名}`。

使用外部 pppd 拨号时，MAC 变量取自 WAN 绑定的底层接口。链路参数缺省时继承模板默认值，显式空字符串会覆盖默认值。深澜的 `ac_id` 必须非空。在 WAN 认证弹窗中保存时，界面只提交当前模板仍声明的参数。

多步登录中，最后一个携带账号或密码的请求成功后，客户端会保留 Cookie 和已提取字段。后续步骤暂时失败时，每个 GET 最多额外重试 3 次，POST 在本轮登录中只发送一次。收到明确的认证拒绝后停止重试。

后续步骤无法完成时，客户端仍会探测联网状态。确认在线后，依赖缺失字段的心跳会暂停，其他心跳照常发送。只有探测明确要求登录才重新认证。首次探测就已联网的会话不由客户端保活或注销。

`${random:N}` 每次出现时独立生成一个 N 位十进制随机整数，无前导零。N 为 1 到 19 的整数。例如 Dr.COM 和 NCJTI 新模板使用 `"v": "${random:4}"`，取值为 1000 到 9999。已保存模板中的 `${timestamp}` 仍按 Unix 秒渲染。

响应体自动识别 `Content-Type` 字符集，未指定且非 UTF-8 时自动回退 GB18030（兼容 GBK 校园网网关）。Cookie 仅保存在内存中，按 RFC 6265 在同协议、同主机（允许跨端口，如 `:80` 与 `:801`）之间共享，不跨协议或跨子域。
