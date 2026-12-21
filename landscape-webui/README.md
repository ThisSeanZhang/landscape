# Landscape WebUI

前端使用 Vue 3、TypeScript 和 Pinia。从本目录运行 `pnpm dev` 启动开发服务，`pnpm test` 运行测试，`pnpm build` 执行类型检查并构建生产包。

## 源码目录

| 目录              | 内容                                     |
| ----------------- | ---------------------------------------- |
| `src/router`      | 路由、导航菜单和路由守卫                 |
| `src/layouts`     | 主布局、侧栏、顶部工具栏和全局终端       |
| `src/views`       | 路由对应的页面                           |
| `src/components`  | 按功能分组的界面组件，包括设置卡片和图表 |
| `src/icons`       | 按用途分组的 SVG 图标组件                |
| `src/composables` | 可复用的 Vue 响应式逻辑和生命周期管理    |
| `src/stores`      | Pinia store 和共享状态                   |
| `src/api`         | API 调用、拦截器和响应转换               |
| `src/lib`         | 前端领域逻辑、表单默认值和通用工具       |
| `src/i18n`        | 中英文界面文案                           |

### 页面和组件

`src/views` 只放路由直接加载的页面。首页 `Dashboard.vue` 和登录页 `Login.vue` 放在根目录，其他页面按业务分组。例如，网络拓扑和设备管理放在 `network/`，网络状态页放在 `network/status/`，域名与证书页面放在 `domain/`。

页面内部的面板、图表和弹窗放在 `src/components` 下对应的业务目录。例如，DNS 指标页的入口是 `views/metric/dns/DNSMetricPage.vue`，历史记录面板是 `components/metric/dns/DNSHistory.vue`。

跨业务复用的组件放在 `components/common/`。网络组件按功能放在 `components/network/` 下，例如 `topology/`、`iface/` 和 `dhcp_v4/`。只在主布局中使用的组件放在 `layouts/`，由布局显式导入。

### 图标

从 `@/icons` 按需导入图标，例如 `import { RefreshIcon } from "@/icons"`。模板中使用 `<n-icon :component="RefreshIcon" />`，大小和颜色由外层控制。图标默认对屏幕阅读器隐藏，只有图标的按钮需要在按钮上提供 `aria-label`。

每个图标对应一个 `*Icon.vue` 文件，按用途放入 `src/icons/` 的子目录，并从 `src/icons/index.ts` 导出。绘制时使用 24 × 24 画布、`currentColor` 和圆角线条，常规描边宽度为 1.8。新增图标时也要检查 16 像素下的辨识度。

### 路由和导航

业务路由按页面分组放在 `src/router/routes/` 下，在 `src/router/index.ts` 中注册。首页、登录和异常页面由入口文件直接注册。侧栏菜单及其显示顺序由 `navigation.ts` 定义，功能可用性检查由 `guards.ts` 处理。

#### 通过 URL 定位记录和节点

打开带定位参数的链接会高亮目标，部分页面还会展开详情。例如，`/domains/ddns?job=j31` 会打开任务详情，`/topology/physical?link=fiber` 会选中对应的 WAN 链路。页内选择、展开和关闭详情只改变当前界面，不改写定位参数或新增历史记录。刷新时仍按地址栏原有的参数定位。跨页关联链接会携带目标标识。

| 页面路径                                                                 | 定位参数（任选一种）                                                                                         |
| ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------ |
| `/domains/ddns`                                                          | `job=<任务 ID>`                                                                                              |
| `/domains/certs`、`/domains/cert-accounts`、`/domains/dns-providers`     | `id=<记录 ID>`                                                                                               |
| `/topology/logical`                                                      | `link=<WAN ID>`、`lan=<LAN ID>`、`device_id=<登记设备 UUID>`、`entry=<目录记录 UUID>`、`node=router-core`    |
| `/topology/physical`                                                     | `iface=<接口名>`、`lan=<LAN ID>`、`link=<WAN ID>`。兼容同时传入 `iface` 和 `link` 的旧链接                   |
| `/config`                                                                | `tab=general`、`dns`、`monitoring` 或 `maintenance`。`section` 可直接定位卡片，优先于 `tab`                  |
| `/flow`                                                                  | `flow_id=<数字>`（0 为默认分流）、`shaper=<WAN ID>`                                                          |
| `/firewall-nat/nat/v4`、`/firewall-nat/nat/v6`、`/firewall-nat/firewall` | `id=<规则 ID>`                                                                                               |
| `/dns/redirect`、`/dns/upstream`、`/gateway`                             | `id=<记录 ID>`                                                                                               |
| `/mac-binding`、`/network/lan-devices`                                   | 设备管理用 `id=<登记设备 UUID>`，IP 分配用 `device_id=<登记设备 UUID>` 或 `entry=<目录记录 UUID>`            |
| `/network/ipv6-pd`                                                       | `link=<WAN ID>`                                                                                              |
| `/network/routes`                                                        | `wan4` 或 `wan6` 传 WAN ID 或 `netns:<名称>`，`lan4` 传 `owner`，`lan6` 传 `接口名/子网/前缀长度`            |
| `/container`、`/docker`                                                  | `id=<容器 ID>`，原生容器页还支持 `network=<网络 ID>` 和 `image=<镜像 ID>`                                    |
| `/metrics/conn/iface`                                                    | `ifindex=<接口索引>`                                                                                         |
| `/metrics/conn/live`、`/metrics/conn/history`                            | `conn=<cpu_id>:<create_time>`，时间戳保留原始字符串。图表可独立加载，只有当前结果中存在该连接时才定位行      |
| `/geo/domain`、`/geo/ip`                                                 | `name=<来源>&key=<规则键>&detail=1`。链接也可以用 `detail_name` 和 `detail_key` 指定详情，同时保留原筛选条件 |

系统设置可以用 `/config?section=dns-metric` 打开监控设置中的 DNS 指标。各 Tab 的 `section` 取值如下。

| Tab           | section                                                          |
| ------------- | ---------------------------------------------------------------- |
| `general`     | `ui`、`time`                                                     |
| `dns`         | `dns`、`doh`、`lan-hostname`                                     |
| `monitoring`  | `connect-metric`、`dns-metric`、`self-monitor`（需要自监控支持） |
| `maintenance` | `password`、`backup`                                             |

已登记设备优先使用 `device_id` 定位。未登记设备可以通过 `entry` 定位，设备目录重建后该标识可能变化。

新页面可以复用 `src/composables/useRouteFocus.ts` 中的 `useListFocus`。调用 `const focus = useListFocus(items, row => row.id)` 后，在表格上绑定 `:row-props="focus.props"`，或在卡片外层绑定 `v-bind="focus.props(item)"`。默认只响应链接定位。需要点击行查看详情时，给 `useListFocus` 的第四个参数传入 `{ interactive: true }`。列表首次请求完成后应替换整个数组。如果数据来自缓存或多个异步请求，可以传入 `ready` 指明何时检查目标是否存在。

跨页跳转可使用 `<ResourceLink resource="wan" :resource-id="link.id">{{ link.name }}</ResourceLink>`，也可以调用 `router.push(resourceRoute("wan", link.id))`。资源类型和参数映射在 `src/router/resources.ts` 中维护。使用 Vue Router 的 `query` 对象处理编码，只传定位所需的标识，避免把密钥或整条配置写入 URL。

#### 从引导打开创建表单

目前 Flow 支持通过 `/flow?action=create` 打开新建分流弹窗。引导按钮可以直接调用

```ts
router.push({ name: "routes.flow", query: { action: "create" } });
```

打开链接或刷新页面都会显示空白表单。只有用户点击保存才会提交。页内点击新建、取消或保存都不会改写 URL。未保存的输入不会写入 URL。

接入新页面时，用 `const show = useRouteAction("create")` 绑定弹窗的 `v-model:show`，只处理页面明确支持的动作。直接打开链接时，弹窗首次渲染就可能处于打开状态，入场动画的 `after-enter` 回调可能不会触发。用 `watch(show, ..., { immediate: true })` 在首次加载和后续打开时初始化表单。

### 状态、接口和业务逻辑

`src/stores`、`src/api` 和 `src/lib` 按业务查找相关文件。例如，WAN 链路的状态在 `stores/network/wan_link.ts`，接口在 `api/network/services/wan_link.ts`，表单模型在 `lib/network/wan/wan_link.ts`。

应用偏好、标签页和定时刷新等全局状态放在 `stores/app/`。系统信息、功能可用性和系统设置页各配置项的状态放在 `stores/system/`。例如，指标的采集配置在 `stores/system/metric_config.ts`，监控数据在 `stores/metric/status_metric.ts`。

## API 类型与表单

接口请求、响应和枚举从 `@landscape-router/types/api/schemas` 导入。新增表单时，默认值可以放在返回该 schema 类型的工厂函数里。拓扑虚拟节点、补齐默认值的 WAN 表单等需要额外字段或方法，可在对应领域模块中用生成类型派生前端模型。

同目录模块使用相对路径，跨目录引用可使用 `@/` 指向 `src/`。测试与被测模块放在一起。

提交 JSON 请求时，可选字段需要省略的，在对应 API 适配函数中转换为 `undefined`。可空字段按 schema 保留 `null`，必填字段在表单中校验。例如设备登记允许省略未填的 IP 地址，同时需要保留空标签列表 `tag: []`。

## Linux 无头浏览器测试

新检出的仓库先在根目录执行 `just init`，安装依赖并生成前端 API 类型。随后在 `landscape-webui` 目录执行以下命令。首次安装 Chromium 和系统依赖时可能需要 sudo 权限。

```sh
pnpm exec playwright install --with-deps --only-shell chromium
pnpm test:e2e
```

Playwright 会构建前端，在本机 `127.0.0.1:4173` 启动 HTTPS 预览，并使用无头 Chromium 运行 `e2e/*.e2e.ts`。登录和 LAN 设备刷新用例在浏览器内模拟 API 响应，可以独立于 Rust 服务运行。失败时，执行 `pnpm exec playwright show-trace <trace.zip>` 可查看测试输出中列出的跟踪文件。
