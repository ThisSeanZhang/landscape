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
