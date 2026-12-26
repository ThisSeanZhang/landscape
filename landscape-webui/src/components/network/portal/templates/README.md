# Portal 模板 Vue 插件目录

本目录下的每一个 `.vue` 组件都会由 [template.ts](../template.ts) 通过 `import.meta.glob("./templates/*.vue", { eager: true })` 自动扫描注册，并立即出现在：

1. **Portal 认证模板编辑器**（「使用模板」模式）
2. **WAN 链路 Portal 认证弹窗**（「内置 / 学校模板」分组，选中后用户只需选校区/运营商并输入用户名密码即可直接保存）

## 如何贡献学校模板（只需新增 1 个 `.vue` 文件）

不需要修改后端代码、路由或列表文件。在当前目录新建一个 `.vue` 组件并导出 `meta`。根据设置的作用范围选择编辑方式。

- 校区、认证地址等共享设置通过默认的 `v-model:config` 输出 `PortalProfileConfig`。
- 运营商等需要按链路选择的设置可参考 [NCJTIStudent.vue](NCJTIStudent.vue)。设置 `meta.editor = "wan"` 后，模板编辑器使用 `createDefault()` 生成共享配置，组件只在 WAN 弹窗里渲染。组件通过 `defaults` 读取模板参数默认值，通过 `v-model:params` 修改本链路参数。请实现 `matches`，让已保存的配置也能使用同一组件。

账号和密码由 WAN 弹窗管理。模板请求中只使用 `${username}` 和 `${password}` 占位符。

以下示例在模板中选择校区。

```vue
<script lang="ts">
import type { PortalProfileConfig } from "@landscape-router/types/api/schemas";
import type { PortalTemplateMeta } from "../template";

function buildConfig(campus: "teaching" | "dorm"): PortalProfileConfig {
  if (campus === "teaching") {
    return {
      t: "srun4000",
      url: "https://portal.example.edu",
      ac_id: "2",
      server_ip: null,
      probe: null,
    };
  }
  return {
    t: "http",
    params: { isp: "cmcc" },
    probe: {
      request: {
        method: "GET",
        url: "http://connectivity.example.com/generate_204",
      },
      online: { t: "status", code: 204 },
      login_required: { t: "status", code: 302 },
    },
    login: [
      {
        name: "login",
        request: {
          method: "GET",
          url: "http://dorm.example.edu:801/eportal/portal/login/",
          query: {
            user_account: "${username}",
            user_password: "${password}",
          },
        },
      },
    ],
  };
}

export const meta: PortalTemplateMeta = {
  id: "example-university",
  name: "示例大学校园网",
  description: "选择教学区或宿舍区，保存后只需在 WAN 链路输入账号和密码",
  createDefault: () => buildConfig("teaching"),
};
</script>

<script setup lang="ts">
import { ref, watch } from "vue";
import type { PortalProfileConfig } from "@landscape-router/types/api/schemas";

const config = defineModel<PortalProfileConfig>("config", { required: true });
const campus = ref<"teaching" | "dorm">("teaching");

watch(campus, (value) => {
  config.value = buildConfig(value);
});
</script>

<template>
  <n-form-item label="校区">
    <n-radio-group v-model:value="campus">
      <n-radio-button value="teaching">教学区</n-radio-button>
      <n-radio-button value="dorm">宿舍区</n-radio-button>
    </n-radio-group>
  </n-form-item>
</template>
```

提交 PR 前请运行：

```bash
just pnpm --filter landscape-webui test
just web
```
