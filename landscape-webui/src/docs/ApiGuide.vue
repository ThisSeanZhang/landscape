<script setup lang="ts">
import { ref } from "vue";
import { BookIcon, ChevronDownIcon, TerminalIcon } from "@/icons";
import example from "./sdk-example.ts?raw";

defineProps<{ chinese: boolean }>();
type GuideSection = "start" | "sdk";
const active = ref<GuideSection | null>(null);

function toggleGuide(section: GuideSection) {
  active.value = active.value === section ? null : section;
  if (active.value) window.scrollTo({ top: 0, behavior: "instant" });
}

const sdk = example.replace("https://router.example:6443", location.origin);
const curl = `curl -H "Authorization: Bearer $TOKEN" "${location.origin}/api/v1/system/info"`;
</script>

<template>
  <nav aria-label="Landscape API" class="guide-nav">
    <div class="mobile-home"><slot name="mobile-home" /></div>
    <div class="actions">
      <button
        type="button"
        aria-controls="quick-start"
        :aria-expanded="active === 'start'"
        @click="toggleGuide('start')"
      >
        <BookIcon />{{ chinese ? "快速入门" : "Quick start"
        }}<ChevronDownIcon />
      </button>
      <button
        type="button"
        aria-controls="sdk"
        :aria-expanded="active === 'sdk'"
        @click="toggleGuide('sdk')"
      >
        <TerminalIcon />TypeScript SDK<ChevronDownIcon />
      </button>
    </div>
    <slot />
  </nav>
  <div v-if="active" class="guide">
    <div v-if="active === 'start'" id="quick-start">
      <ol v-if="chinese">
        <li>
          用 <code>POST /api/auth/login</code> 提交 JSON 字段
          <code>username</code> 和 <code>password</code>，从响应中复制
          <code>data.token</code>。
        </li>
        <li>
          将令牌粘贴到认证区的 Bearer 输入框，无需添加前缀。打开
          <code>GET /api/v1/system/info</code
          >，点击“测试请求”并发送，即可查看路由器信息。
        </li>
        <li>
          在终端中使用时，将令牌存入当前会话的
          <code>TOKEN</code> 变量。若响应包含
          <code>X-Refresh-Token</code>，后续请求请使用新令牌。
        </li>
      </ol>
      <ol v-else>
        <li>
          Send <code>username</code> and <code>password</code> as JSON to
          <code>POST /api/auth/login</code>. Copy <code>data.token</code> from
          the response.
        </li>
        <li>
          Paste the token without a prefix into the Bearer field under
          Authentication. Open <code>GET /api/v1/system/info</code>, select Test
          Request and send it to read the router information.
        </li>
        <li>
          For cURL, set <code>TOKEN</code> in your shell session. If a response
          includes <code>X-Refresh-Token</code>, use its value for subsequent
          requests.
        </li>
      </ol>
      <pre><code>{{ curl }}</code></pre>
    </div>
    <div v-else id="sdk">
      <p>
        {{
          chinese
            ? "在支持 TypeScript 源文件的项目中安装客户端和 Axios。"
            : "Install the client and Axios in a project that can bundle TypeScript source files."
        }}
      </p>
      <pre><code>npm install @landscape-router/types axios</code></pre>
      <p>
        {{
          chinese
            ? "调用 readRouterInfo(username, password) 登录并读取系统信息。每个用户会话使用独立的 Axios 实例。"
            : "Call readRouterInfo(username, password) to sign in and read system information. Use a separate Axios instance for each user session."
        }}
      </p>
      <pre><code>{{ sdk }}</code></pre>
    </div>
  </div>
</template>

<style scoped>
.guide-nav,
.guide {
  padding-inline: 60px;
  font: 14px/1.7 var(--scalar-font);
  color: var(--scalar-color-1);
  border-bottom: 1px solid var(--scalar-border-color);
}
.guide-nav {
  position: sticky;
  top: var(--scalar-header-height, 0px);
  z-index: 5;
  height: var(--refs-content-offset);
  display: flex;
  align-items: center;
  gap: 16px;
  background: var(--scalar-background-1);
}
.guide {
  padding-block: 12px;
  display: flow-root;
}
.mobile-home {
  display: none;
}
.actions {
  display: flex;
  gap: 16px;
}
@media (width < 1000px) {
  .mobile-home {
    display: flex;
    margin-left: -8px;
  }
}
@media (max-width: 767px) {
  .guide-nav {
    flex-wrap: wrap;
    align-content: center;
    gap: 4px;
  }
  .actions {
    order: 1;
    width: 100%;
  }
}
button {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 0;
  cursor: pointer;
  font-weight: 500;
}
button:hover,
button[aria-expanded="true"],
button svg:first-child {
  color: var(--scalar-color-accent);
}
button[aria-expanded="true"] svg:last-child {
  transform: rotate(180deg);
}
ol {
  list-style: decimal;
  padding-left: 1.4em;
}
li,
p,
pre {
  margin-block: 10px;
  overflow-wrap: anywhere;
}
code {
  font: 13px/1.6 var(--scalar-font-code);
}
pre {
  overflow-x: auto;
  background: var(--scalar-background-2);
  padding: 12px 16px;
  border-radius: 6px;
}
@container (max-width: 900px) {
  .guide-nav,
  .guide {
    padding-inline: 24px;
  }
}
@media (max-width: 420px) {
  .guide-nav {
    padding-inline: 12px;
    font-size: 13px;
  }
  .actions {
    justify-content: space-between;
    gap: 4px;
  }
}
</style>
