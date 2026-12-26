<script setup lang="ts">
import { ApiReference } from "@scalar/api-reference";
import "@scalar/api-reference/style.css";
import { ScalarColorModeToggleButton } from "@scalar/components/color-mode-toggle";
import { useColorMode } from "@scalar/use-hooks/useColorMode";
import { ArrowLeftIcon } from "@/icons";
import ApiGuide from "./ApiGuide.vue";

const format = new URLSearchParams(location.search).get("format");
const url = format === "yaml" ? "/api/openapi.yaml" : "/api/openapi.json";
const chinese = navigator.language.startsWith("zh");
const locale = chinese ? "zh-CN" : "en";
document.documentElement.lang = locale;
const servers = [{ url: location.origin, description: "Landscape Router" }];
const colorMode = useColorMode();
const homeLabel = chinese ? "返回路由器主页" : "Router home";
const downloads = ["JSON", "YAML"].map((type) => ({
  type,
  href: `/api/openapi.${type.toLowerCase()}`,
  label: chinese
    ? `下载 ${type} 格式的 OpenAPI 文档`
    : `Download the OpenAPI specification as ${type}`,
}));
</script>

<template>
  <ApiReference
    :configuration="{
      url,
      servers,
      localization: { locale },
      featuredClients: [
        'shell/curl',
        'python/requests',
        'js/fetch',
        'rust/reqwest',
        'go/native',
      ],
      showDeveloperTools: 'never',
      hideClientButton: true,
      documentDownloadType: 'none',
      withDefaultFonts: false,
      agent: { disabled: true },
    }"
  >
    <template #sidebar-end>
      <div class="sidebar-footer">
        <a class="home" href="/"><ArrowLeftIcon />{{ homeLabel }}</a>
        <ScalarColorModeToggleButton v-model="colorMode.isDarkMode.value" />
      </div>
    </template>
    <template #content-start>
      <ApiGuide :chinese="chinese">
        <template #mobile-home>
          <a class="home" href="/"><ArrowLeftIcon />{{ homeLabel }}</a>
        </template>
        <div class="downloads">
          <span>{{
            chinese ? "下载 OpenAPI 文档" : "Download OpenAPI spec"
          }}</span>
          <a
            v-for="{ type, href, label } in downloads"
            :key="type"
            :href="href"
            :title="label"
            :aria-label="label"
            download
            >{{ type }}</a
          >
        </div>
      </ApiGuide>
    </template>
  </ApiReference>
</template>

<style>
/* Keep section links below the sticky guide and download controls. */
.scalar-api-reference {
  --refs-content-offset: 52px;
}

@media (max-width: 767px) {
  .scalar-api-reference {
    --refs-content-offset: 92px;
  }
}

body.light-mode {
  --scalar-color-accent: #14804a;
  --scalar-background-accent: #18a05814;
  --scalar-button-1: #14804a;
  --scalar-button-1-hover: #106c3d;
  --scalar-button-1-color: white;
}

body.dark-mode {
  --scalar-background-1: #101014;
  --scalar-background-2: #18181c;
  --scalar-background-3: #29292e;
  --scalar-color-accent: #63e2b7;
  --scalar-background-accent: #63e2b71a;
  --scalar-button-1: #63e2b7;
  --scalar-button-1-hover: #7fe7c4;
  --scalar-button-1-color: #101014;
}
</style>

<style scoped>
.sidebar-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 8px 16px 8px 6px;
  border-top: 1px solid var(--scalar-border-color);
}

a {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 8px;
  border-radius: 6px;
  color: var(--scalar-color-1);
  font-size: 13px;
  font-weight: 500;
  text-decoration: none;
}

.home svg {
  font-size: 16px;
}

a:hover {
  background: var(--scalar-background-3);
}

.downloads {
  display: flex;
  align-items: center;
  gap: 4px;
  margin-left: auto;
  color: var(--scalar-color-2);
  font-size: 13px;
}

@media (max-width: 440px) {
  .downloads {
    display: grid;
    grid-template-columns: 1fr 1fr;
    justify-items: center;
    gap: 0;
  }

  .downloads span {
    grid-column: 1 / -1;
    font-size: 12px;
  }

  .downloads a {
    padding-block: 5px;
  }
}
</style>
