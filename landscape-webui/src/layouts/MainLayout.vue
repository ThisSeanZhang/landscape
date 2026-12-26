<script setup lang="ts">
import { useThemeVars } from "naive-ui";
import { onBeforeUnmount, ref, watch } from "vue";
import { useRoute } from "vue-router";
import { useI18n } from "vue-i18n";
import { LANDSCAPE_TOKEN_KEY } from "@/lib/common";
import { sessionRevision } from "@/lib/system/session";
import { useAuthSessionStore } from "@/stores/app/auth_session";
import { useMobileLayout } from "@/composables/useMobileLayout";
import { usePtyStore } from "@/stores/app/pty";
import { useEnrolledDeviceStore } from "@/stores/network/enrolled_device";
import { useCapabilityStore } from "@/stores/system/capability";
import GlobalTerminal from "./GlobalTerminal.vue";
import LandscapeSiderBar from "./LandscapeSiderBar.vue";
import AppHeader from "./header/AppHeader.vue";

const theme = useThemeVars();
const { t } = useI18n();
const auth = useAuthSessionStore();
const mobile = useMobileLayout();
const menuOpen = ref(false);
const route = useRoute();
const ptyStore = usePtyStore();
const capabilityStore = useCapabilityStore();
const enrolledDeviceStore = useEnrolledDeviceStore();

void capabilityStore.LOAD();
void auth.load();
watch(
  sessionRevision,
  () => {
    if (localStorage.getItem(LANDSCAPE_TOKEN_KEY)) void auth.load();
    else auth.reset();
  },
  { flush: "sync" },
);
onBeforeUnmount(auth.reset);

watch(mobile, () => {
  menuOpen.value = false;
});

watch(
  () => route.path,
  () => {
    menuOpen.value = false;
    void enrolledDeviceStore.UPDATE_INFO();
  },
  { immediate: true },
);
</script>

<template>
  <n-layout class="app-layout" has-sider content-style="overflow: hidden">
    <LandscapeSiderBar :mobile="mobile" v-model:open="menuOpen" />
    <div class="app-main">
      <AppHeader
        :mobile="mobile"
        :menu-open="menuOpen"
        @open-menu="menuOpen = true"
      />
      <div
        v-if="auth.session?.mode === 'temporary'"
        class="auth-notice"
        role="status"
      >
        <span>{{
          t(
            auth.session.targets.length
              ? "config.temporary_notice"
              : "config.no_local_admin",
          )
        }}</span>
        <router-link
          v-if="auth.session.targets.length && route.path !== '/config'"
          to="/config?section=password"
        >
          {{ t("config.reset_local_password") }}
        </router-link>
      </div>
      <div
        class="workspace"
        :class="{ 'dock-bottom': ptyStore.dockPosition === 'bottom' }"
      >
        <main class="page-content">
          <n-scrollbar
            style="height: calc(100% - var(--page-gutter-block))"
            container-class="main-body"
            container-style="width: calc(100% - var(--page-gutter-inline))"
            content-style="display: flex; height: 100%"
          >
            <RouterView :key="route.name" />
          </n-scrollbar>
        </main>
        <GlobalTerminal />
      </div>
    </div>
  </n-layout>
</template>

<style scoped>
.app-layout {
  --route-focus-color: v-bind("theme.primaryColor");
  --app-header-height: 30px;
  --page-gutter-inline: 24px;
  --page-gutter-block: 12px;
  --page-gap: 12px;
  height: 100%;
}
.app-main {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-width: 0;
}
.auth-notice {
  display: flex;
  align-items: center;
  gap: 4px 16px;
  flex-wrap: wrap;
  padding: 6px var(--page-gutter-inline);
  background: color-mix(in srgb, v-bind("theme.warningColor") 14%, transparent);
  border-bottom: 1px solid
    color-mix(in srgb, v-bind("theme.warningColor") 40%, transparent);
  color: v-bind("theme.textColor1");
  font-size: 13px;
}
.auth-notice a {
  color: inherit;
  font-weight: 600;
  text-decoration: underline;
}
.workspace {
  display: flex;
  flex: 1;
  min-height: 0;
  margin-block-start: var(--page-gutter-block);
  margin-inline-start: var(--page-gutter-inline);
  gap: 8px;
}
.workspace.dock-bottom {
  flex-direction: column;
}
.page-content {
  flex: 1;
  min-width: 0;
  min-height: 0;
  overflow: hidden;
}
@media (max-width: 768px) {
  .app-layout {
    --app-header-height: 44px;
    --page-gutter-inline: 12px;
    --page-gutter-block: 8px;
  }
}
</style>
