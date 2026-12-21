<script setup lang="ts">
import { useThemeVars } from "naive-ui";
import { ref, watch } from "vue";
import { useRoute } from "vue-router";
import { useMobileLayout } from "@/composables/useMobileLayout";
import { usePtyStore } from "@/stores/app/pty";
import { useEnrolledDeviceStore } from "@/stores/network/enrolled_device";
import { useCapabilityStore } from "@/stores/system/capability";
import GlobalTerminal from "./GlobalTerminal.vue";
import LandscapeSiderBar from "./LandscapeSiderBar.vue";
import AppHeader from "./header/AppHeader.vue";

const theme = useThemeVars();
const mobile = useMobileLayout();
const menuOpen = ref(false);
const route = useRoute();
const ptyStore = usePtyStore();
const capabilityStore = useCapabilityStore();
const enrolledDeviceStore = useEnrolledDeviceStore();

void capabilityStore.LOAD();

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
