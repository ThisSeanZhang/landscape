<script setup lang="ts">
import { useRoute, useRouter } from "vue-router";
import { useI18n } from "vue-i18n";
import { useDashboardStore } from "@/stores/app/dashboard";
import { EditIcon, LogoutIcon, MenuIcon, TerminalIcon } from "@/icons";
import { LANDSCAPE_TOKEN_KEY } from "@/lib/common";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import { usePtyStore } from "@/stores/app/pty";
import IntervalFetch from "./IntervalFetch.vue";
import PresentationMode from "./PresentationMode.vue";
import RouteTabs from "./RouteTabs.vue";

defineProps<{ mobile: boolean; menuOpen: boolean }>();
const emit = defineEmits<{ openMenu: [] }>();

const { t } = useI18n();
const router = useRouter();
const route = useRoute();
const dashboard = useDashboardStore();
const frontEndStore = useFrontEndStore();
const ptyStore = usePtyStore();

function logout() {
  localStorage.removeItem(LANDSCAPE_TOKEN_KEY);
  frontEndStore.INSERT_USERNAME("");
  router.push("/login");
}
</script>

<template>
  <n-layout-header class="app-header" role="banner" bordered>
    <n-button
      v-if="mobile"
      quaternary
      circle
      :aria-label="t('common.navigation')"
      :aria-expanded="menuOpen"
      @click="emit('openMenu')"
    >
      <template #icon><n-icon :component="MenuIcon" /></template>
    </n-button>
    <RouteTabs />
    <n-flex align="center" :wrap="false" :size="5">
      <template v-if="route.name === 'routes.dashboard'">
        <n-button
          circle
          quaternary
          size="small"
          :title="t('dashboard.edit')"
          :aria-label="t('dashboard.edit')"
          :disabled="!dashboard.canEdit"
          @click="dashboard.edit()"
        >
          <template #icon><n-icon :component="EditIcon" /></template>
        </n-button>
        <n-divider vertical style="margin: 0 3px" />
      </template>
      <PresentationMode />
      <n-button
        quaternary
        circle
        size="small"
        @click="ptyStore.toggleOpen"
        title="WebShell"
      >
        <template #icon><n-icon :component="TerminalIcon" /></template>
      </n-button>
      <n-button
        quaternary
        circle
        size="small"
        @click="logout"
        :title="t('common.logout')"
      >
        <template #icon><n-icon :component="LogoutIcon" /></template>
      </n-button>
      <IntervalFetch />
    </n-flex>
  </n-layout-header>
</template>

<style scoped>
.app-header {
  display: flex;
  align-items: center;
  gap: 12px;
  flex: none;
  min-height: var(--app-header-height);
  padding-inline: var(--page-gutter-inline);
}
@media (max-width: 768px) {
  .app-header {
    gap: 8px;
  }
}
</style>
