<script setup lang="ts">
import { useRoute, useRouter } from "vue-router";
import { useI18n } from "vue-i18n";
import { useDashboardStore } from "@/stores/app/dashboard";
import { EditIcon, LogoutIcon, MenuIcon, TerminalIcon } from "@/icons";
import { clearAuthSession } from "@/lib/system/session";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import { usePtyStore } from "@/stores/app/pty";
import { useAuthSessionStore } from "@/stores/app/auth_session";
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
const auth = useAuthSessionStore();

function logout() {
  clearAuthSession();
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
    <n-flex align="center" :wrap="false" :size="mobile ? 2 : 5">
      <n-tag
        v-if="auth.session"
        class="auth-mode"
        :type="auth.session.mode === 'temporary' ? 'warning' : 'success'"
        size="small"
        :bordered="false"
        :title="t('config.auth_method')"
      >
        {{ t(`config.auth_${auth.session.mode}${mobile ? "_short" : ""}`) }}
      </n-tag>
      <n-button
        v-else-if="!auth.loading"
        size="tiny"
        type="warning"
        secondary
        :title="t('config.session_load_failed')"
        @click="auth.load()"
      >
        {{ t(mobile ? "common.retry" : "config.retry_session") }}
      </n-button>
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
        <n-divider v-if="!mobile" vertical style="margin: 0 3px" />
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
