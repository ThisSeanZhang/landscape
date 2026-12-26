<script setup lang="ts">
import { darkTheme, enUS, zhCN, dateZhCN, dateEnUS } from "naive-ui";
import { computed, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { useI18n } from "vue-i18n";
import { useEventListener } from "@vueuse/core";
import { usePreferenceStore } from "@/stores/app/preference";
import { LANDSCAPE_TOKEN_KEY } from "@/lib/common";
import {
  clearAuthSession,
  invalidateSession,
  sessionRevision,
} from "@/lib/system/session";
import { useAuthSessionStore } from "@/stores/app/auth_session";
import Env from "@/components/common/Env.vue";

const prefStore = usePreferenceStore();
const auth = useAuthSessionStore();
const route = useRoute();
const router = useRouter();
const { t, locale } = useI18n();

watch(
  sessionRevision,
  () => {
    if (localStorage.getItem(LANDSCAPE_TOKEN_KEY)) void auth.load(true);
    else auth.reset();
  },
  { flush: "sync" },
);

// Session changes in other tabs can occur without a router navigation.
const gated = computed(
  () => auth.checking || auth.session?.must_change_password,
);
watch(
  () => gated.value && !auth.loading,
  (blocked) => {
    if (blocked && route.name && route.name !== "Login") {
      void router.replace({
        name: "Login",
        state: { redirect: route.fullPath },
      });
    }
  },
);

function logout() {
  clearAuthSession();
  void router.replace({ name: "Login" });
}

// Logout or account switch in another tab. Normal refresh replaces the token.
useEventListener(window, "storage", (event) => {
  if (
    event.storageArea === localStorage &&
    (event.key === LANDSCAPE_TOKEN_KEY || event.key === null) &&
    (event.newValue === null || event.oldValue === null) &&
    event.newValue === localStorage.getItem(LANDSCAPE_TOKEN_KEY)
  ) {
    invalidateSession();
  }
});

watch(
  () => !gated.value && route.name,
  (name, previous) => {
    // A restricted login cannot read the server's UI preferences.
    if (
      gated.value &&
      !prefStore.language &&
      navigator.language.startsWith("en")
    ) {
      locale.value = "en";
    }
    if (!name || (name === "Login" && previous !== undefined)) return;
    if (!prefStore.language) void prefStore.loadPreference();
  },
);

const currentLocale = computed(() => {
  return prefStore.language?.startsWith("en") ? enUS : zhCN;
});

const currentDateLocale = computed(() => {
  return prefStore.language?.startsWith("en") ? dateEnUS : dateZhCN;
});

const currentTheme = computed(() => {
  return prefStore.theme === "light" ? null : darkTheme;
});
</script>

<template>
  <n-config-provider
    :locale="currentLocale"
    :date-locale="currentDateLocale"
    :theme="currentTheme"
    abstract
    :theme-overrides="{ common: { fontWeightStrong: '600' } }"
  >
    <n-message-provider>
      <n-notification-provider>
        <n-dialog-provider>
          <Env />
          <div v-if="gated && route.name !== 'Login'" class="session-check">
            <n-spin size="small" />
            <n-button text @click="logout">{{ t("common.logout") }}</n-button>
          </div>
          <RouterView v-else />
        </n-dialog-provider>
      </n-notification-provider>
    </n-message-provider>
  </n-config-provider>
</template>

<style scoped>
.session-check {
  display: flex;
  height: 100%;
  align-items: center;
  justify-content: center;
  gap: 16px;
}
</style>
