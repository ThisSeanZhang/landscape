<script setup lang="ts">
import { darkTheme, enUS, zhCN, dateZhCN, dateEnUS } from "naive-ui";
import { computed, onMounted } from "vue";
import { useEventListener } from "@vueuse/core";
import { usePreferenceStore } from "@/stores/app/preference";
import { LANDSCAPE_TOKEN_KEY } from "@/lib/common";
import { invalidateSession } from "@/lib/system/session";
import Env from "@/components/common/Env.vue";

const prefStore = usePreferenceStore();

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

onMounted(() => {
  prefStore.loadPreference();
});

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
          <RouterView />
        </n-dialog-provider>
      </n-notification-provider>
    </n-message-provider>
  </n-config-provider>
</template>
