<script setup lang="ts">
import { computed, ref, watch } from "vue";
import type { TimeSyncStatus } from "@landscape-router/types/api/schemas";
import { getTimeSyncStatus } from "@/api/system/config";
import { useMessage } from "naive-ui";
import { useI18n } from "vue-i18n";
import { useTimeConfigStore } from "@/stores/system/time_config";
import ConfigSectionErrorAlert from "@/components/config/ConfigSectionErrorAlert.vue";

defineProps<{
  loadError?: unknown;
  retrying?: boolean;
}>();

const emit = defineEmits<{
  retry: [];
}>();

const store = useTimeConfigStore();
const message = useMessage();
const { t } = useI18n();
const status = ref<TimeSyncStatus>();
const statusUnavailable = ref(false);

// Follow the saved settings. Editing the form does not start or stop the listener.
watch(
  () => store.loaded,
  (loaded, _, onCleanup) => {
    status.value = undefined;
    statusUnavailable.value = false;
    if (!loaded || store.enabled !== "enabled" || !store.serverEnabled) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function refresh() {
      const { signal } = controller;
      try {
        const current = await getTimeSyncStatus({ silent: true, signal });
        if (signal.aborted) return;
        status.value = current;
        statusUnavailable.value = false;
      } catch {
        if (signal.aborted) return;
        statusUnavailable.value = true;
      }
      timer = setTimeout(refresh, 5000);
    }
    onCleanup(() => {
      controller.abort();
      clearTimeout(timer);
    });
    void refresh();
  },
  { immediate: true },
);
const options = computed(() => [
  { label: t("config.default_disabled"), value: "default" },
  { label: t("config.option_enabled"), value: "enabled" },
  { label: t("config.option_disabled"), value: "disabled" },
]);
async function save() {
  try {
    await store.saveTimeConfig();
    message.success(t("config.save_success"));
  } catch (e: any) {
    message.error(
      e.response?.status === 409
        ? t("config.conflict")
        : t("config.save_failed") + ": " + e.message,
    );
  }
}
</script>

<template>
  <n-card :title="t('config.time_title')" segmented id="time-config">
    <template #header-extra>
      <n-button
        type="primary"
        :disabled="!store.loaded || store.saving || retrying"
        :loading="store.saving"
        @click="save"
      >
        {{ t("config.save_time") }}
      </n-button>
    </template>
    <ConfigSectionErrorAlert
      :error="loadError"
      :retrying="retrying"
      @retry="emit('retry')"
    />
    <n-form
      label-placement="left"
      label-width="160"
      :disabled="!store.loaded || store.saving || retrying"
    >
      <n-form-item :label="t('config.time_enabled')">
        <n-select v-model:value="store.enabled" :options="options" />
      </n-form-item>
      <n-form-item :label="t('config.time_server_enabled')">
        <n-flex align="center">
          <n-switch
            :value="store.serverEnabled ?? false"
            :disabled="
              store.enabled !== 'enabled' ||
              !store.loaded ||
              store.saving ||
              retrying
            "
            @update:value="store.serverEnabled = $event"
          />
          <n-text v-if="statusUnavailable" type="warning">
            {{ t("config.time_server_unavailable") }}
          </n-text>
          <n-text v-else-if="status?.server_error" type="error">
            {{ t("config.time_server_failed", { error: status.server_error }) }}
          </n-text>
          <n-text
            v-else-if="status?.server_running"
            :type="status.current_source === 'ntp' ? 'success' : 'warning'"
          >
            {{
              t(
                status.current_source === "ntp"
                  ? "config.time_server_running"
                  : "config.time_server_waiting",
              )
            }}
          </n-text>
        </n-flex>
        <template #feedback>{{ t("config.time_server_desc") }}</template>
      </n-form-item>
      <n-form-item :label="t('config.time_servers')">
        <n-input
          v-model:value="store.servers"
          type="textarea"
          placeholder="ntp.aliyun.com:123&#10;time.cloudflare.com:123&#10;pool.ntp.org:123"
        />
        <template #feedback>{{ t("config.time_servers_desc") }}</template>
      </n-form-item>
      <n-form-item :label="t('config.time_interval')">
        <n-input-number
          v-model:value="store.syncIntervalSecs"
          :min="0"
          :max="Number.MAX_SAFE_INTEGER"
          :precision="0"
          placeholder="3600"
        />
        <template #feedback>{{ t("config.empty_uses_default") }}</template>
      </n-form-item>
      <n-form-item :label="t('config.time_timeout')">
        <n-input-number
          v-model:value="store.timeoutSecs"
          :min="0"
          :max="Number.MAX_SAFE_INTEGER"
          :precision="0"
          placeholder="3"
        />
        <template #feedback>{{ t("config.empty_uses_default") }}</template>
      </n-form-item>
      <n-form-item :label="t('config.time_threshold')">
        <n-input-number
          v-model:value="store.stepThresholdMs"
          :min="0"
          :max="Number.MAX_SAFE_INTEGER"
          :precision="0"
          placeholder="500"
        />
        <template #feedback>{{ t("config.empty_uses_default") }}</template>
      </n-form-item>
      <n-form-item :label="t('config.time_samples')">
        <n-input-number
          v-model:value="store.samplesPerServer"
          :min="1"
          :max="255"
          :precision="0"
          placeholder="3"
        />
        <template #feedback>{{ t("config.empty_uses_default") }}</template>
      </n-form-item>
    </n-form>
  </n-card>
</template>
