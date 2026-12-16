<script setup lang="ts">
import { useMetricConfigStore } from "@/stores/system/metric_config";
import { useCapabilityStore } from "@/stores/system/capability";
import { useMessage } from "naive-ui";
import { useI18n } from "vue-i18n";
import { onBeforeUnmount, onMounted, ref, shallowRef } from "vue";
import ConfigSectionErrorAlert from "@/components/config/ConfigSectionErrorAlert.vue";
import {
  formatFailedSectionsMessage,
  isAuthRedirectError,
} from "@/lib/system/config_sections";

const SELF_MONITOR_TITLE_KEYS = {
  self_monitor: "config.self_monitor_title",
} as const;

const block = useMetricConfigStore().selfMonitor;
const capabilities = useCapabilityStore();
const { t } = useI18n();
const message = useMessage();
const loadError = shallowRef<unknown | null>(null);
const retrying = ref(false);
let active = true;
let inFlight: Promise<void> | null = null;

async function loadSelfMonitor(isRetry: boolean) {
  if (inFlight) return inFlight;
  if (isRetry) {
    retrying.value = true;
  }
  inFlight = (async () => {
    try {
      await block.load({ silent: true });
      loadError.value = null;
    } catch (e) {
      loadError.value = e;
      console.error('Failed to load config section "self_monitor"', e);
      if (active && !isAuthRedirectError(e)) {
        message.error(
          formatFailedSectionsMessage(
            ["self_monitor"],
            SELF_MONITOR_TITLE_KEYS,
            t,
          ),
        );
      }
    } finally {
      retrying.value = false;
      inFlight = null;
    }
  })();
  return inFlight;
}

onMounted(() => {
  void loadSelfMonitor(false);
});

onBeforeUnmount(() => {
  active = false;
});
async function save() {
  try {
    await block.save();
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
  <n-card
    :title="t('config.self_monitor_title')"
    segmented
    id="self-monitor-config"
  >
    <template #header-extra
      ><n-button
        type="primary"
        :disabled="block.hash === null || block.saving || retrying"
        :loading="block.saving"
        @click="save"
        >{{ t("config.save_ui") }}</n-button
      ></template
    >
    <ConfigSectionErrorAlert
      :error="loadError"
      :retrying="retrying"
      @retry="loadSelfMonitor(true)"
    />
    <n-form
      :model="block.config"
      :disabled="block.hash === null || block.saving || retrying"
      label-placement="left"
    >
      <n-form-item :label="t('config.self_monitor_sampling')"
        ><n-switch
          :value="block.config.enabled ?? true"
          @update:value="block.config.enabled = $event"
      /></n-form-item>
      <template v-if="capabilities.HAS('metric_persistent')">
        <n-form-item :label="t('config.self_monitor_history')"
          ><n-switch
            :value="block.config.history_enabled ?? true"
            @update:value="block.config.history_enabled = $event"
        /></n-form-item>
        <n-form-item :label="t('config.self_monitor_retention')"
          ><n-input-number
            :value="block.config.retention_days"
            :min="1"
            :precision="0"
            placeholder="30"
            @update:value="block.config.retention_days = $event ?? undefined"
        /></n-form-item>
      </template>
    </n-form>
  </n-card>
</template>
