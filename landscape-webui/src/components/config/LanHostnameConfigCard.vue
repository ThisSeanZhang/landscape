<script setup lang="ts">
import { useLanHostnameConfigStore } from "@/stores/system/lan_hostname_config";
import { useMessage } from "naive-ui";
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import ConfigSectionErrorAlert from "@/components/config/ConfigSectionErrorAlert.vue";

const props = defineProps<{
  loadError?: unknown;
  retrying?: boolean;
}>();

const emit = defineEmits<{
  retry: [];
}>();

const lanHostnameStore = useLanHostnameConfigStore();
const message = useMessage();
const { t } = useI18n();
const saving = ref(false);
const formDisabled = computed(
  () =>
    !lanHostnameStore.expectedHash ||
    (props.loadError !== null && props.loadError !== undefined) ||
    Boolean(props.retrying) ||
    saving.value,
);

async function handleSaveLanHostname() {
  saving.value = true;
  try {
    await lanHostnameStore.saveLanHostnameConfig();
    message.success(t("config.save_success"));
  } catch (e: any) {
    // Structured API errors are localized and displayed by the shared interceptor.
    if (!e?.error_id) {
      message.error(t("config.save_failed") + ": " + e.message);
    }
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <n-card
    :title="t('config.lan_hostname_title')"
    segmented
    id="lan-hostname-config"
  >
    <template #header-extra>
      <n-button
        type="primary"
        :disabled="formDisabled"
        :loading="saving"
        @click="handleSaveLanHostname"
      >
        {{ t("config.save_lan_hostname") }}
      </n-button>
    </template>
    <ConfigSectionErrorAlert
      :error="loadError"
      :retrying="retrying"
      @retry="emit('retry')"
    />
    <n-form :disabled="formDisabled" label-placement="left" label-width="140">
      <n-form-item :label="t('config.lan_hostname_enable')">
        <n-switch v-model:value="lanHostnameStore.enabled" />
      </n-form-item>
      <n-form-item :label="t('config.lan_suffix')">
        <n-input
          v-model:value="lanHostnameStore.lanSuffix"
          clearable
          :disabled="formDisabled || !lanHostnameStore.enabled"
          :placeholder="t('config.lan_suffix_placeholder')"
          style="width: 240px"
        />
        <template #feedback>
          {{ t("config.lan_suffix_desc") }}
        </template>
      </n-form-item>
    </n-form>
  </n-card>
</template>
