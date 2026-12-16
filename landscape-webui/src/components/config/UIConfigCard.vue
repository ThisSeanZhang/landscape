<script setup lang="ts">
import { usePreferenceStore } from "@/stores/app/preference";
import { useMessage } from "naive-ui";
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import ConfigSectionErrorAlert from "@/components/config/ConfigSectionErrorAlert.vue";

const props = defineProps<{
  loadError?: unknown;
  retrying?: boolean;
}>();

const emit = defineEmits<{
  retry: [];
}>();

const prefStore = usePreferenceStore();
const message = useMessage();
const { t } = useI18n();
const formDisabled = computed(
  () =>
    !prefStore.expectedHash ||
    (props.loadError !== null && props.loadError !== undefined) ||
    Boolean(props.retrying),
);

// Language labels are always shown in their native form, not translated
const languageOptions = [
  { label: "简体中文", value: "zh" },
  { label: "English", value: "en" },
];

const themeOptions = computed(() => [
  { label: t("config.dark_mode"), value: "dark" },
  { label: t("config.light_mode"), value: "light" },
]);

const timezoneOptions = (Intl as any)
  .supportedValuesOf("timeZone")
  .map((tz: string) => ({
    label: tz,
    value: tz,
  }));

async function handleSave() {
  try {
    await prefStore.savePreference();
    message.success(t("config.save_success"));
  } catch (e: any) {
    if (e.response?.status === 409) {
      message.error(t("config.conflict"));
    } else {
      message.error(t("config.save_failed") + ": " + e.message);
    }
  }
}
</script>

<template>
  <n-card :title="t('config.ui_title')" segmented id="ui-config">
    <template #header-extra>
      <n-button type="primary" :disabled="formDisabled" @click="handleSave">
        {{ t("config.save_ui") }}
      </n-button>
    </template>

    <ConfigSectionErrorAlert
      :error="loadError"
      :retrying="retrying"
      @retry="emit('retry')"
    />

    <n-form :disabled="formDisabled" label-placement="left" label-width="120">
      <n-form-item :label="t('config.language')">
        <n-select
          v-model:value="prefStore.language"
          :options="languageOptions"
          style="max-width: 300px"
        />
      </n-form-item>
      <n-form-item :label="t('config.theme')">
        <n-select
          v-model:value="prefStore.theme"
          :options="themeOptions"
          disabled
          :placeholder="t('config.theme_placeholder')"
          style="max-width: 300px"
        />
      </n-form-item>
      <n-form-item :label="t('config.timezone')">
        <n-select
          v-model:value="prefStore.timezone"
          filterable
          :options="timezoneOptions"
          :placeholder="t('config.timezone_placeholder')"
          style="max-width: 400px"
        />
      </n-form-item>
    </n-form>
  </n-card>
</template>
