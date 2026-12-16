<script setup lang="ts">
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import { extractConfigErrorDetail } from "@/lib/system/config_sections";

const props = defineProps<{
  error?: unknown;
  retrying?: boolean;
}>();

const emit = defineEmits<{
  retry: [];
}>();

const { t, te, locale, getLocaleMessage } = useI18n();

const hasError = computed(
  () => props.error !== null && props.error !== undefined,
);

const errorDetail = computed(() => {
  if (!hasError.value) return null;
  const messages = getLocaleMessage(locale.value) as Record<string, unknown>;
  const errorsMap = messages?.errors as Record<string, string> | undefined;
  return extractConfigErrorDetail(props.error, (errorId) => {
    if (errorsMap && typeof errorsMap[errorId] === "string") {
      return errorsMap[errorId];
    }
    const nestedKey = `errors.${errorId}`;
    return te(nestedKey) ? (t(nestedKey) as string) : undefined;
  });
});
</script>

<template>
  <n-alert
    v-if="hasError"
    type="error"
    :bordered="false"
    class="config-section-error-alert"
  >
    <div class="config-section-error-content">
      <div class="config-section-error-text">
        <div class="config-section-error-title">
          {{ t("config.section_load_failed") }}
        </div>
        <div v-if="errorDetail" class="config-section-error-detail">
          {{ errorDetail }}
        </div>
      </div>
      <n-button
        size="small"
        type="error"
        secondary
        class="config-section-retry-btn"
        :loading="retrying"
        :disabled="retrying"
        @click="emit('retry')"
      >
        {{ retrying ? t("config.retrying") : t("common.retry") }}
      </n-button>
    </div>
  </n-alert>
</template>

<style scoped>
.config-section-error-alert {
  margin-bottom: 16px;
}

.config-section-error-content {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.config-section-error-text {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  flex: 1 1 220px;
}

.config-section-error-title {
  font-weight: 500;
  line-height: 1.4;
}

.config-section-error-detail {
  font-size: 12px;
  opacity: 0.85;
  line-height: 1.4;
  word-break: break-word;
}

.config-section-retry-btn {
  flex-shrink: 0;
}
</style>
