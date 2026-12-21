<script setup lang="ts">
import { useI18n } from "vue-i18n";
import { WarningIcon } from "@/icons";

defineProps<{ enabled?: boolean }>();
const { t } = useI18n();
</script>

<template>
  <span v-if="enabled">{{ t("common.enabled") }}</span>
  <n-text v-else type="warning" class="routing-warning">
    <n-icon :component="WarningIcon" :size="16" />
    {{ t("common.disabled") }}
  </n-text>
</template>

<style scoped>
.routing-warning {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  vertical-align: top;
}
</style>
