<script setup lang="ts">
import type { QosClass } from "@landscape-router/types/api/schemas";
import { computed } from "vue";
import { useI18n } from "vue-i18n";

const qos = defineModel<QosClass | null>("qos", { required: true });
const { t } = useI18n();

const UNSET = "__unset__";

type SelectValue = QosClass | typeof UNSET;

const options = computed<{ label: string; value: SelectValue }[]>(() => [
  { label: t("flow.qos.unset"), value: UNSET },
  { label: t("flow.qos.bulk"), value: "bulk" },
  { label: t("flow.qos.best_effort"), value: "best_effort" },
  { label: t("flow.qos.video"), value: "video" },
  { label: t("flow.qos.voice"), value: "voice" },
]);

const selected = computed<SelectValue>({
  get() {
    return qos.value ?? UNSET;
  },
  set(value) {
    qos.value = value === UNSET ? null : (value as QosClass);
  },
});
</script>

<template>
  <n-select v-model:value="selected" :options="options" />
</template>
