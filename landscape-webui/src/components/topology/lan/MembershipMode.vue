<script setup lang="ts">
import { useI18n } from "vue-i18n";
import { useLanEditor } from "./useLanEditor";
defineProps<{
  id: string;
  name: string;
  mode: string;
  onlyNative?: boolean;
  available: boolean;
  label: string;
}>();
const { t } = useI18n();
const { setMode, busy } = useLanEditor();
</script>
<template>
  <n-radio-group
    :value="mode"
    :disabled="!!busy"
    size="small"
    :aria-label="label"
    @update:value="setMode(id, name, $event)"
  >
    <n-radio-button value="off">{{ t("lan.off") }}</n-radio-button>
    <n-radio-button value="native" :disabled="!available"
      >Native</n-radio-button
    >
    <n-radio-button value="tagged" :disabled="!available || onlyNative"
      >Tagged</n-radio-button
    >
  </n-radio-group>
</template>
