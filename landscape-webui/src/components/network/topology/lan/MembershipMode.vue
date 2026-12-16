<script setup lang="ts">
import { useI18n } from "vue-i18n";
import { useLanEditor } from "./useLanEditor";
import { computed } from "vue";
import { membershipOptions } from "@/lib/network/lan";
const props = defineProps<{
  id: string;
  name: string;
  mode: string;
  onlyNative?: boolean;
  available: boolean;
  label: string;
}>();
const { t } = useI18n();
const { setMode, busy, dirty, topology } = useLanEditor();
const options = computed(() =>
  membershipOptions(topology.value, props.id, props.name),
);
</script>
<template>
  <n-radio-group
    :value="mode"
    :disabled="busy || dirty"
    size="small"
    :aria-label="label"
    @update:value="setMode(id, name, $event)"
  >
    <n-radio-button value="off">{{ t("lan.off") }}</n-radio-button>
    <n-radio-button value="native" :disabled="!available || !options.native"
      >Native</n-radio-button
    >
    <n-radio-button
      value="tagged"
      :disabled="!available || onlyNative || !options.tagged"
      >Tagged</n-radio-button
    >
  </n-radio-group>
</template>
