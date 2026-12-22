<script setup lang="ts">
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import type { DhcpV4NtpOptionConfig } from "@landscape-router/types/api/schemas";

const model = defineModel<DhcpV4NtpOptionConfig>({ required: true });
const { t } = useI18n();
const modes = computed(() => [
  { label: t("dhcp_v4.option_ntp.use_local"), value: "local" },
  { label: t("dhcp_v4.option_ntp.use_custom"), value: "custom" },
]);

function setMode(mode: "local" | "custom") {
  model.value = mode === "local" ? { mode } : { mode, ips: [] };
}
</script>

<template>
  <n-space vertical size="small">
    <n-select :value="model.mode" :options="modes" @update:value="setMode" />
    <n-text v-if="model.mode === 'local'" depth="3">
      {{ t("dhcp_v4.option_ntp.local_hint") }}
    </n-text>
    <template v-else>
      <n-dynamic-tags v-model:value="model.ips" :max="63" />
      <n-text depth="3">{{ t("dhcp_v4.option_ntp.custom_hint") }}</n-text>
    </template>
  </n-space>
</template>
