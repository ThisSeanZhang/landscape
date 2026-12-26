<script lang="ts">
import type {
  PortalProfileConfig,
  RuijiePasswordMode,
} from "@landscape-router/types/api/schemas";
import type { PortalTemplateMeta } from "../template";

export function createRuijieDefault(): Extract<
  PortalProfileConfig,
  { t: "ruijie_eportal" }
> {
  return {
    t: "ruijie_eportal",
    url: "http://portal.example.com/eportal",
    probe_url: "http://connectivity.example.com/generate_204",
    service: "",
    password_mode: "rsa_with_mac",
    server_ip: null,
  };
}

export const meta: PortalTemplateMeta = {
  id: "ruijie-eportal",
  name: "Ruijie ePortal",
  description:
    "Ruijie ePortal with 302/HTML queryString extraction, pageInfo RSA encryption, and userIndex logout",
  createDefault: createRuijieDefault,
  matches: (cfg) => cfg.t === "ruijie_eportal",
};
</script>

<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { useI18n } from "vue-i18n";

const { t } = useI18n();
const config = defineModel<PortalProfileConfig>("config", { required: true });

const url = ref("http://portal.example.com/eportal");
const probeUrl = ref("http://connectivity.example.com/generate_204");
const service = ref("");
const passwordMode = ref<RuijiePasswordMode>("rsa_with_mac");
const serverIp = ref("");

if (config.value.t === "ruijie_eportal") {
  url.value = config.value.url;
  probeUrl.value = config.value.probe_url;
  service.value = config.value.service ?? "";
  passwordMode.value = config.value.password_mode ?? "rsa_with_mac";
  serverIp.value = config.value.server_ip ?? "";
}

const isPlainHttp = computed(() =>
  url.value.trim().toLowerCase().startsWith("http://"),
);

const passwordOptions = computed(() => [
  {
    label: t("network.portal.template.ruijie_mode_rsa_with_mac"),
    value: "rsa_with_mac",
  },
  { label: t("network.portal.template.ruijie_mode_rsa"), value: "rsa" },
  { label: t("network.portal.template.ruijie_mode_plain"), value: "plain" },
]);

watch([url, probeUrl, service, passwordMode, serverIp], () => {
  config.value = {
    t: "ruijie_eportal",
    url: url.value.trim(),
    probe_url: probeUrl.value.trim(),
    service: service.value.trim(),
    password_mode: passwordMode.value,
    server_ip: serverIp.value.trim() || null,
  };
});
</script>

<template>
  <n-alert v-if="isPlainHttp" type="warning" style="margin-bottom: 12px">
    {{ t("network.portal.template.ruijie_http_warning") }}
  </n-alert>
  <n-grid cols="1 480:2" :x-gap="12">
    <n-form-item-gi :label="t('network.portal.template.ruijie_url')" required>
      <n-input
        v-model:value="url"
        placeholder="http://portal.example.com/eportal"
      />
    </n-form-item-gi>
    <n-form-item-gi :label="t('network.portal.template.probe_url')" required>
      <n-input
        v-model:value="probeUrl"
        placeholder="http://connectivity.example.com/generate_204"
      />
    </n-form-item-gi>
    <n-form-item-gi :label="t('network.portal.template.ruijie_service')">
      <n-input
        v-model:value="service"
        :placeholder="t('network.portal.template.ruijie_service_hint')"
      />
    </n-form-item-gi>
    <n-form-item-gi :label="t('network.portal.template.ruijie_password_mode')">
      <n-select v-model:value="passwordMode" :options="passwordOptions" />
    </n-form-item-gi>
    <n-form-item-gi :label="t('network.portal.template.server_ip')">
      <n-input
        v-model:value="serverIp"
        :placeholder="t('network.portal.template.server_ip_hint')"
      />
    </n-form-item-gi>
  </n-grid>
</template>
