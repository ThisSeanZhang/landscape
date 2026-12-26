<script lang="ts">
import type { PortalProfileConfig } from "@landscape-router/types/api/schemas";
import type { PortalTemplateMeta } from "../template";

export function createSrun4000Default(): Extract<
  PortalProfileConfig,
  { t: "srun4000" }
> {
  return {
    t: "srun4000",
    url: "https://portal.example.com",
    ac_id: "1",
    server_ip: null,
    probe: null,
  };
}

export const meta: PortalTemplateMeta = {
  id: "srun4000",
  name: "SRun 4000",
  description:
    "SRun 4000 protocol with get_challenge, xencode, HMAC-MD5, SHA1, and optional server IP override",
  createDefault: createSrun4000Default,
  matches: (cfg) => cfg.t === "srun4000",
};
</script>

<script setup lang="ts">
import { ref, watch } from "vue";
import { useI18n } from "vue-i18n";

const { t } = useI18n();
const config = defineModel<PortalProfileConfig>("config", { required: true });

const url = ref("https://portal.example.com");
const acId = ref("1");
const serverIp = ref("");
const n = ref("200");
const encType = ref("1");
const os = ref("Linux");
const deviceName = ref("Linux");
const doubleStack = ref("0");

if (config.value.t === "srun4000") {
  url.value = config.value.url;
  acId.value = config.value.ac_id;
  serverIp.value = config.value.server_ip ?? "";
  n.value = config.value.n ?? "200";
  encType.value = config.value.enc_type ?? "1";
  os.value = config.value.os ?? "Linux";
  deviceName.value = config.value.device_name ?? "Linux";
  doubleStack.value = config.value.double_stack ?? "0";
}

watch([url, acId, serverIp, n, encType, os, deviceName, doubleStack], () => {
  const existingProbe =
    config.value.t === "srun4000" ? (config.value.probe ?? null) : null;
  config.value = {
    t: "srun4000",
    url: url.value.trim(),
    ac_id: acId.value.trim(),
    server_ip: serverIp.value.trim() || null,
    probe: existingProbe,
    n: n.value.trim() || "200",
    enc_type: encType.value.trim() || "1",
    os: os.value.trim() || "Linux",
    device_name: deviceName.value.trim() || "Linux",
    double_stack: doubleStack.value.trim() || "0",
  };
});
</script>

<template>
  <n-grid cols="1 480:2" :x-gap="12">
    <n-form-item-gi :label="t('network.portal.template.srun_url')" required>
      <n-input v-model:value="url" placeholder="https://portal.example.com" />
    </n-form-item-gi>
    <n-form-item-gi label="ac_id" required>
      <n-input v-model:value="acId" placeholder="1" />
    </n-form-item-gi>
    <n-form-item-gi :label="t('network.portal.template.server_ip')">
      <n-input
        v-model:value="serverIp"
        :placeholder="t('network.portal.template.server_ip_hint')"
      />
    </n-form-item-gi>
  </n-grid>

  <n-collapse style="margin-bottom: 12px">
    <n-collapse-item :title="t('network.portal.template.advanced')">
      <n-grid cols="1 480:3" :x-gap="12">
        <n-form-item-gi label="n">
          <n-input v-model:value="n" />
        </n-form-item-gi>
        <n-form-item-gi label="type">
          <n-input v-model:value="encType" />
        </n-form-item-gi>
        <n-form-item-gi label="double_stack">
          <n-input v-model:value="doubleStack" />
        </n-form-item-gi>
        <n-form-item-gi label="os">
          <n-input v-model:value="os" />
        </n-form-item-gi>
        <n-form-item-gi label="name">
          <n-input v-model:value="deviceName" />
        </n-form-item-gi>
      </n-grid>
    </n-collapse-item>
  </n-collapse>
</template>
