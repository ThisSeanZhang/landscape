<script lang="ts">
import type { PortalTemplateMeta } from "../template";
import {
  createDrcomDefault,
  extractDrcomForm,
  sameDrcomConfig,
  type DrcomFormState,
} from "./DrcomEportal.vue";

const DEFAULT_ISP = "cmcc";

function buildConfig(isp: string, queryV?: DrcomFormState["queryV"]) {
  const config = createDrcomDefault({
    loginUrl: "http://172.16.5.1:801/eportal/",
    chkstatusUrl: "http://172.16.5.1/drcom/chkstatus",
    isp,
    queryV,
    enableLogout: false,
  });
  // Keep this preset distinct from the generic Dr.COM editor after saving.
  config.login[0].name = "ncjti_login";
  return config;
}

export const meta: PortalTemplateMeta = {
  id: "ncjti-student",
  name: "南昌交通学院（NCJTI-Student）",
  description: "Dr.COM ePortal · 172.16.5.1",
  editor: "wan",
  createDefault: () => buildConfig(DEFAULT_ISP),
  matches: (config) => {
    const form = extractDrcomForm(config);
    return (
      !!form?.isp && sameDrcomConfig(config, buildConfig(form.isp, form.queryV))
    );
  },
};
</script>

<script setup lang="ts">
import { computed } from "vue";
import { useI18n } from "vue-i18n";

const { t } = useI18n();
const props = defineProps<{ defaults: Record<string, string> }>();
const params = defineModel<Record<string, string>>("params", {
  required: true,
});
const isp = computed({
  get: () => params.value.isp ?? props.defaults.isp ?? DEFAULT_ISP,
  set: (value: string) => {
    params.value = { ...params.value, isp: value };
  },
});

const options = computed(() => [
  { label: t("network.portal.template.china_mobile"), value: "cmcc" },
  { label: t("network.portal.template.china_unicom"), value: "unicom" },
  { label: t("network.portal.template.china_telecom"), value: "telecom" },
]);

function createSuffix(label: string) {
  const value = label.trim().replace(/^@/, "");
  return { label, value, disabled: !value || /[@\s]/.test(value) };
}
</script>

<template>
  <n-form-item :label="t('network.portal.template.isp_suffix')" required>
    <n-flex vertical style="width: 100%" :size="6">
      <n-select
        v-model:value="isp"
        :options="options"
        filterable
        tag
        :on-create="createSuffix"
      />
      <n-text depth="3">{{ t("network.portal.template.ncjti_hint") }}</n-text>
    </n-flex>
  </n-form-item>
</template>
