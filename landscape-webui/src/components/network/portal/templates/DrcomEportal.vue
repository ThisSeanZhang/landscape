<script lang="ts">
import type { PortalProfileConfig } from "@landscape-router/types/api/schemas";
import type { PortalTemplateMeta } from "../template";

export interface DrcomFormState {
  loginUrl: string;
  probeMode: "chkstatus" | "generate_204";
  chkstatusUrl: string;
  probeUrl: string;
  accountPrefix: string;
  isp: string;
  macMode: "zeros" | "wan_plain" | "none";
  resultType: "string" | "number";
  enableLogout: boolean;
  callback: string;
  loginMethod: string;
  jsVersion: string;
  queryV?: "${random:4}" | "${timestamp}";
  wlanAcIp: string;
  wlanAcName: string;
}

const DEFAULT_FORM: DrcomFormState = {
  loginUrl: "http://portal.example.com:801/eportal/",
  probeMode: "chkstatus",
  chkstatusUrl: "http://portal.example.com/drcom/chkstatus",
  probeUrl: "http://connectivity.example.com/generate_204",
  accountPrefix: ",0,",
  isp: "cmcc",
  macMode: "zeros",
  resultType: "string",
  enableLogout: true,
  callback: "dr1004",
  loginMethod: "1",
  jsVersion: "3.3.3",
  wlanAcIp: "",
  wlanAcName: "",
};

export function buildDrcomConfig(
  form: DrcomFormState,
): Extract<PortalProfileConfig, { t: "http" }> {
  const url = form.loginUrl.trim();
  const v = form.queryV ?? "${random:4}";
  const trimmedIsp = form.isp.trim();
  const hasIsp = trimmedIsp.length > 0;
  const params: Record<string, string> = hasIsp ? { isp: trimmedIsp } : {};
  const userAccount = `${form.accountPrefix}\${username}${hasIsp ? "@${param.isp}" : ""}`;
  const macVal =
    form.macMode === "zeros"
      ? "000000000000"
      : form.macMode === "wan_plain"
        ? "${wan.mac_plain}"
        : undefined;

  const loginQuery: Record<string, string> = {
    c: "Portal",
    a: "login",
    callback: form.callback.trim() || "dr1004",
    login_method: form.loginMethod.trim() || "1",
    user_account: userAccount,
    user_password: "${password}",
    wlan_user_ip: "${wan.ipv4}",
    wlan_user_ipv6: "",
    wlan_ac_ip: form.wlanAcIp,
    wlan_ac_name: form.wlanAcName,
    jsVersion: form.jsVersion.trim() || "3.3.3",
    v,
  };
  if (macVal !== undefined) loginQuery.wlan_user_mac = macVal;

  const logoutQuery: Record<string, string> = {
    c: "Portal",
    a: "logout",
    callback: "dr1005",
    login_method: form.loginMethod.trim() || "1",
    user_account: "drcom",
    user_password: "123",
    ac_logout: "1",
    register_mode: "1",
    wlan_user_ip: "${wan.ipv4}",
    wlan_user_ipv6: "",
    wlan_vlan_id: "1",
    wlan_ac_ip: form.wlanAcIp,
    wlan_ac_name: form.wlanAcName,
    jsVersion: form.jsVersion.trim() || "3.3.3",
    v,
  };
  if (macVal !== undefined) logoutQuery.wlan_user_mac = macVal;

  const probe =
    form.probeMode === "chkstatus"
      ? {
          request: {
            method: "GET" as const,
            url: form.chkstatusUrl.trim(),
            query: { callback: "dr1002", v },
          },
          online: { t: "json_eq" as const, path: "/result", value: 1 },
          login_required: { t: "json_eq" as const, path: "/result", value: 0 },
        }
      : {
          request: { method: "GET" as const, url: form.probeUrl.trim() },
          online: { t: "status" as const, code: 204 },
          login_required: { t: "status" as const, code: 302 },
        };

  return {
    t: "http",
    params,
    probe,
    login: [
      {
        name: "login",
        request: { method: "GET", url, query: loginQuery },
        expect: {
          t: "json_eq",
          path: "/result",
          value: form.resultType === "number" ? 1 : "1",
        },
        rejected: { t: "json_eq", path: "/ret_code", value: 1 },
      },
    ],
    logout: form.enableLogout
      ? {
          name: "logout",
          request: { method: "GET", url, query: logoutQuery },
        }
      : null,
  };
}

export function extractDrcomForm(
  cfg: PortalProfileConfig,
): DrcomFormState | null {
  if (
    !cfg ||
    cfg.t !== "http" ||
    !Array.isArray(cfg.login) ||
    cfg.login.length !== 1
  ) {
    return null;
  }
  const step = cfg.login[0];
  if (!step?.request || !cfg.probe?.request) return null;
  const q = step.request.query ?? {};
  // Preserve the previous default when editing an existing profile.
  if (q.v !== "${random:4}" && q.v !== "${timestamp}") return null;
  const ua = q.user_account ?? "";
  const idx = ua.indexOf("${username}");
  if (idx === -1) return null;

  const accountPrefix = ua.slice(0, idx);
  const suffix = ua.slice(idx + "${username}".length);
  let isp = "";
  if (suffix === "@${param.isp}") {
    isp = cfg.params?.isp ?? "";
  } else if (suffix !== "") {
    return null;
  }

  let macMode: DrcomFormState["macMode"];
  if (q.wlan_user_mac === "000000000000") macMode = "zeros";
  else if (q.wlan_user_mac === "${wan.mac_plain}") macMode = "wan_plain";
  else if (q.wlan_user_mac === undefined) macMode = "none";
  else return null;

  const isChk =
    cfg.probe.online?.t === "json_eq" &&
    cfg.probe.online.path === "/result" &&
    cfg.probe.login_required?.t === "json_eq" &&
    cfg.probe.login_required.path === "/result";
  const expectVal =
    step.expect?.t === "json_eq" && step.expect.path === "/result"
      ? step.expect.value
      : undefined;
  if (expectVal !== "1" && expectVal !== 1) return null;

  return {
    loginUrl: step.request.url ?? "",
    probeMode: isChk ? "chkstatus" : "generate_204",
    chkstatusUrl: isChk ? cfg.probe.request.url : DEFAULT_FORM.chkstatusUrl,
    probeUrl: isChk ? DEFAULT_FORM.probeUrl : cfg.probe.request.url,
    accountPrefix,
    isp,
    macMode,
    resultType: expectVal === 1 ? "number" : "string",
    enableLogout: cfg.logout != null,
    callback: q.callback ?? "",
    loginMethod: q.login_method ?? "",
    jsVersion: q.jsVersion ?? "",
    queryV: q.v,
    wlanAcIp: q.wlan_ac_ip ?? "",
    wlanAcName: q.wlan_ac_name ?? "",
  };
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = Object.create(null);
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const v = (value as Record<string, unknown>)[key];
      if (v === undefined) continue;
      // Treat omitted / empty default maps and explicit null/none defaults equivalently.
      if (
        (key === "headers" ||
          key === "query" ||
          key === "extract" ||
          key === "params") &&
        v &&
        typeof v === "object" &&
        !Array.isArray(v) &&
        Object.keys(v as Record<string, unknown>).length === 0
      ) {
        continue;
      }
      if (
        key === "body" &&
        v &&
        typeof v === "object" &&
        (v as Record<string, unknown>).t === "none"
      ) {
        continue;
      }
      if (
        (key === "keepalive" ||
          key === "logout" ||
          key === "expect" ||
          key === "rejected") &&
        v === null
      ) {
        continue;
      }
      out[key] = canonicalize(v);
    }
    return out;
  }
  return value;
}

export function sameDrcomConfig(
  a: PortalProfileConfig,
  b: PortalProfileConfig,
) {
  return JSON.stringify(canonicalize(a)) === JSON.stringify(canonicalize(b));
}

export function createDrcomDefault(overrides: Partial<DrcomFormState> = {}) {
  return buildDrcomConfig({ ...DEFAULT_FORM, ...overrides });
}

export const meta: PortalTemplateMeta = {
  id: "drcom-eportal",
  name: "Dr.COM ePortal",
  description:
    "Dr.COM ePortal (:801/:802) with chkstatus JSONP probe, optional ISP suffix, and logout",
  createDefault: createDrcomDefault,
  matches: (cfg) => {
    const form = extractDrcomForm(cfg);
    return form !== null && sameDrcomConfig(cfg, buildDrcomConfig(form));
  },
};
</script>

<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { useI18n } from "vue-i18n";

const { t } = useI18n();
const config = defineModel<PortalProfileConfig>("config", { required: true });

const initial = extractDrcomForm(config.value) ?? DEFAULT_FORM;
const loginUrl = ref(initial.loginUrl);
const probeMode = ref<"chkstatus" | "generate_204">(initial.probeMode);
const chkstatusUrl = ref(initial.chkstatusUrl);
const probeUrl = ref(initial.probeUrl);
const accountPrefix = ref(initial.accountPrefix);
const isp = ref(initial.isp);
const macMode = ref<"zeros" | "wan_plain" | "none">(initial.macMode);
const resultType = ref<"string" | "number">(initial.resultType);
const enableLogout = ref(initial.enableLogout);
const callback = ref(initial.callback);
const loginMethod = ref(initial.loginMethod);
const jsVersion = ref(initial.jsVersion);
const wlanAcIp = ref(initial.wlanAcIp);
const wlanAcName = ref(initial.wlanAcName);

const probeOptions = computed(() => [
  {
    label: t("network.portal.template.drcom_probe_chkstatus"),
    value: "chkstatus",
  },
  {
    label: t("network.portal.template.drcom_probe_204"),
    value: "generate_204",
  },
]);

const macOptions = computed(() => [
  { label: t("network.portal.template.drcom_mac_zeros"), value: "zeros" },
  {
    label: t("network.portal.template.drcom_mac_wan_plain", {
      variable: "${wan.mac_plain}",
    }),
    value: "wan_plain",
  },
  { label: t("network.portal.template.drcom_mac_none"), value: "none" },
]);

const resultOptions = [
  { label: '"1" (String)', value: "string" },
  { label: "1 (Number)", value: "number" },
];

function emitConfig() {
  config.value = buildDrcomConfig({
    loginUrl: loginUrl.value,
    probeMode: probeMode.value,
    chkstatusUrl: chkstatusUrl.value,
    probeUrl: probeUrl.value,
    accountPrefix: accountPrefix.value,
    isp: isp.value,
    macMode: macMode.value,
    resultType: resultType.value,
    enableLogout: enableLogout.value,
    callback: callback.value,
    loginMethod: loginMethod.value,
    jsVersion: jsVersion.value,
    queryV: initial.queryV,
    wlanAcIp: wlanAcIp.value,
    wlanAcName: wlanAcName.value,
  });
}

watch(
  [
    loginUrl,
    probeMode,
    chkstatusUrl,
    probeUrl,
    accountPrefix,
    isp,
    macMode,
    resultType,
    enableLogout,
    callback,
    loginMethod,
    jsVersion,
    wlanAcIp,
    wlanAcName,
  ],
  emitConfig,
);
</script>

<template>
  <n-grid cols="1 480:2" :x-gap="12">
    <n-form-item-gi
      :label="t('network.portal.template.drcom_login_url')"
      required
    >
      <n-input
        v-model:value="loginUrl"
        placeholder="http://portal.example.com:801/eportal/"
      />
    </n-form-item-gi>
    <n-form-item-gi :label="t('network.portal.template.drcom_probe_mode')">
      <n-select v-model:value="probeMode" :options="probeOptions" />
    </n-form-item-gi>
    <n-form-item-gi
      v-if="probeMode === 'chkstatus'"
      :label="t('network.portal.template.drcom_chkstatus_url')"
      required
    >
      <n-input
        v-model:value="chkstatusUrl"
        placeholder="http://portal.example.com/drcom/chkstatus"
      />
    </n-form-item-gi>
    <n-form-item-gi
      v-else
      :label="t('network.portal.template.probe_url')"
      required
    >
      <n-input
        v-model:value="probeUrl"
        placeholder="http://connectivity.example.com/generate_204"
      />
    </n-form-item-gi>
    <n-form-item-gi :label="t('network.portal.template.drcom_isp')">
      <n-input
        v-model:value="isp"
        :placeholder="t('network.portal.template.drcom_isp_hint')"
      />
    </n-form-item-gi>
    <n-form-item-gi :label="t('network.portal.template.drcom_account_prefix')">
      <n-input v-model:value="accountPrefix" placeholder=",0," />
    </n-form-item-gi>
    <n-form-item-gi :label="t('network.portal.template.drcom_mac_mode')">
      <n-select v-model:value="macMode" :options="macOptions" />
    </n-form-item-gi>
    <n-form-item-gi :label="t('network.portal.template.drcom_result_type')">
      <n-select v-model:value="resultType" :options="resultOptions" />
    </n-form-item-gi>
    <n-form-item-gi :label="t('network.portal.template.drcom_enable_logout')">
      <n-switch v-model:value="enableLogout" />
    </n-form-item-gi>
  </n-grid>

  <n-collapse style="margin-bottom: 12px">
    <n-collapse-item :title="t('network.portal.template.advanced')">
      <n-grid cols="1 480:3" :x-gap="12">
        <n-form-item-gi label="callback">
          <n-input v-model:value="callback" />
        </n-form-item-gi>
        <n-form-item-gi label="login_method">
          <n-input v-model:value="loginMethod" />
        </n-form-item-gi>
        <n-form-item-gi label="jsVersion">
          <n-input v-model:value="jsVersion" />
        </n-form-item-gi>
        <n-form-item-gi label="wlan_ac_ip">
          <n-input v-model:value="wlanAcIp" />
        </n-form-item-gi>
        <n-form-item-gi label="wlan_ac_name">
          <n-input v-model:value="wlanAcName" />
        </n-form-item-gi>
      </n-grid>
    </n-collapse-item>
  </n-collapse>
</template>
