<script setup lang="ts">
import {
  create_container_registry,
  update_container_registry,
} from "@/api/container/native";
import { getFlowRules } from "@landscape-router/types/api/flow-rules/flow-rules";
import type {
  ApiFlowConfig,
  ContainerRegistry,
  ContainerRegistryKind,
  ContainerRegistryRoute,
} from "@landscape-router/types/api/schemas";
import { useMessage } from "naive-ui";
import { computed, ref, watch } from "vue";
import { useI18n } from "vue-i18n";

const props = defineProps<{
  registry?: ContainerRegistry | null;
}>();

const emit = defineEmits<{
  (e: "saved"): void;
}>();

const show = defineModel<boolean>("show", { required: true });

const { t } = useI18n();
const message = useMessage();

const saving = ref(false);
const loadingFlows = ref(false);
const flowRules = ref<ApiFlowConfig[]>([]);

const id = ref<string | undefined>(undefined);
const name = ref("");
const kind = ref<ContainerRegistryKind>("mirror");
const endpoint = ref("");
const upstreamHost = ref("docker.io");
const enable = ref(true);
const priority = ref<number>(100);
const acceptInvalidCerts = ref(false);
const routeMode = ref<"direct" | "flow" | "proxy">("direct");
const routeFlowId = ref<number | null>(1);
const routeProxyUrl = ref("");
const authUsername = ref("");
const authPassword = ref("");
const hasSavedPassword = ref(false);
const clearPassword = ref(false);
const remark = ref("");
const updateAt = ref<number | undefined>(undefined);

const isEdit = computed(() => Boolean(props.registry?.id));

const commonUpstreams = [
  { label: "docker.io", value: "docker.io" },
  { label: "ghcr.io", value: "ghcr.io" },
  { label: "gcr.io", value: "gcr.io" },
  { label: "quay.io", value: "quay.io" },
  { label: "registry.k8s.io", value: "registry.k8s.io" },
];

const flowOptions = computed(() => {
  const opts = flowRules.value
    .filter((r) => r.flow_id >= 1 && r.flow_id <= 255)
    .sort((a, b) => a.flow_id - b.flow_id)
    .map((r) => ({
      value: r.flow_id,
      label: r.remark ? `${r.flow_id} - ${r.remark}` : `Flow ${r.flow_id}`,
    }));
  if (
    routeFlowId.value !== null &&
    routeFlowId.value >= 1 &&
    routeFlowId.value <= 255 &&
    !opts.some((o) => o.value === routeFlowId.value)
  ) {
    opts.unshift({
      value: routeFlowId.value,
      label: `Flow ${routeFlowId.value}`,
    });
  }
  return opts;
});

async function loadFlows() {
  loadingFlows.value = true;
  try {
    flowRules.value = await getFlowRules();
  } catch {
    flowRules.value = [];
  } finally {
    loadingFlows.value = false;
  }
}

watch(
  [show, () => props.registry],
  ([visible, reg]) => {
    if (!visible) return;
    void loadFlows();
    if (reg) {
      id.value = reg.id;
      name.value = reg.name;
      kind.value = reg.kind ?? "mirror";
      endpoint.value = reg.endpoint;
      upstreamHost.value = reg.upstream_host ?? "docker.io";
      enable.value = reg.enable ?? true;
      priority.value = reg.priority ?? 100;
      acceptInvalidCerts.value = Boolean(reg.accept_invalid_certs);
      const r = reg.route ?? { mode: "direct" as const };
      routeMode.value = r.mode;
      if (r.mode === "flow") {
        routeFlowId.value = r.flow_id;
        routeProxyUrl.value = "";
      } else if (r.mode === "proxy") {
        routeFlowId.value = 1;
        routeProxyUrl.value = r.url;
      } else {
        routeFlowId.value = 1;
        routeProxyUrl.value = "";
      }
      authUsername.value = reg.auth_username ?? "";
      authPassword.value = "";
      hasSavedPassword.value = Boolean(reg.has_password);
      clearPassword.value = false;
      remark.value = reg.remark ?? "";
      updateAt.value = reg.update_at;
    } else {
      id.value = undefined;
      name.value = "";
      kind.value = "mirror";
      endpoint.value = "";
      upstreamHost.value = "docker.io";
      enable.value = true;
      priority.value = 100;
      acceptInvalidCerts.value = false;
      routeMode.value = "direct";
      routeFlowId.value = 1;
      routeProxyUrl.value = "";
      authUsername.value = "";
      authPassword.value = "";
      hasSavedPassword.value = false;
      clearPassword.value = false;
      remark.value = "";
      updateAt.value = undefined;
    }
  },
  { immediate: true },
);

async function handleSave() {
  const trimmedName = name.value.trim();
  const trimmedEndpoint = endpoint.value.trim();
  const trimmedUpstream = upstreamHost.value.trim();

  if (!trimmedName) {
    message.warning(t("container.registry.validation_name_required"));
    return;
  }
  if (!trimmedEndpoint) {
    message.warning(t("container.registry.validation_endpoint_required"));
    return;
  }
  if (kind.value === "mirror" && !trimmedUpstream) {
    message.warning(t("container.registry.validation_upstream_required"));
    return;
  }

  let route: ContainerRegistryRoute;
  if (routeMode.value === "flow") {
    const fid = routeFlowId.value;
    if (fid === null || !Number.isInteger(fid) || fid < 1 || fid > 255) {
      message.warning(t("container.registry.validation_flow_required"));
      return;
    }
    route = { mode: "flow", flow_id: fid };
  } else if (routeMode.value === "proxy") {
    const url = routeProxyUrl.value.trim();
    if (
      !url ||
      !(
        url.startsWith("http://") ||
        url.startsWith("https://") ||
        url.startsWith("socks5://") ||
        url.startsWith("socks5h://")
      )
    ) {
      message.warning(t("container.registry.validation_proxy_required"));
      return;
    }
    route = { mode: "proxy", url };
  } else {
    route = { mode: "direct" };
  }

  saving.value = true;
  try {
    const username = authUsername.value.trim();
    const payload: ContainerRegistry = {
      id: id.value,
      name: trimmedName,
      kind: kind.value,
      endpoint: trimmedEndpoint,
      ...(kind.value === "mirror" ? { upstream_host: trimmedUpstream } : {}),
      enable: enable.value,
      priority: priority.value,
      accept_invalid_certs: acceptInvalidCerts.value,
      route,
      ...(username ? { auth_username: username } : {}),
      ...(authPassword.value ? { auth_password: authPassword.value } : {}),
      ...(clearPassword.value ? { clear_password: true } : {}),
      remark: remark.value.trim(),
      update_at: updateAt.value,
    };
    if (props.registry?.id) {
      await update_container_registry(props.registry.id, payload);
    } else {
      await create_container_registry(payload);
    }
    message.success(t("container.registry.save_success"));
    show.value = false;
    emit("saved");
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <n-modal
    v-model:show="show"
    preset="card"
    style="width: 600px; max-width: 95vw"
    :title="
      isEdit
        ? t('container.actions.edit_registry')
        : t('container.actions.create_registry')
    "
    :bordered="false"
  >
    <n-form label-placement="top" size="small">
      <n-grid :cols="2" :x-gap="12">
        <n-form-item-gi :label="t('container.registry.name')" required>
          <n-input
            v-model:value="name"
            :placeholder="t('container.registry.name_placeholder')"
          />
        </n-form-item-gi>
        <n-form-item-gi :label="t('container.registry.kind')" required>
          <n-radio-group v-model:value="kind" name="registry-kind">
            <n-radio-button value="mirror">
              {{ t("container.registry.kind_mirror") }}
            </n-radio-button>
            <n-radio-button value="registry">
              {{ t("container.registry.kind_registry") }}
            </n-radio-button>
          </n-radio-group>
        </n-form-item-gi>
      </n-grid>

      <n-text
        depth="3"
        style="font-size: 12px; display: block; margin: -8px 0 12px"
      >
        {{
          kind === "mirror"
            ? t("container.registry.kind_mirror_hint")
            : t("container.registry.kind_registry_hint")
        }}
      </n-text>

      <n-form-item :label="t('container.registry.endpoint')" required>
        <n-flex vertical style="width: 100%" :size="4">
          <n-input
            v-model:value="endpoint"
            :placeholder="t('container.registry.endpoint_placeholder')"
          />
          <n-text depth="3" style="font-size: 12px">
            {{ t("container.registry.endpoint_hint") }}
          </n-text>
        </n-flex>
      </n-form-item>

      <n-form-item
        v-if="kind === 'mirror'"
        :label="t('container.registry.upstream_host')"
        required
      >
        <n-select
          v-model:value="upstreamHost"
          filterable
          tag
          :options="commonUpstreams"
          :placeholder="t('container.registry.upstream_host_placeholder')"
        />
      </n-form-item>

      <n-grid :cols="3" :x-gap="12">
        <n-form-item-gi :label="t('container.registry.priority')">
          <n-input-number
            v-model:value="priority"
            :min="0"
            :max="9999"
            style="width: 100%"
          />
        </n-form-item-gi>
        <n-form-item-gi :label="t('container.registry.enable')">
          <n-switch v-model:value="enable" />
        </n-form-item-gi>
        <n-form-item-gi :label="t('container.registry.accept_invalid_certs')">
          <n-switch v-model:value="acceptInvalidCerts" />
        </n-form-item-gi>
      </n-grid>

      <n-form-item :label="t('container.registry.route')">
        <n-flex vertical style="width: 100%" :size="8">
          <n-radio-group v-model:value="routeMode" name="registry-route">
            <n-radio-button value="direct">
              {{ t("container.registry.route_direct") }}
            </n-radio-button>
            <n-radio-button value="flow">
              {{ t("container.registry.route_flow") }}
            </n-radio-button>
            <n-radio-button value="proxy">
              {{ t("container.registry.route_proxy") }}
            </n-radio-button>
          </n-radio-group>

          <template v-if="routeMode === 'flow'">
            <n-flex :size="8" align="center" :wrap="false">
              <n-select
                v-if="flowOptions.length > 0"
                v-model:value="routeFlowId"
                :options="flowOptions"
                :loading="loadingFlows"
                filterable
                :placeholder="t('container.registry.route_flow_placeholder')"
                style="flex: 1"
              />
              <n-input-number
                v-model:value="routeFlowId"
                :min="1"
                :max="255"
                :style="{ width: flowOptions.length > 0 ? '110px' : '100%' }"
              />
            </n-flex>
            <n-text depth="3" style="font-size: 12px">
              {{
                flowOptions.length > 0
                  ? t("container.registry.route_flow_hint")
                  : t("container.registry.route_flow_empty")
              }}
            </n-text>
          </template>

          <template v-else-if="routeMode === 'proxy'">
            <n-input
              v-model:value="routeProxyUrl"
              :placeholder="t('container.registry.route_proxy_placeholder')"
            />
          </template>
        </n-flex>
      </n-form-item>

      <n-collapse style="margin-bottom: 12px">
        <n-collapse-item
          :title="t('container.registry.auth_section')"
          name="auth"
        >
          <n-flex vertical :size="8">
            <n-form-item
              :label="t('container.registry.username')"
              :show-feedback="false"
            >
              <n-input v-model:value="authUsername" autocomplete="off" />
            </n-form-item>
            <n-form-item
              :label="t('container.registry.password')"
              :show-feedback="false"
            >
              <n-input
                v-model:value="authPassword"
                type="password"
                show-password-on="click"
                autocomplete="new-password"
                :disabled="clearPassword"
                :placeholder="
                  hasSavedPassword
                    ? t('container.registry.password_saved_placeholder')
                    : ''
                "
              />
            </n-form-item>
            <n-checkbox
              v-if="isEdit && hasSavedPassword"
              v-model:checked="clearPassword"
            >
              {{ t("container.registry.clear_password") }}
            </n-checkbox>
          </n-flex>
        </n-collapse-item>
      </n-collapse>

      <n-form-item :label="t('container.registry.remark')">
        <n-input
          v-model:value="remark"
          :placeholder="t('container.registry.remark_placeholder')"
        />
      </n-form-item>
    </n-form>

    <template #footer>
      <n-flex justify="end">
        <n-button :disabled="saving" @click="show = false">
          {{ t("common.cancel") }}
        </n-button>
        <n-button type="primary" :loading="saving" @click="handleSave">
          {{ t("common.save") }}
        </n-button>
      </n-flex>
    </template>
  </n-modal>
</template>
