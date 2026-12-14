<script setup lang="ts">
import { upsert_container } from "@/api/container";
import type {
  Container,
  ContainerImageSummary,
  ContainerNetwork,
  ContainerNetworkMode,
  MountSpec,
  RestartPolicy,
} from "@landscape-router/types/api/schemas";
import { Add, TrashCan } from "@vicons/carbon";
import { useMessage } from "naive-ui";
import { computed, ref, watch } from "vue";
import { useI18n } from "vue-i18n";

const MIB = 1024 * 1024;

interface EnvRow {
  key: string;
  value: string;
}

interface MountRow {
  source: string;
  target: string;
  readonly: boolean;
}

const props = defineProps<{
  container?: Container | null;
  networks: ContainerNetwork[];
  images: ContainerImageSummary[];
}>();

const emit = defineEmits<{
  (e: "saved"): void;
}>();

const show = defineModel<boolean>("show", { required: true });

const { t } = useI18n();
const message = useMessage();

const saving = ref(false);

// Container envelope fields
const id = ref<string | undefined>(undefined);
const enable = ref(true);
const remark = ref("");
const updateAt = ref<number | undefined>(undefined);
const networkMode = ref<ContainerNetworkMode>("none");
const networkId = ref<string | null>(null);
const ipv4 = ref("");
const hostIpv4 = ref("");
const mac = ref("");

// ContainerConfig fields
const name = ref("");
const image = ref("");
const restart = ref<RestartPolicy>("no");
const entrypointText = ref("");
const argsText = ref("");
const envRows = ref<EnvRow[]>([]);
const mountRows = ref<MountRow[]>([]);

// Resources
const memoryLimitMb = ref<number | null>(null);
const memorySwapMb = ref<number | null>(null);
const cpuQuotaMillicores = ref<number | null>(null);
const pidsLimit = ref<number | null>(512);
const logMaxMb = ref<number | null>(null);

// Security
const noNewPrivileges = ref(true);
const readonlyRootfs = ref(false);
const runAsRoot = ref(false);
const runAs = ref("");
const capAdd = ref<string[]>([]);
const capDrop = ref<string[]>([]);

const isEdit = computed(() => Boolean(props.container?.id));

const restartOptions = computed(() => [
  { label: t("container.restart_policy.no"), value: "no" as RestartPolicy },
  {
    label: t("container.restart_policy.on_failure"),
    value: "on_failure" as RestartPolicy,
  },
  {
    label: t("container.restart_policy.always"),
    value: "always" as RestartPolicy,
  },
]);

const networkModeOptions = computed(() => [
  {
    label: t("container.network_mode.none"),
    value: "none" as ContainerNetworkMode,
  },
  {
    label: t("container.network_mode.veth"),
    value: "veth" as ContainerNetworkMode,
  },
  {
    label: t("container.network_mode.bridge"),
    value: "bridge" as ContainerNetworkMode,
  },
]);

const bridgeNetworkOptions = computed(() =>
  props.networks
    .filter((n) => Boolean(n.id))
    .map((n) => ({
      label: `${n.name} (${n.bridge_name} · ${n.gateway}/${n.prefix})${n.enable === false ? " [disabled]" : ""}`,
      value: n.id as string,
    })),
);

const imageAutoCompleteOptions = computed(() => {
  const query = image.value.trim().toLowerCase();
  const refs: string[] = [];
  for (const img of props.images) {
    for (const r of img.references ?? []) {
      if (!query || r.toLowerCase().includes(query)) {
        refs.push(r);
      }
    }
  }
  return Array.from(new Set(refs)).map((r) => ({ label: r, value: r }));
});

function resetForm(c?: Container | null) {
  if (c) {
    id.value = c.id;
    enable.value = c.enable ?? true;
    remark.value = c.remark ?? "";
    updateAt.value = c.update_at;
    networkMode.value = c.network_mode ?? "none";
    networkId.value = c.network_id ?? null;
    ipv4.value = c.ipv4 ?? "";
    hostIpv4.value = c.host_ipv4 ?? "";
    mac.value = c.mac ?? "";

    const cfg = c.config;
    name.value = cfg.name ?? "";
    image.value = cfg.image ?? "";
    restart.value = cfg.restart ?? "no";
    entrypointText.value = cfg.entrypoint ? cfg.entrypoint.join("\n") : "";
    argsText.value = cfg.args ? cfg.args.join("\n") : "";

    envRows.value = Object.entries(cfg.env ?? {}).map(([key, value]) => ({
      key,
      value,
    }));
    mountRows.value = (cfg.mounts ?? []).map((m) => ({
      source: m.source,
      target: m.target,
      readonly: Boolean(m.readonly),
    }));

    const res = cfg.resources;
    memoryLimitMb.value =
      res?.memory_limit_bytes != null
        ? Math.round(res.memory_limit_bytes / MIB)
        : null;
    memorySwapMb.value =
      res?.memory_swap_bytes != null
        ? Math.round(res.memory_swap_bytes / MIB)
        : null;
    cpuQuotaMillicores.value = res?.cpu_quota_millicores ?? null;
    pidsLimit.value = res?.pids_limit ?? 512;
    logMaxMb.value =
      cfg.log_max_bytes != null
        ? cfg.log_max_bytes === 0
          ? 0
          : Math.max(1, Math.round(cfg.log_max_bytes / MIB))
        : null;

    const sec = cfg.security;
    noNewPrivileges.value = sec?.no_new_privileges ?? true;
    readonlyRootfs.value = sec?.readonly_rootfs ?? false;
    runAsRoot.value = sec?.run_as_root ?? false;
    runAs.value = sec?.run_as ?? "";
    capAdd.value = [...(sec?.cap_add ?? [])];
    capDrop.value = [...(sec?.cap_drop ?? [])];
  } else {
    id.value = undefined;
    enable.value = true;
    remark.value = "";
    updateAt.value = undefined;
    networkMode.value = "none";
    networkId.value = null;
    ipv4.value = "";
    hostIpv4.value = "";
    mac.value = "";

    name.value = "";
    image.value = "";
    restart.value = "no";
    entrypointText.value = "";
    argsText.value = "";
    envRows.value = [];
    mountRows.value = [];

    memoryLimitMb.value = null;
    memorySwapMb.value = null;
    cpuQuotaMillicores.value = null;
    pidsLimit.value = 512;
    logMaxMb.value = null;

    noNewPrivileges.value = true;
    readonlyRootfs.value = false;
    runAsRoot.value = false;
    runAs.value = "";
    capAdd.value = [];
    capDrop.value = [];
  }
}

watch(
  [show, () => props.container],
  ([visible, c]) => {
    if (visible) {
      resetForm(c);
    }
  },
  { immediate: true },
);

function addEnvRow() {
  envRows.value.push({ key: "", value: "" });
}

function removeEnvRow(idx: number) {
  envRows.value.splice(idx, 1);
}

function addMountRow() {
  mountRows.value.push({ source: "", target: "", readonly: false });
}

function removeMountRow(idx: number) {
  mountRows.value.splice(idx, 1);
}

function parseLines(text: string): string[] {
  return text
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

async function handleSave() {
  const trimmedName = name.value.trim();
  const trimmedImage = image.value.trim();

  if (!trimmedName) {
    message.warning(t("container.container.validation_name_required"));
    return;
  }
  if (!trimmedImage) {
    message.warning(t("container.container.validation_image_required"));
    return;
  }
  if (networkMode.value === "bridge" && !networkId.value) {
    message.warning(t("container.container.validation_network_required"));
    return;
  }

  const env: Record<string, string> = {};
  for (const row of envRows.value) {
    const k = row.key.trim();
    if (k) env[k] = row.value;
  }

  const mounts: MountSpec[] = mountRows.value
    .filter((m) => m.source.trim() && m.target.trim())
    .map((m) => ({
      source: m.source.trim(),
      target: m.target.trim(),
      readonly: m.readonly,
    }));

  const epLines = parseLines(entrypointText.value);
  const argLines = parseLines(argsText.value);

  const payload: Container = {
    id: id.value,
    enable: enable.value,
    remark: remark.value.trim(),
    update_at: updateAt.value,
    network_mode: networkMode.value,
    network_id: networkMode.value === "bridge" ? networkId.value : null,
    ipv4:
      networkMode.value !== "none" && ipv4.value.trim()
        ? ipv4.value.trim()
        : null,
    host_ipv4:
      networkMode.value === "veth" && hostIpv4.value.trim()
        ? hostIpv4.value.trim()
        : null,
    mac:
      networkMode.value !== "none" && mac.value.trim()
        ? mac.value.trim()
        : null,
    config: {
      name: trimmedName,
      image: trimmedImage,
      restart: restart.value,
      entrypoint: epLines.length > 0 ? epLines : null,
      args: argLines,
      env,
      mounts,
      log_max_bytes:
        logMaxMb.value !== null ? Math.round(logMaxMb.value * MIB) : undefined,
      resources: {
        memory_limit_bytes:
          memoryLimitMb.value !== null
            ? Math.round(memoryLimitMb.value * MIB)
            : undefined,
        memory_swap_bytes:
          memorySwapMb.value !== null
            ? Math.round(memorySwapMb.value * MIB)
            : undefined,
        cpu_quota_millicores:
          cpuQuotaMillicores.value !== null
            ? Math.round(cpuQuotaMillicores.value)
            : undefined,
        pids_limit:
          pidsLimit.value !== null ? Math.round(pidsLimit.value) : undefined,
      },
      security: {
        no_new_privileges: noNewPrivileges.value,
        readonly_rootfs: readonlyRootfs.value,
        run_as_root: runAsRoot.value,
        run_as: runAs.value.trim() ? runAs.value.trim() : null,
        cap_add: capAdd.value,
        cap_drop: capDrop.value,
      },
    },
  };

  saving.value = true;
  try {
    await upsert_container(payload);
    message.success(t("container.container.save_success"));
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
    style="width: 780px; max-width: 96vw"
    :title="
      isEdit
        ? t('container.actions.edit_container')
        : t('container.actions.create_container')
    "
    :bordered="false"
  >
    <n-scrollbar style="max-height: 70vh; padding-right: 12px">
      <n-form label-placement="top" size="small">
        <!-- Basic -->
        <n-divider title-placement="left">
          {{ t("container.container.basic_section") }}
        </n-divider>
        <n-grid :cols="2" :x-gap="12">
          <n-form-item-gi :label="t('container.container.name')" required>
            <n-input
              v-model:value="name"
              :placeholder="t('container.container.name_placeholder')"
            />
          </n-form-item-gi>
          <n-form-item-gi :label="t('container.container.image')" required>
            <n-auto-complete
              v-model:value="image"
              :options="imageAutoCompleteOptions"
              :placeholder="t('container.container.image_placeholder')"
              clearable
            />
          </n-form-item-gi>
        </n-grid>

        <n-grid :cols="3" :x-gap="12">
          <n-form-item-gi :label="t('container.container.restart_policy')">
            <n-select v-model:value="restart" :options="restartOptions" />
          </n-form-item-gi>
          <n-form-item-gi :label="t('container.container.enable')">
            <n-switch v-model:value="enable" />
          </n-form-item-gi>
          <n-form-item-gi :label="t('container.container.remark')">
            <n-input
              v-model:value="remark"
              :placeholder="t('container.container.remark_placeholder')"
            />
          </n-form-item-gi>
        </n-grid>

        <!-- Network -->
        <n-divider title-placement="left">
          {{ t("container.container.network_section") }}
        </n-divider>
        <n-grid :cols="2" :x-gap="12">
          <n-form-item-gi :label="t('container.container.network_mode')">
            <n-select
              v-model:value="networkMode"
              :options="networkModeOptions"
            />
          </n-form-item-gi>
          <n-form-item-gi
            v-if="networkMode === 'bridge'"
            :label="t('container.container.bridge_network')"
            required
          >
            <n-select
              v-model:value="networkId"
              :options="bridgeNetworkOptions"
              :placeholder="t('container.container.bridge_network_placeholder')"
              clearable
            />
          </n-form-item-gi>
        </n-grid>

        <n-grid v-if="networkMode !== 'none'" :cols="3" :x-gap="12">
          <n-form-item-gi :label="t('container.container.ipv4')">
            <n-input
              v-model:value="ipv4"
              :placeholder="t('container.container.ipv4_placeholder')"
            />
          </n-form-item-gi>
          <n-form-item-gi
            v-if="networkMode === 'veth'"
            :label="t('container.container.host_ipv4')"
          >
            <n-input
              v-model:value="hostIpv4"
              :placeholder="t('container.container.host_ipv4_placeholder')"
            />
          </n-form-item-gi>
          <n-form-item-gi :label="t('container.container.mac')">
            <n-input
              v-model:value="mac"
              :placeholder="t('container.container.mac_placeholder')"
            />
          </n-form-item-gi>
        </n-grid>

        <!-- Runtime -->
        <n-divider title-placement="left">
          {{ t("container.container.runtime_section") }}
        </n-divider>
        <n-grid :cols="2" :x-gap="12">
          <n-form-item-gi :label="t('container.container.entrypoint')">
            <n-input
              v-model:value="entrypointText"
              type="textarea"
              :autosize="{ minRows: 2, maxRows: 5 }"
              :placeholder="t('container.container.entrypoint_placeholder')"
            />
          </n-form-item-gi>
          <n-form-item-gi :label="t('container.container.args')">
            <n-input
              v-model:value="argsText"
              type="textarea"
              :autosize="{ minRows: 2, maxRows: 5 }"
              :placeholder="t('container.container.args_placeholder')"
            />
          </n-form-item-gi>
        </n-grid>

        <!-- Env -->
        <n-divider title-placement="left">
          {{ t("container.container.env_section") }}
        </n-divider>
        <n-flex vertical :size="8" style="margin-bottom: 12px">
          <n-flex
            v-for="(row, idx) in envRows"
            :key="idx"
            align="center"
            :wrap="false"
            :size="8"
          >
            <n-input
              v-model:value="row.key"
              size="small"
              :placeholder="t('container.container.env_key')"
            />
            <n-input
              v-model:value="row.value"
              size="small"
              :placeholder="t('container.container.env_value')"
            />
            <n-button
              size="small"
              quaternary
              type="error"
              @click="removeEnvRow(idx)"
            >
              <template #icon><n-icon :component="TrashCan" /></template>
            </n-button>
          </n-flex>
          <div>
            <n-button size="small" dashed @click="addEnvRow">
              <template #icon><n-icon :component="Add" /></template>
              {{ t("container.container.add_env") }}
            </n-button>
          </div>
        </n-flex>

        <!-- Mounts -->
        <n-divider title-placement="left">
          {{ t("container.container.mounts_section") }}
        </n-divider>
        <n-flex vertical :size="8" style="margin-bottom: 12px">
          <n-flex
            v-for="(row, idx) in mountRows"
            :key="idx"
            align="center"
            :wrap="false"
            :size="8"
          >
            <n-input
              v-model:value="row.source"
              size="small"
              :placeholder="t('container.container.mount_source')"
            />
            <n-input
              v-model:value="row.target"
              size="small"
              :placeholder="t('container.container.mount_target')"
            />
            <n-checkbox v-model:checked="row.readonly" style="flex-shrink: 0">
              {{ t("container.container.mount_readonly") }}
            </n-checkbox>
            <n-button
              size="small"
              quaternary
              type="error"
              @click="removeMountRow(idx)"
            >
              <template #icon><n-icon :component="TrashCan" /></template>
            </n-button>
          </n-flex>
          <div>
            <n-button size="small" dashed @click="addMountRow">
              <template #icon><n-icon :component="Add" /></template>
              {{ t("container.container.add_mount") }}
            </n-button>
          </div>
        </n-flex>

        <!-- Resources & Security (Collapsible) -->
        <n-collapse>
          <n-collapse-item
            :title="t('container.container.resources_section')"
            name="resources"
          >
            <n-grid :cols="2" :x-gap="12">
              <n-form-item-gi :label="t('container.container.memory_limit_mb')">
                <n-input-number
                  v-model:value="memoryLimitMb"
                  :min="16"
                  clearable
                  style="width: 100%"
                />
              </n-form-item-gi>
              <n-form-item-gi :label="t('container.container.memory_swap_mb')">
                <n-input-number
                  v-model:value="memorySwapMb"
                  :min="16"
                  clearable
                  style="width: 100%"
                />
              </n-form-item-gi>
              <n-form-item-gi
                :label="t('container.container.cpu_quota_millicores')"
              >
                <n-input-number
                  v-model:value="cpuQuotaMillicores"
                  :min="10"
                  :step="100"
                  clearable
                  style="width: 100%"
                />
              </n-form-item-gi>
              <n-form-item-gi :label="t('container.container.pids_limit')">
                <n-input-number
                  v-model:value="pidsLimit"
                  :min="1"
                  clearable
                  style="width: 100%"
                />
              </n-form-item-gi>
              <n-form-item-gi :label="t('container.container.log_max_mb')">
                <n-input-number
                  v-model:value="logMaxMb"
                  :min="0"
                  :max="64"
                  clearable
                  style="width: 100%"
                />
              </n-form-item-gi>
            </n-grid>
          </n-collapse-item>

          <n-collapse-item
            :title="t('container.container.security_section')"
            name="security"
          >
            <n-grid :cols="3" :x-gap="12">
              <n-form-item-gi
                :label="t('container.container.no_new_privileges')"
              >
                <n-switch v-model:value="noNewPrivileges" />
              </n-form-item-gi>
              <n-form-item-gi :label="t('container.container.readonly_rootfs')">
                <n-switch v-model:value="readonlyRootfs" />
              </n-form-item-gi>
              <n-form-item-gi :label="t('container.container.run_as_root')">
                <n-switch v-model:value="runAsRoot" />
              </n-form-item-gi>
            </n-grid>

            <n-form-item :label="t('container.container.run_as')">
              <n-input
                v-model:value="runAs"
                :placeholder="t('container.container.run_as_placeholder')"
              />
            </n-form-item>

            <n-grid :cols="2" :x-gap="12">
              <n-form-item-gi :label="t('container.container.cap_add')">
                <n-dynamic-tags v-model:value="capAdd" />
              </n-form-item-gi>
              <n-form-item-gi :label="t('container.container.cap_drop')">
                <n-dynamic-tags v-model:value="capDrop" />
              </n-form-item-gi>
            </n-grid>
          </n-collapse-item>
        </n-collapse>
      </n-form>
    </n-scrollbar>

    <template #footer>
      <n-flex justify="end">
        <n-button @click="show = false">{{ t("common.cancel") }}</n-button>
        <n-button type="primary" :loading="saving" @click="handleSave">
          {{ t("common.save") }}
        </n-button>
      </n-flex>
    </template>
  </n-modal>
</template>
