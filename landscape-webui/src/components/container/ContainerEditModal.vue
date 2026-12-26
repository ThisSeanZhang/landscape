<script setup lang="ts">
import {
  pull_container_image,
  create_container,
  update_container,
} from "@/api/container/native";
import useContainerImgTask from "@/stores/container/container_img_task";
import { mountSizeMiB, mountSizeBytes } from "@/lib/container/actions";
import CapabilityPicker from "@/components/container/CapabilityPicker.vue";
import { normalizeCapability } from "@/lib/container/capabilities";
import type {
  Container,
  ContainerFlowEdgeMode,
  ContainerImageSummary,
  ContainerNetwork,
  ContainerNetworkMode,
  MountSpec,
  RestartPolicy,
  TmpfsMountSpec,
} from "@landscape-router/types/api/schemas";
import { AddIcon, TrashIcon } from "@/icons";
import { isIPv4, isIPv6 } from "is-ip";
import { NTag, useMessage, type SelectOption } from "naive-ui";
import { computed, h, ref, watch } from "vue";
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
  create_source: boolean;
}

interface TmpfsRow {
  target: string;
  size_mb: number | null;
  originalBytes?: number;
  mode: string;
  noexec: boolean;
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
const imgTaskStore = useContainerImgTask();

const saving = ref(false);

// Container envelope fields
const id = ref<string | undefined>(undefined);
const enable = ref(true);
const displayName = ref("");
const remark = ref("");
const updateAt = ref<number | undefined>(undefined);
const networkMode = ref<ContainerNetworkMode>("none");
const networkId = ref<string | null>(null);
const ipv4 = ref("");
const hostIpv4 = ref("");
const mac = ref("");
const enableIpv6 = ref(false);

// ContainerConfig fields
const name = ref("");
const image = ref("");
const restart = ref<RestartPolicy>("no");
const entrypointText = ref("");
const argsText = ref("");
const hostname = ref("");
const workingDir = ref("");
let originalShmBytes: number | undefined;
const shmSizeMb = ref<number | null>(null);
const syncTimezone = ref(false);
const envRows = ref<EnvRow[]>([]);
const mountRows = ref<MountRow[]>([]);
const tmpfsRows = ref<TmpfsRow[]>([]);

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

// Flow egress
const flowEdgeEnable = ref(false);
const flowEdgeMode = ref<ContainerFlowEdgeMode>("tproxy");
const flowEdgeServerAddr = ref("0.0.0.0");
const flowEdgeServerAddrV6 = ref("::");
const flowEdgeServerPort = ref(12345);
const flowEdgeIcmpPassthrough = ref(false);
const flowEdgeIcmpMark = ref(2);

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

const flowEdgeModeOptions = computed(() => [
  {
    label: t("container.container.flow_edge_mode_tproxy"),
    value: "tproxy" as ContainerFlowEdgeMode,
  },
  {
    label: t("container.container.flow_edge_mode_route"),
    value: "route" as ContainerFlowEdgeMode,
  },
  {
    label: t("container.container.flow_edge_mode_multiple_tproxy"),
    value: "multiple_tproxy" as ContainerFlowEdgeMode,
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

// Mirrors `normalise_reference` in landscape-container/src/image/reference.rs
// so that `busybox` and `docker.io/library/busybox:latest` match.
function normaliseImageRef(input: string): string {
  let s = input.trim();
  if (s.startsWith("docker://")) s = s.slice("docker://".length).trim();
  let reference: string;
  const slash = s.indexOf("/");
  if (slash >= 0) {
    const first = s.slice(0, slash);
    const rest = s.slice(slash + 1);
    const looksLikeRegistry =
      first.includes(".") || first.includes(":") || first === "localhost";
    if (looksLikeRegistry) {
      reference =
        (first === "docker.io" || first === "index.docker.io") &&
        !rest.includes("/")
          ? `docker.io/library/${rest}`
          : s;
    } else {
      reference = `docker.io/${s}`;
    }
  } else {
    reference = `docker.io/library/${s}`;
  }
  const last = reference.split("/").pop() ?? "";
  if (!reference.includes("@") && !last.includes(":")) {
    reference += ":latest";
  }
  return reference;
}

const localImageRefs = computed(() => {
  const refs = new Set<string>();
  for (const img of props.images) {
    for (const r of img.references ?? []) {
      refs.add(r);
    }
  }
  return refs;
});

const localImageRefsNormalised = computed(
  () => new Set(Array.from(localImageRefs.value).map(normaliseImageRef)),
);

function isLocalImage(ref: string): boolean {
  const v = ref.trim();
  if (!v) return false;
  return (
    localImageRefs.value.has(v) ||
    localImageRefsNormalised.value.has(normaliseImageRef(v))
  );
}

const imageSelectOptions = computed<SelectOption[]>(() => {
  const options: SelectOption[] = Array.from(localImageRefs.value)
    .sort()
    .map((r) => ({ label: r, value: r }));
  // Keep the current value visible even when it is not in the list as-is.
  const current = image.value.trim();
  if (current && !localImageRefs.value.has(current)) {
    options.unshift({ label: current, value: current });
  }
  return options;
});

const imageIsLocal = computed(() => isLocalImage(image.value));

const imagePullTask = computed(() => {
  const v = image.value.trim();
  if (!v) return undefined;
  const norm = normaliseImageRef(v);
  return imgTaskStore.tasks.find(
    (task) =>
      task.image_name === v || normaliseImageRef(task.image_name) === norm,
  );
});

const submittingPull = ref(false);

const imagePulling = computed(
  () =>
    submittingPull.value ||
    (imagePullTask.value !== undefined &&
      !imagePullTask.value.complete &&
      !imagePullTask.value.cancelled &&
      !imagePullTask.value.error),
);

async function pullCurrentImage() {
  const v = image.value.trim();
  if (!v) return;
  submittingPull.value = true;
  try {
    await pull_container_image({ image_name: v, tag: null });
    message.success(t("container.image.pull_submitted"));
    await imgTaskStore.INIT();
    imgTaskStore.CONNECT();
  } finally {
    submittingPull.value = false;
  }
}

const imageSelectValue = computed<string | null>({
  get: () => (image.value ? image.value : null),
  set: (v) => {
    image.value = (v ?? "").trim();
  },
});

function createImageOption(label: string): SelectOption {
  const value = label.trim();
  return { label: value, value };
}

function renderImageLabel(option: SelectOption) {
  const isLocal = isLocalImage(String(option.value ?? ""));
  return h(
    "div",
    { style: "display: flex; align-items: center; gap: 8px; min-width: 0" },
    [
      h(
        "span",
        {
          style:
            "overflow: hidden; text-overflow: ellipsis; white-space: nowrap",
        },
        String(option.label ?? ""),
      ),
      h(
        NTag,
        {
          size: "tiny",
          bordered: false,
          type: isLocal ? "success" : "warning",
        },
        {
          default: () =>
            isLocal
              ? t("container.container.image_local")
              : t("container.container.image_not_local"),
        },
      ),
    ],
  );
}

function resetForm(c?: Container | null) {
  if (c) {
    id.value = c.id;
    enable.value = c.enable ?? true;
    displayName.value = c.display_name ?? "";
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
    hostname.value = cfg.hostname ?? "";
    workingDir.value = cfg.working_dir ?? "";
    originalShmBytes = cfg.shm_size_bytes;
    shmSizeMb.value = mountSizeMiB(originalShmBytes);
    syncTimezone.value = Boolean(cfg.sync_timezone);

    envRows.value = Object.entries(cfg.env ?? {}).map(([key, value]) => ({
      key,
      value,
    }));
    mountRows.value = (cfg.mounts ?? []).map((m) => ({
      source: m.source,
      target: m.target,
      readonly: Boolean(m.readonly),
      create_source: Boolean(m.create_source),
    }));
    tmpfsRows.value = (cfg.tmpfs ?? []).map((tm) => ({
      target: tm.target,
      originalBytes: tm.size_bytes,
      size_mb: mountSizeMiB(tm.size_bytes),
      mode: tm.mode ?? "",
      noexec: Boolean(tm.noexec),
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

    const fe = cfg.flow_edge;
    flowEdgeEnable.value = fe?.enable ?? false;
    flowEdgeMode.value = fe?.mode ?? "tproxy";
    flowEdgeServerAddr.value = fe?.server_addr ?? "0.0.0.0";
    flowEdgeServerAddrV6.value = fe?.server_addr_v6 ?? "::";
    flowEdgeServerPort.value = fe?.server_port ?? 12345;
    flowEdgeIcmpPassthrough.value = fe?.enable_icmp_passthrough ?? false;
    flowEdgeIcmpMark.value = fe?.icmp_mark_value ?? 2;
    enableIpv6.value = cfg.enable_ipv6 ?? false;
  } else {
    id.value = undefined;
    enable.value = true;
    displayName.value = "";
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
    hostname.value = "";
    workingDir.value = "";
    originalShmBytes = undefined;
    shmSizeMb.value = null;
    syncTimezone.value = false;
    envRows.value = [];
    mountRows.value = [];
    tmpfsRows.value = [];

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

    flowEdgeEnable.value = false;
    flowEdgeMode.value = "tproxy";
    flowEdgeServerAddr.value = "0.0.0.0";
    flowEdgeServerAddrV6.value = "::";
    flowEdgeServerPort.value = 12345;
    flowEdgeIcmpPassthrough.value = false;
    flowEdgeIcmpMark.value = 2;
    enableIpv6.value = false;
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

watch(networkMode, (mode) => {
  if (mode === "none") {
    flowEdgeEnable.value = false;
    enableIpv6.value = false;
  }
});

const hasNetAdminCap = computed(() =>
  capAdd.value.some((c) => normalizeCapability(c) === "NET_ADMIN"),
);

const flowEdgeMissingNetAdmin = computed(
  () =>
    flowEdgeEnable.value &&
    flowEdgeMode.value !== "route" &&
    !hasNetAdminCap.value,
);

function ensureNetAdminCap() {
  if (!hasNetAdminCap.value) {
    capAdd.value = [...capAdd.value, "NET_ADMIN"];
  }
  capDrop.value = capDrop.value.filter(
    (c) => normalizeCapability(c) !== "NET_ADMIN",
  );
}

function handleFlowEdgeEnableChange(enabled: boolean) {
  if (enabled && flowEdgeMode.value !== "route") {
    ensureNetAdminCap();
  }
}

function handleFlowEdgeModeChange(mode: ContainerFlowEdgeMode) {
  if (flowEdgeEnable.value && mode !== "route") {
    ensureNetAdminCap();
  }
}

function addEnvRow() {
  envRows.value.push({ key: "", value: "" });
}

function removeEnvRow(idx: number) {
  envRows.value.splice(idx, 1);
}

function addMountRow() {
  mountRows.value.push({
    source: "",
    target: "",
    readonly: false,
    create_source: false,
  });
}

function removeMountRow(idx: number) {
  mountRows.value.splice(idx, 1);
}

function addTmpfsRow() {
  tmpfsRows.value.push({ target: "", size_mb: null, mode: "", noexec: false });
}

function removeTmpfsRow(idx: number) {
  tmpfsRows.value.splice(idx, 1);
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
  if (flowEdgeEnable.value && networkMode.value === "none") {
    message.warning(t("container.container.validation_flow_edge_network"));
    return;
  }
  const flowEdgeIsRoute = flowEdgeMode.value === "route";
  const flowEdgeAddrV4 = flowEdgeIsRoute
    ? "0.0.0.0"
    : flowEdgeServerAddr.value.trim() || "0.0.0.0";
  const flowEdgeAddrV6 = flowEdgeIsRoute
    ? "::"
    : flowEdgeServerAddrV6.value.trim() || "::";
  if (
    flowEdgeEnable.value &&
    flowEdgeMode.value === "tproxy" &&
    (!flowEdgeServerPort.value || flowEdgeServerPort.value <= 0)
  ) {
    message.warning(t("container.container.validation_flow_edge_port"));
    return;
  }
  if (flowEdgeEnable.value && !flowEdgeIsRoute && !isIPv4(flowEdgeAddrV4)) {
    message.warning(t("container.container.validation_flow_edge_server_addr"));
    return;
  }
  if (flowEdgeEnable.value && !flowEdgeIsRoute && !isIPv6(flowEdgeAddrV6)) {
    message.warning(
      t("container.container.validation_flow_edge_server_addr_v6"),
    );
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
      create_source: m.create_source,
    }));

  const tmpfs: TmpfsMountSpec[] = tmpfsRows.value
    .filter((tm) => tm.target.trim())
    .map((tm) => ({
      target: tm.target.trim(),
      size_bytes: mountSizeBytes(tm.size_mb, tm.originalBytes),
      mode: tm.mode.trim() || undefined,
      noexec: tm.noexec,
    }));

  const epLines = parseLines(entrypointText.value);
  const argLines = parseLines(argsText.value);

  const payload: Container = {
    id: id.value,
    enable: enable.value,
    display_name: displayName.value.trim() || undefined,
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
      hostname: hostname.value.trim() || undefined,
      working_dir: workingDir.value.trim() || undefined,
      shm_size_bytes: mountSizeBytes(shmSizeMb.value, originalShmBytes),
      sync_timezone: syncTimezone.value,
      env,
      mounts,
      tmpfs,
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
      flow_edge: flowEdgeEnable.value
        ? {
            enable: true,
            mode: flowEdgeMode.value,
            server_addr: flowEdgeAddrV4,
            server_addr_v6: flowEdgeAddrV6,
            server_port: Math.round(flowEdgeServerPort.value ?? 12345),
            enable_icmp_passthrough: flowEdgeIcmpPassthrough.value,
            icmp_mark_value: Math.round(flowEdgeIcmpMark.value ?? 2),
          }
        : undefined,
      enable_ipv6: networkMode.value !== "none" ? enableIpv6.value : false,
    },
  };

  saving.value = true;
  try {
    if (props.container?.id) {
      await update_container(props.container.id, payload);
    } else {
      await create_container(payload);
    }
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
    <template #header-extra>
      <n-flex align="center" :size="8" class="header-enable">
        <span>{{ t("container.container.enable") }}</span>
        <n-switch v-model:value="enable" size="small" />
      </n-flex>
    </template>

    <n-scrollbar style="max-height: 70vh; padding-right: 12px">
      <n-form label-placement="top" size="small" class="container-form">
        <!-- Basic -->
        <div class="section-header">
          <span class="section-title">
            {{ t("container.container.basic_section") }}
          </span>
        </div>
        <n-grid :cols="24" :x-gap="12">
          <n-form-item-gi
            :span="14"
            :label="t('container.container.image')"
            required
            :validation-status="
              image.trim() && !imageIsLocal ? 'warning' : undefined
            "
          >
            <n-select
              v-model:value="imageSelectValue"
              :options="imageSelectOptions"
              :placeholder="t('container.container.image_placeholder')"
              :render-label="renderImageLabel"
              :on-create="createImageOption"
              filterable
              tag
              clearable
            >
              <template #empty>
                <span class="image-empty-hint">
                  {{ t("container.container.image_empty_hint") }}
                </span>
              </template>
            </n-select>
            <template v-if="image.trim() && !imageIsLocal" #feedback>
              <n-flex align="center" :size="6" :wrap="false">
                <span>
                  {{
                    imagePullTask?.error
                      ? t("container.container.image_pull_failed")
                      : imagePulling
                        ? t("container.container.image_pulling")
                        : t("container.container.image_not_local_hint")
                  }}
                </span>
                <n-button
                  v-if="!imagePulling"
                  text
                  type="primary"
                  size="tiny"
                  @click="pullCurrentImage"
                >
                  {{ t("container.container.image_pull_now") }}
                </n-button>
              </n-flex>
            </template>
          </n-form-item-gi>
          <n-form-item-gi
            :span="10"
            :label="t('container.container.name')"
            required
          >
            <n-input
              v-model:value="name"
              :placeholder="t('container.container.name_placeholder')"
            />
          </n-form-item-gi>
          <n-form-item-gi
            :span="8"
            :label="t('container.container.display_name')"
          >
            <n-input
              v-model:value="displayName"
              :placeholder="t('container.container.display_name_placeholder')"
              clearable
            />
          </n-form-item-gi>
          <n-form-item-gi
            :span="8"
            :label="t('container.container.restart_policy')"
          >
            <n-select v-model:value="restart" :options="restartOptions" />
          </n-form-item-gi>
          <n-form-item-gi :span="8" :label="t('container.container.remark')">
            <n-input
              v-model:value="remark"
              :placeholder="t('container.container.remark_placeholder')"
            />
          </n-form-item-gi>
        </n-grid>

        <!-- Network -->
        <div class="section-header">
          <span class="section-title">
            {{ t("container.container.network_section") }}
          </span>
        </div>
        <n-grid :cols="24" :x-gap="12">
          <n-form-item-gi
            :span="8"
            :label="t('container.container.network_mode')"
          >
            <n-select
              v-model:value="networkMode"
              :options="networkModeOptions"
            />
          </n-form-item-gi>
          <n-form-item-gi
            v-if="networkMode === 'bridge'"
            :span="16"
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
          <template v-if="networkMode !== 'none'">
            <n-form-item-gi :span="8" :label="t('container.container.ipv4')">
              <n-input
                v-model:value="ipv4"
                :placeholder="
                  networkMode === 'bridge'
                    ? t('container.container.ipv4_bridge_placeholder')
                    : t('container.container.ipv4_placeholder')
                "
              />
            </n-form-item-gi>
            <n-form-item-gi
              v-if="networkMode === 'veth'"
              :span="8"
              :label="t('container.container.host_ipv4')"
            >
              <n-input
                v-model:value="hostIpv4"
                :placeholder="t('container.container.host_ipv4_placeholder')"
              />
            </n-form-item-gi>
            <n-form-item-gi :span="8" :label="t('container.container.mac')">
              <n-input
                v-model:value="mac"
                :placeholder="t('container.container.mac_placeholder')"
              />
            </n-form-item-gi>
            <n-form-item-gi
              :span="24"
              :label="t('container.container.enable_ipv6')"
              :show-feedback="false"
            >
              <n-flex align="center" :size="10">
                <n-switch v-model:value="enableIpv6" />
                <span class="flow-edge-hint">
                  {{ t("container.container.enable_ipv6_hint") }}
                </span>
              </n-flex>
            </n-form-item-gi>
          </template>
        </n-grid>

        <!-- Flow Egress -->
        <div class="section-header">
          <span class="section-title">
            {{ t("container.container.flow_edge_section") }}
          </span>
        </div>
        <n-grid :cols="24" :x-gap="12">
          <n-form-item-gi
            :span="6"
            :label="t('container.container.flow_edge_enable')"
          >
            <n-switch
              v-model:value="flowEdgeEnable"
              :disabled="networkMode === 'none'"
              @update:value="handleFlowEdgeEnableChange"
            />
          </n-form-item-gi>
          <template v-if="flowEdgeEnable">
            <n-form-item-gi
              :span="6"
              :label="t('container.container.flow_edge_mode')"
            >
              <n-select
                v-model:value="flowEdgeMode"
                :options="flowEdgeModeOptions"
                @update:value="handleFlowEdgeModeChange"
              />
            </n-form-item-gi>
            <template v-if="flowEdgeMode !== 'route'">
              <n-form-item-gi
                :span="6"
                :label="t('container.container.flow_edge_server_port')"
              >
                <n-input-number
                  v-model:value="flowEdgeServerPort"
                  :min="1"
                  :max="65535"
                  :disabled="flowEdgeMode === 'multiple_tproxy'"
                  style="width: 100%"
                />
              </n-form-item-gi>
              <n-form-item-gi
                :span="6"
                :label="t('container.container.flow_edge_icmp_passthrough')"
              >
                <n-switch v-model:value="flowEdgeIcmpPassthrough" />
              </n-form-item-gi>
              <n-form-item-gi
                :span="8"
                :label="t('container.container.flow_edge_server_addr')"
              >
                <n-input
                  v-model:value="flowEdgeServerAddr"
                  :placeholder="
                    t('container.container.flow_edge_server_addr_placeholder')
                  "
                />
              </n-form-item-gi>
              <n-form-item-gi
                :span="8"
                :label="t('container.container.flow_edge_server_addr_v6')"
              >
                <n-input
                  v-model:value="flowEdgeServerAddrV6"
                  :placeholder="
                    t(
                      'container.container.flow_edge_server_addr_v6_placeholder',
                    )
                  "
                />
              </n-form-item-gi>
              <n-form-item-gi
                :span="8"
                :label="t('container.container.flow_edge_icmp_mark')"
              >
                <n-input-number
                  v-model:value="flowEdgeIcmpMark"
                  :min="0"
                  :max="4294967295"
                  style="width: 100%"
                />
              </n-form-item-gi>
            </template>
            <n-form-item-gi :span="24" :show-feedback="false">
              <n-flex vertical :size="6" style="width: 100%">
                <span class="flow-edge-hint">
                  {{ t("container.container.flow_edge_hint") }}
                </span>
                <span v-if="flowEdgeMode === 'route'" class="flow-edge-hint">
                  {{ t("container.container.flow_edge_route_cap_hint") }}
                </span>
                <n-alert
                  v-if="flowEdgeMissingNetAdmin"
                  type="warning"
                  :bordered="false"
                  class="flow-edge-cap-alert"
                >
                  <n-flex align="center" justify="space-between" :size="8">
                    <span>
                      {{ t("container.container.flow_edge_missing_net_admin") }}
                    </span>
                    <n-button
                      size="tiny"
                      type="warning"
                      secondary
                      @click="ensureNetAdminCap"
                    >
                      {{ t("container.container.flow_edge_add_net_admin") }}
                    </n-button>
                  </n-flex>
                </n-alert>
              </n-flex>
            </n-form-item-gi>
          </template>
        </n-grid>

        <!-- Runtime -->
        <div class="section-header">
          <span class="section-title">
            {{ t("container.container.runtime_section") }}
          </span>
        </div>
        <n-grid :cols="2" :x-gap="12">
          <n-form-item-gi :label="t('container.container.hostname')">
            <n-input
              v-model:value="hostname"
              :placeholder="t('container.container.hostname_placeholder')"
            />
          </n-form-item-gi>
          <n-form-item-gi :label="t('container.container.working_dir')">
            <n-input
              v-model:value="workingDir"
              :placeholder="t('container.container.working_dir_placeholder')"
            />
          </n-form-item-gi>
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
          <n-form-item-gi :label="t('container.container.shm_size_mb')">
            <n-input-number
              v-model:value="shmSizeMb"
              :min="1"
              :max="16384"
              clearable
              placeholder="64"
              style="width: 100%"
            />
          </n-form-item-gi>
          <n-form-item-gi :label="t('container.container.sync_timezone')">
            <n-switch v-model:value="syncTimezone" />
          </n-form-item-gi>
        </n-grid>

        <!-- Env -->
        <div class="section-header">
          <span class="section-title">
            {{ t("container.container.env_section") }}
            <span v-if="envRows.length" class="section-count">
              {{ envRows.length }}
            </span>
          </span>
          <n-button size="tiny" quaternary type="primary" @click="addEnvRow">
            <template #icon><n-icon :component="AddIcon" /></template>
            {{ t("container.container.add_env") }}
          </n-button>
        </div>
        <div class="row-list">
          <div v-if="envRows.length === 0" class="row-empty" @click="addEnvRow">
            {{ t("container.container.env_empty") }}
          </div>
          <div v-for="(row, idx) in envRows" :key="idx" class="env-row">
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
              <template #icon><n-icon :component="TrashIcon" /></template>
            </n-button>
          </div>
        </div>

        <!-- Mounts -->
        <div class="section-header">
          <span class="section-title">
            {{ t("container.container.mounts_section") }}
            <span v-if="mountRows.length" class="section-count">
              {{ mountRows.length }}
            </span>
          </span>
          <n-button size="tiny" quaternary type="primary" @click="addMountRow">
            <template #icon><n-icon :component="AddIcon" /></template>
            {{ t("container.container.add_mount") }}
          </n-button>
        </div>
        <div class="row-list">
          <div
            v-if="mountRows.length === 0"
            class="row-empty"
            @click="addMountRow"
          >
            {{ t("container.container.mounts_empty") }}
          </div>
          <div v-for="(row, idx) in mountRows" :key="idx" class="mount-row">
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
            <n-checkbox v-model:checked="row.readonly">
              {{ t("container.container.mount_readonly") }}
            </n-checkbox>
            <n-checkbox v-model:checked="row.create_source">
              {{ t("container.container.mount_create_source") }}
            </n-checkbox>
            <n-button
              size="small"
              quaternary
              type="error"
              @click="removeMountRow(idx)"
            >
              <template #icon><n-icon :component="TrashIcon" /></template>
            </n-button>
          </div>
        </div>

        <!-- Tmpfs Mounts -->
        <div class="section-header">
          <span class="section-title">
            {{ t("container.container.tmpfs_section") }}
            <span v-if="tmpfsRows.length" class="section-count">
              {{ tmpfsRows.length }}
            </span>
          </span>
          <n-button size="tiny" quaternary type="primary" @click="addTmpfsRow">
            <template #icon><n-icon :component="AddIcon" /></template>
            {{ t("container.container.add_tmpfs") }}
          </n-button>
        </div>
        <div class="row-list">
          <div
            v-if="tmpfsRows.length === 0"
            class="row-empty"
            @click="addTmpfsRow"
          >
            {{ t("container.container.tmpfs_empty") }}
          </div>
          <div v-for="(row, idx) in tmpfsRows" :key="idx" class="tmpfs-row">
            <n-input
              v-model:value="row.target"
              size="small"
              :placeholder="t('container.container.tmpfs_target')"
            />
            <n-input-number
              v-model:value="row.size_mb"
              size="small"
              :min="1"
              :max="16384"
              clearable
              :placeholder="t('container.container.tmpfs_size_mb')"
            />
            <n-input
              v-model:value="row.mode"
              size="small"
              :placeholder="t('container.container.tmpfs_mode')"
            />
            <n-checkbox v-model:checked="row.noexec">
              {{ t("container.container.tmpfs_noexec") }}
            </n-checkbox>
            <n-button
              size="small"
              quaternary
              type="error"
              @click="removeTmpfsRow(idx)"
            >
              <template #icon><n-icon :component="TrashIcon" /></template>
            </n-button>
          </div>
        </div>

        <!-- Resources & Security (Collapsible) -->
        <n-collapse class="advanced-collapse">
          <n-collapse-item
            :title="t('container.container.resources_section')"
            name="resources"
          >
            <n-grid :cols="3" :x-gap="12">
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
            <div class="switch-list">
              <label class="switch-item">
                <n-switch v-model:value="noNewPrivileges" size="small" />
                <span>{{ t("container.container.no_new_privileges") }}</span>
              </label>
              <label class="switch-item">
                <n-switch v-model:value="readonlyRootfs" size="small" />
                <span>{{ t("container.container.readonly_rootfs") }}</span>
              </label>
              <label class="switch-item">
                <n-switch v-model:value="runAsRoot" size="small" />
                <span>{{ t("container.container.run_as_root") }}</span>
              </label>
            </div>

            <n-grid :cols="24" :x-gap="12">
              <n-form-item-gi
                :span="24"
                :label="t('container.container.run_as')"
              >
                <n-input
                  v-model:value="runAs"
                  :placeholder="t('container.container.run_as_placeholder')"
                />
              </n-form-item-gi>
              <n-form-item-gi :span="24" :show-feedback="false">
                <template #label>
                  <span>{{ t("container.container.cap_add") }}</span>
                  <span v-if="capAdd.length" class="cap-count">
                    {{ t("container.cap.selected", { n: capAdd.length }) }}
                  </span>
                </template>
                <n-flex vertical :size="8" style="width: 100%">
                  <div class="cap-hint">{{ t("container.cap.hint") }}</div>
                  <CapabilityPicker
                    v-model:value="capAdd"
                    v-model:other="capDrop"
                    mode="add"
                  />
                </n-flex>
              </n-form-item-gi>
              <n-form-item-gi :span="24" style="margin-top: 16px">
                <template #label>
                  <span>{{ t("container.container.cap_drop") }}</span>
                  <span v-if="capDrop.length" class="cap-count">
                    {{ t("container.cap.selected", { n: capDrop.length }) }}
                  </span>
                </template>
                <n-flex vertical :size="8" style="width: 100%">
                  <div class="cap-hint">
                    {{ t("container.cap.drop_hint") }}
                  </div>
                  <CapabilityPicker
                    v-model:value="capDrop"
                    v-model:other="capAdd"
                    mode="drop"
                  />
                </n-flex>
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

<style scoped>
.image-empty-hint {
  display: block;
  padding: 4px 0;
  font-size: 12px;
  color: var(--n-option-text-color-disabled, #888);
  text-align: center;
}

.header-enable {
  margin-right: 12px;
  font-size: 13px;
  opacity: 0.85;
}

.section-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin: 4px 0 10px;
  padding-bottom: 6px;
  border-bottom: 1px solid rgba(128, 128, 128, 0.18);
}

.container-form > .section-header:first-child {
  margin-top: 0;
}

.section-title {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 14px;
  font-weight: 600;
}

.section-count {
  min-width: 18px;
  padding: 0 6px;
  border-radius: 9px;
  font-size: 12px;
  font-weight: 400;
  line-height: 18px;
  text-align: center;
  background: rgba(128, 128, 128, 0.2);
}

.row-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-bottom: 22px;
}

.row-empty {
  padding: 10px;
  border: 1px dashed rgba(128, 128, 128, 0.3);
  border-radius: 4px;
  font-size: 12px;
  text-align: center;
  opacity: 0.6;
  cursor: pointer;
  transition: opacity 0.2s;
}

.row-empty:hover {
  opacity: 1;
}

.env-row {
  display: grid;
  grid-template-columns: minmax(0, 2fr) minmax(0, 3fr) 28px;
  gap: 8px;
  align-items: center;
}

.mount-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) auto auto 28px;
  gap: 8px;
  align-items: center;
}

.tmpfs-row {
  display: grid;
  grid-template-columns: minmax(0, 1.5fr) 110px 100px auto 28px;
  gap: 8px;
  align-items: center;
}

.advanced-collapse {
  margin-top: 4px;
}

.switch-list {
  display: flex;
  flex-wrap: wrap;
  gap: 12px 28px;
  margin-bottom: 16px;
}

.cap-count {
  margin-left: 8px;
  font-size: 12px;
  opacity: 0.6;
}

.cap-hint,
.flow-edge-hint {
  font-size: 12px;
  line-height: 1.5;
  opacity: 0.6;
}

.flow-edge-cap-alert {
  font-size: 12px;
}

.switch-item {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
  cursor: pointer;
}
</style>
