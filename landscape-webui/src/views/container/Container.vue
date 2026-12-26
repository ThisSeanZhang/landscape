<script setup lang="ts">
import { useRouteFocus, useListFocus } from "@/composables/useRouteFocus";
import {
  delete_container,
  delete_container_network,
  delete_container_registry,
  list_container_images,
  list_container_networks,
  list_container_registries,
  list_containers,
  restart_container,
  start_container,
  stop_container,
} from "@/api/container/native";
import ContainerEditModal from "@/components/container/ContainerEditModal.vue";
import ContainerFilesModal from "@/components/container/ContainerFilesModal.vue";
import ContainerImagePanel from "@/components/container/ContainerImagePanel.vue";
import ContainerInspectDrawer from "@/components/container/ContainerInspectDrawer.vue";
import ContainerLogsModal from "@/components/container/ContainerLogsModal.vue";
import ContainerNetworkEditModal from "@/components/container/ContainerNetworkEditModal.vue";
import ContainerRegistryEditModal from "@/components/container/ContainerRegistryEditModal.vue";
import ContainerShellModal from "@/components/container/ContainerShellModal.vue";
import { containerDisplayName } from "@/lib/container/actions";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import useContainerImgTask from "@/stores/container/container_img_task";
import { useContainerShellStore } from "@/stores/container/container_shell";
import type {
  Container,
  ContainerDetail,
  ContainerImageSummary,
  ContainerNetwork,
  ContainerRegistry,
  ContainerRunStatus,
} from "@landscape-router/types/api/schemas";
import {
  AddIcon,
  ArchiveIcon,
  CloseIcon,
  EditIcon,
  InfoIcon,
  LogsIcon,
  PlayIcon,
  RefreshIcon,
  RestartIcon,
  StopIcon,
  TerminalIcon,
  TrashIcon,
} from "@/icons";
import { useTimeoutPoll } from "@vueuse/core";
import {
  NButton,
  NFlex,
  NIcon,
  NPopconfirm,
  NTag,
  NText,
  useMessage,
  type DataTableColumns,
} from "naive-ui";
import { computed, h, onBeforeUnmount, onMounted, reactive, ref } from "vue";
import { useI18n } from "vue-i18n";

const { t } = useI18n();
const message = useMessage();
const frontEndStore = useFrontEndStore();
const imgTaskStore = useContainerImgTask();
const shellStore = useContainerShellStore();

const showInspectDrawer = ref(false);
const inspectContainerId = ref<string | null>(null);
const inspectContainerName = ref("");

function openInspect(detail: ContainerDetail) {
  if (!detail.container.id) return;
  inspectContainerId.value = detail.container.id;
  inspectContainerName.value = containerDisplayName(detail.container);
  showInspectDrawer.value = true;
}

function openShell(detail: ContainerDetail) {
  if (!detail.container.id) return;
  shellStore.openShell(
    detail.container.id,
    containerDisplayName(detail.container),
  );
}

const activeTab = ref<"containers" | "networks" | "images" | "registries">(
  "containers",
);

const containers = ref<ContainerDetail[]>([]);
const networks = ref<ContainerNetwork[]>([]);
const images = ref<ContainerImageSummary[]>([]);
const registries = ref<ContainerRegistry[]>([]);

const keys = ["id", "network", "image", "registry"];
const focus = useRouteFocus(keys);
const containerFocus = useListFocus(
  containers,
  (row) => row.container.id,
  "id",
  {
    focus,
    reveal: () => {
      activeTab.value = "containers";
    },
  },
);
const networkFocus = useListFocus(
  networks,
  (row) => row.id || row.name,
  "network",
  {
    focus,
    reveal: () => {
      activeTab.value = "networks";
    },
  },
);
const imageFocus = useListFocus(images, (row) => row.id, "image", {
  focus,
  reveal: () => {
    activeTab.value = "images";
  },
});
const registryFocus = useListFocus(
  registries,
  (row) => row.id || row.name,
  "registry",
  {
    focus,
    reveal: () => {
      activeTab.value = "registries";
    },
  },
);
function switchTab(tab: typeof activeTab.value) {
  activeTab.value = tab;
  focus.clear();
  if (tab === "images") void refreshImages();
}
const loadingContainers = ref(false);
const loadingNetworks = ref(false);
const loadingImages = ref(false);
const loadingRegistries = ref(false);
const actionBusy = reactive<Record<string, boolean>>({});

// Modals
const showContainerModal = ref(false);
const editingContainer = ref<Container | null>(null);

const showLogsModal = ref(false);
const logsContainerId = ref<string | undefined>(undefined);
const logsContainerName = ref<string | undefined>(undefined);

const showFilesModal = ref(false);
const filesContainerId = ref<string | undefined>(undefined);
const filesContainerName = ref<string | undefined>(undefined);

const showNetworkModal = ref(false);
const editingNetwork = ref<ContainerNetwork | null>(null);

const showRegistryModal = ref(false);
const editingRegistry = ref<ContainerRegistry | null>(null);

const networkMap = computed(() => {
  const map = new Map<string, ContainerNetwork>();
  for (const n of networks.value) {
    if (n.id) map.set(n.id, n);
  }
  return map;
});

async function refreshContainers(silent = false) {
  if (!silent) loadingContainers.value = true;
  try {
    containers.value = await list_containers();
  } finally {
    if (!silent) loadingContainers.value = false;
  }
}

async function refreshNetworks() {
  loadingNetworks.value = true;
  try {
    networks.value = await list_container_networks();
  } finally {
    loadingNetworks.value = false;
  }
}

let imageRequest = 0;
async function refreshImages() {
  const request = ++imageRequest;
  loadingImages.value = true;
  try {
    const result = await list_container_images();
    if (request === imageRequest) images.value = result;
  } finally {
    if (request === imageRequest) loadingImages.value = false;
  }
}

async function refreshRegistries() {
  loadingRegistries.value = true;
  try {
    registries.value = await list_container_registries();
  } finally {
    loadingRegistries.value = false;
  }
}

async function refreshAll() {
  await Promise.all([
    refreshContainers(),
    refreshNetworks(),
    refreshImages(),
    refreshRegistries(),
  ]);
}

const poll = useTimeoutPoll(
  () => {
    if (activeTab.value === "containers") {
      return refreshContainers(true).catch(() => {});
    }
    return Promise.resolve();
  },
  5000,
  { immediate: false },
);

onMounted(async () => {
  imgTaskStore.SET_ACTIVE(true);
  imgTaskStore.SET_ON_TASK_COMPLETE(() => {
    void refreshImages();
  });
  poll.resume();
  await Promise.all([
    refreshAll(),
    imgTaskStore
      .INIT()
      .catch((e) => console.error("Failed to load image tasks", e)),
  ]);
});

onBeforeUnmount(() => {
  poll.pause();
  imgTaskStore.SET_ON_TASK_COMPLETE(undefined);
  imgTaskStore.SET_ACTIVE(false);
  imgTaskStore.DISCONNECT();
});

function statusTagType(
  status: ContainerRunStatus,
): "success" | "warning" | "info" | "default" {
  switch (status) {
    case "running":
      return "success";
    case "restarting":
    case "paused":
      return "warning";
    case "creating":
    case "created":
      return "info";
    default:
      return "default";
  }
}

function isContainerActive(status: ContainerRunStatus): boolean {
  return (
    status === "running" ||
    status === "restarting" ||
    status === "paused" ||
    status === "creating" ||
    status === "created"
  );
}

function formatNetworkSummary(c: Container): string {
  const mode = c.network_mode ?? "none";
  if (mode === "none") {
    return t("container.network_mode.none");
  }
  if (mode === "veth") {
    const parts: string[] = [];
    if (c.ipv4) parts.push(frontEndStore.MASK_INFO(c.ipv4));
    if (c.host_ipv4)
      parts.push(`host: ${frontEndStore.MASK_INFO(c.host_ipv4)}`);
    return parts.length > 0 ? `veth (${parts.join(", ")})` : "veth";
  }
  const net = c.network_id ? networkMap.value.get(c.network_id) : undefined;
  const label = net
    ? `${frontEndStore.MASK_INFO(net.name)} (${net.bridge_name})`
    : frontEndStore.MASK_INFO(c.network_id) || "bridge";
  return c.ipv4 ? `${label} · ${frontEndStore.MASK_INFO(c.ipv4)}` : label;
}

function openCreateContainer() {
  editingContainer.value = null;
  showContainerModal.value = true;
}

function openEditContainer(c: Container) {
  editingContainer.value = c;
  showContainerModal.value = true;
}

function openLogs(detail: ContainerDetail) {
  logsContainerId.value = detail.container.id;
  logsContainerName.value = containerDisplayName(detail.container);
  showLogsModal.value = true;
}

function openFiles(detail: ContainerDetail) {
  filesContainerId.value = detail.container.id;
  filesContainerName.value = containerDisplayName(detail.container);
  showFilesModal.value = true;
}

async function runContainerAction(
  id: string | undefined,
  fn: (containerId: string) => Promise<void>,
) {
  if (!id || actionBusy[id]) return;
  actionBusy[id] = true;
  try {
    await fn(id);
    await handleContainerMutated(true);
  } finally {
    actionBusy[id] = false;
  }
}

async function handleStart(detail: ContainerDetail) {
  await runContainerAction(detail.container.id, async (id) => {
    await start_container(id);
    message.success(t("container.container.start_success"));
  });
}

async function handleStop(detail: ContainerDetail) {
  await runContainerAction(detail.container.id, async (id) => {
    shellStore.closeSession(id);
    await stop_container(id);
    message.success(t("container.container.stop_success"));
  });
}

async function handleRestart(detail: ContainerDetail) {
  await runContainerAction(detail.container.id, async (id) => {
    shellStore.closeSession(id);
    await restart_container(id);
    message.success(t("container.container.restart_success"));
  });
}

async function handleContainerMutated(silent = false) {
  await Promise.all([refreshContainers(silent), refreshImages()]);
}

async function handleDeleteContainer(detail: ContainerDetail) {
  const force = isContainerActive(detail.runtime.status);
  await runContainerAction(detail.container.id, async (id) => {
    shellStore.closeSession(id);
    await delete_container(id, force);
    message.success(t("container.container.delete_success"));
  });
}

function openCreateNetwork() {
  editingNetwork.value = null;
  showNetworkModal.value = true;
}

function openEditNetwork(net: ContainerNetwork) {
  editingNetwork.value = net;
  showNetworkModal.value = true;
}

async function handleDeleteNetwork(net: ContainerNetwork) {
  if (!net.id) return;
  const id = net.id;
  actionBusy[id] = true;
  try {
    await delete_container_network(id);
    message.success(t("container.network.delete_success"));
    await refreshNetworks();
  } finally {
    actionBusy[id] = false;
  }
}

function openCreateRegistry() {
  editingRegistry.value = null;
  showRegistryModal.value = true;
}

function openEditRegistry(reg: ContainerRegistry) {
  editingRegistry.value = reg;
  showRegistryModal.value = true;
}

async function handleDeleteRegistry(reg: ContainerRegistry) {
  if (!reg.id) return;
  const id = reg.id;
  actionBusy[id] = true;
  try {
    await delete_container_registry(id);
    message.success(t("container.registry.delete_success"));
    await refreshRegistries();
  } finally {
    actionBusy[id] = false;
  }
}

const registryColumns = computed<DataTableColumns<ContainerRegistry>>(() => [
  {
    title: t("container.registry.name"),
    key: "name",
    minWidth: 160,
    render(row) {
      const tags: ReturnType<typeof h>[] = [];
      if (row.has_password || row.auth_username) {
        tags.push(
          h(
            NTag,
            { size: "tiny", bordered: false, type: "info" },
            { default: () => t("container.registry.auth_saved_tag") },
          ),
        );
      }
      if (row.accept_invalid_certs) {
        tags.push(
          h(
            NTag,
            { size: "tiny", bordered: false, type: "warning" },
            { default: () => t("container.registry.insecure_tls_tag") },
          ),
        );
      }
      return h(
        NFlex,
        { align: "center", size: 6, wrap: true },
        {
          default: () => [
            h(
              NText,
              { strong: true },
              { default: () => frontEndStore.MASK_INFO(row.name) },
            ),
            ...tags,
          ],
        },
      );
    },
  },
  {
    title: t("container.registry.kind"),
    key: "kind",
    width: 120,
    render(row) {
      const isRegistry = row.kind === "registry";
      return h(
        NTag,
        {
          size: "small",
          bordered: false,
          type: isRegistry ? "info" : "success",
        },
        {
          default: () =>
            isRegistry
              ? t("container.registry.kind_registry")
              : t("container.registry.kind_mirror"),
        },
      );
    },
  },
  {
    title: t("container.registry.endpoint"),
    key: "endpoint",
    minWidth: 220,
    render(row) {
      return h(
        NFlex,
        { vertical: true, size: 2 },
        {
          default: () => [
            h(
              NText,
              { code: true },
              { default: () => frontEndStore.MASK_INFO(row.endpoint) },
            ),
            row.kind === "mirror" && row.upstream_host
              ? h(
                  NText,
                  { depth: 3, style: "font-size: 12px" },
                  {
                    default: () =>
                      `<- ${frontEndStore.MASK_INFO(row.upstream_host)}`,
                  },
                )
              : null,
          ],
        },
      );
    },
  },
  {
    title: t("container.registry.route"),
    key: "route",
    width: 190,
    render(row) {
      const route = row.route ?? { mode: "direct" as const };
      if (route.mode === "flow") {
        return h(
          NTag,
          { size: "small", bordered: false, type: "primary" },
          { default: () => `Flow ${route.flow_id}` },
        );
      }
      if (route.mode === "proxy") {
        return h(
          NFlex,
          { align: "center", size: 6, wrap: false },
          {
            default: () => [
              h(
                NTag,
                { size: "small", bordered: false, type: "warning" },
                { default: () => t("container.registry.route_proxy") },
              ),
              h(
                NText,
                { code: true, depth: 3, style: "font-size: 12px" },
                { default: () => frontEndStore.MASK_INFO(route.url) },
              ),
            ],
          },
        );
      }
      return h(
        NTag,
        { size: "small", bordered: false, type: "default" },
        { default: () => t("container.registry.route_direct") },
      );
    },
  },
  {
    title: t("container.registry.priority"),
    key: "priority",
    width: 90,
  },
  {
    title: t("container.registry.enable"),
    key: "enable",
    width: 95,
    render(row) {
      const enabled = row.enable !== false;
      return h(
        NTag,
        {
          size: "small",
          bordered: false,
          type: enabled ? "success" : "default",
        },
        {
          default: () => (enabled ? t("common.enabled") : t("common.disabled")),
        },
      );
    },
  },
  {
    title: t("common.actions"),
    key: "actions",
    width: 170,
    align: "right",
    render(row) {
      return h(
        NFlex,
        { justify: "end", size: 6 },
        {
          default: () => [
            h(
              NButton,
              {
                size: "small",
                secondary: true,
                onClick: () => openEditRegistry(row),
              },
              {
                icon: () => h(NIcon, null, { default: () => h(EditIcon) }),
                default: () => t("common.edit"),
              },
            ),
            h(
              NPopconfirm,
              {
                onPositiveClick: () => handleDeleteRegistry(row),
              },
              {
                trigger: () =>
                  h(
                    NButton,
                    {
                      size: "small",
                      type: "error",
                      secondary: true,
                      loading: row.id ? Boolean(actionBusy[row.id]) : false,
                    },
                    {
                      icon: () =>
                        h(NIcon, null, { default: () => h(TrashIcon) }),
                      default: () => t("container.actions.delete"),
                    },
                  ),
                default: () =>
                  t("container.registry.delete_confirm", {
                    name: frontEndStore.MASK_INFO(row.name),
                  }),
              },
            ),
          ],
        },
      );
    },
  },
]);

const networkColumns = computed<DataTableColumns<ContainerNetwork>>(() => [
  {
    title: t("container.network.name"),
    key: "name",
    minWidth: 140,
    render(row) {
      return frontEndStore.MASK_INFO(row.name);
    },
  },
  {
    title: t("container.network.bridge_name"),
    key: "bridge_name",
    width: 150,
    render(row) {
      return h(NText, { code: true }, { default: () => row.bridge_name });
    },
  },
  {
    title: t("container.network.gateway"),
    key: "gateway",
    width: 170,
    render(row) {
      return h(
        NText,
        { code: true },
        {
          default: () =>
            `${frontEndStore.MASK_INFO(row.gateway)}/${row.prefix}`,
        },
      );
    },
  },
  {
    title: t("container.network.enable"),
    key: "enable",
    width: 100,
    render(row) {
      const enabled = row.enable !== false;
      return h(
        NTag,
        {
          size: "small",
          bordered: false,
          type: enabled ? "success" : "default",
        },
        {
          default: () => (enabled ? t("common.enabled") : t("common.disabled")),
        },
      );
    },
  },
  {
    title: t("container.network.remark"),
    key: "remark",
    ellipsis: { tooltip: true },
    render(row) {
      return frontEndStore.MASK_INFO(row.remark);
    },
  },
  {
    title: t("common.actions"),
    key: "actions",
    width: 170,
    align: "right",
    render(row) {
      return h(
        NFlex,
        { justify: "end", size: 6 },
        {
          default: () => [
            h(
              NButton,
              {
                size: "small",
                secondary: true,
                onClick: () => openEditNetwork(row),
              },
              {
                icon: () => h(NIcon, null, { default: () => h(EditIcon) }),
                default: () => t("common.edit"),
              },
            ),
            h(
              NPopconfirm,
              {
                onPositiveClick: () => handleDeleteNetwork(row),
              },
              {
                trigger: () =>
                  h(
                    NButton,
                    {
                      size: "small",
                      type: "error",
                      secondary: true,
                      loading: row.id ? Boolean(actionBusy[row.id]) : false,
                    },
                    {
                      icon: () =>
                        h(NIcon, null, { default: () => h(TrashIcon) }),
                      default: () => t("container.actions.delete"),
                    },
                  ),
                default: () =>
                  t("container.network.delete_confirm", {
                    name: frontEndStore.MASK_INFO(row.name),
                    bridge: row.bridge_name,
                  }),
              },
            ),
          ],
        },
      );
    },
  },
]);
</script>

<template>
  <div class="page-stack">
    <n-flex vertical :size="12">
      <n-tabs :value="activeTab" @update:value="switchTab" type="line" animated>
        <template #suffix>
          <n-popover
            trigger="click"
            placement="bottom-end"
            style="width: 320px"
          >
            <template #trigger>
              <n-badge
                :value="shellStore.keptCount"
                :show="shellStore.keptCount > 0"
                :type="shellStore.unreadCount > 0 ? 'warning' : 'success'"
              >
                <n-button size="small" quaternary circle>
                  <template #icon>
                    <n-icon :component="TerminalIcon" />
                  </template>
                </n-button>
              </n-badge>
            </template>
            <n-flex vertical :size="8">
              <n-flex align="center" justify="space-between">
                <n-text strong style="font-size: 13px">
                  {{ t("container.shell.kept_title") }}
                </n-text>
                <n-button
                  v-if="shellStore.keptCount > 0"
                  size="tiny"
                  text
                  type="error"
                  @click="shellStore.closeAllSessions()"
                >
                  {{ t("container.shell.close_all") }}
                </n-button>
              </n-flex>
              <n-text
                v-if="shellStore.sessionList.length === 0"
                depth="3"
                style="font-size: 12px"
              >
                {{ t("container.shell.kept_empty") }}
              </n-text>
              <n-flex
                v-for="session in shellStore.sessionList"
                :key="session.containerId"
                align="center"
                justify="space-between"
                class="kept-shell-row"
              >
                <n-button
                  text
                  size="small"
                  style="flex: 1; justify-content: flex-start"
                  @click="
                    shellStore.openShell(
                      session.containerId,
                      session.containerName,
                    )
                  "
                >
                  <n-flex align="center" :size="6">
                    <n-tag
                      size="tiny"
                      :bordered="false"
                      :type="session.connected ? 'success' : 'default'"
                    >
                      {{ session.shell }}
                    </n-tag>
                    <n-ellipsis style="max-width: 150px">
                      {{ frontEndStore.MASK_INFO(session.containerName) }}
                    </n-ellipsis>
                  </n-flex>
                </n-button>
                <n-button
                  size="tiny"
                  quaternary
                  circle
                  type="error"
                  @click="shellStore.closeSession(session.containerId)"
                >
                  <template #icon>
                    <n-icon :component="CloseIcon" />
                  </template>
                </n-button>
              </n-flex>
            </n-flex>
          </n-popover>
        </template>

        <!-- Containers Tab -->
        <n-tab-pane
          name="containers"
          :tab="`${t('container.tabs.containers')} (${containers.length})`"
        >
          <n-flex vertical :size="12">
            <n-flex justify="space-between" align="center">
              <n-button
                type="primary"
                size="small"
                @click="openCreateContainer"
              >
                <template #icon><n-icon :component="AddIcon" /></template>
                {{ t("container.actions.create_container") }}
              </n-button>
              <n-button
                size="small"
                secondary
                :loading="loadingContainers"
                @click="refreshContainers()"
              >
                <template #icon><n-icon :component="RefreshIcon" /></template>
                {{ t("container.actions.refresh") }}
              </n-button>
            </n-flex>

            <n-spin :show="loadingContainers && containers.length === 0">
              <n-empty
                v-if="containers.length === 0"
                :description="t('container.container.empty')"
                style="padding: 48px 0"
              />
              <n-grid
                v-else
                cols="1 m:2 l:3"
                responsive="screen"
                :x-gap="12"
                :y-gap="12"
              >
                <n-grid-item
                  v-for="detail in containers"
                  :key="detail.container.id || detail.container.config.name"
                  v-bind="containerFocus.props(detail)"
                >
                  <n-card size="small" hoverable>
                    <template #header>
                      <n-flex align="center" :size="8" :wrap="false">
                        <n-ellipsis style="max-width: 180px">
                          {{
                            frontEndStore.MASK_INFO(
                              containerDisplayName(detail.container),
                            )
                          }}
                        </n-ellipsis>
                        <n-tag
                          size="small"
                          :bordered="false"
                          :type="statusTagType(detail.runtime.status)"
                        >
                          {{ t(`container.status.${detail.runtime.status}`) }}
                        </n-tag>
                        <n-tooltip v-if="detail.runtime.needs_restart">
                          <template #trigger>
                            <n-tag
                              size="small"
                              :bordered="false"
                              type="warning"
                            >
                              {{ t("container.container.needs_restart") }}
                            </n-tag>
                          </template>
                          {{ t("container.container.needs_restart_hint") }}
                        </n-tooltip>
                        <n-tag
                          v-if="detail.container.enable === false"
                          size="small"
                          :bordered="false"
                          type="default"
                        >
                          {{ t("common.disabled") }}
                        </n-tag>
                      </n-flex>
                    </template>

                    <n-descriptions
                      :column="1"
                      label-placement="left"
                      size="small"
                      :label-style="{
                        width: '76px',
                        color: 'var(--n-text-color-3)',
                      }"
                    >
                      <n-descriptions-item
                        :label="t('container.container.image')"
                      >
                        <n-ellipsis style="max-width: 240px">
                          {{
                            frontEndStore.MASK_INFO(
                              detail.container.config.image,
                            )
                          }}
                        </n-ellipsis>
                      </n-descriptions-item>
                      <n-descriptions-item
                        :label="t('container.container.network')"
                      >
                        <n-ellipsis style="max-width: 240px">
                          {{ formatNetworkSummary(detail.container) }}
                        </n-ellipsis>
                      </n-descriptions-item>
                      <n-descriptions-item
                        :label="t('container.container.restart_policy')"
                      >
                        {{
                          t(
                            `container.restart_policy.${detail.container.config.restart ?? "no"}`,
                          )
                        }}
                      </n-descriptions-item>
                      <n-descriptions-item
                        v-if="detail.runtime.pid"
                        :label="t('container.container.pid')"
                      >
                        <n-text code>{{ detail.runtime.pid }}</n-text>
                      </n-descriptions-item>
                      <n-descriptions-item
                        v-if="
                          detail.runtime.status === 'restarting' ||
                          (detail.runtime.status === 'stopped' &&
                            detail.runtime.last_exit_code != null &&
                            detail.runtime.last_exit_code !== 0)
                        "
                        :label="t('container.inspect.last_exit_code')"
                      >
                        <n-text type="warning" style="font-size: 12px">
                          {{
                            detail.runtime.status === "restarting"
                              ? t("container.container.restarting_hint", {
                                  count: detail.runtime.restart_count ?? 1,
                                  code: detail.runtime.last_exit_code ?? "?",
                                })
                              : t("container.container.last_exit_code", {
                                  code: detail.runtime.last_exit_code,
                                })
                          }}
                        </n-text>
                      </n-descriptions-item>
                      <n-descriptions-item
                        v-if="detail.runtime.last_error"
                        :label="t('container.inspect.last_error')"
                      >
                        <n-ellipsis style="max-width: 240px">
                          <n-text type="error" style="font-size: 12px">
                            {{
                              frontEndStore.MASK_INFO(detail.runtime.last_error)
                            }}
                          </n-text>
                        </n-ellipsis>
                      </n-descriptions-item>
                      <n-descriptions-item
                        v-if="detail.container.remark"
                        :label="t('container.container.remark')"
                      >
                        <n-ellipsis style="max-width: 240px">
                          {{ frontEndStore.MASK_INFO(detail.container.remark) }}
                        </n-ellipsis>
                      </n-descriptions-item>
                    </n-descriptions>

                    <template #action>
                      <n-flex justify="space-between" align="center" :size="6">
                        <n-flex :size="6">
                          <n-button
                            v-if="detail.runtime.status !== 'running'"
                            size="tiny"
                            type="success"
                            secondary
                            :loading="
                              detail.container.id
                                ? Boolean(actionBusy[detail.container.id])
                                : false
                            "
                            @click="handleStart(detail)"
                          >
                            <template #icon
                              ><n-icon :component="PlayIcon"
                            /></template>
                            {{ t("container.actions.start") }}
                          </n-button>
                          <n-button
                            v-if="
                              detail.runtime.status === 'running' ||
                              detail.runtime.status === 'restarting' ||
                              detail.runtime.status === 'paused'
                            "
                            size="tiny"
                            type="warning"
                            secondary
                            :loading="
                              detail.container.id
                                ? Boolean(actionBusy[detail.container.id])
                                : false
                            "
                            @click="handleStop(detail)"
                          >
                            <template #icon
                              ><n-icon :component="StopIcon"
                            /></template>
                            {{ t("container.actions.stop") }}
                          </n-button>
                          <n-button
                            v-if="detail.runtime.status === 'running'"
                            size="tiny"
                            secondary
                            :loading="
                              detail.container.id
                                ? Boolean(actionBusy[detail.container.id])
                                : false
                            "
                            @click="handleRestart(detail)"
                          >
                            <template #icon
                              ><n-icon :component="RestartIcon"
                            /></template>
                            {{ t("container.actions.restart") }}
                          </n-button>
                        </n-flex>

                        <n-flex :size="6">
                          <n-button
                            v-if="detail.runtime.status === 'running'"
                            size="tiny"
                            :type="
                              detail.container.id &&
                              shellStore.sessions[detail.container.id]
                                ? 'primary'
                                : 'default'
                            "
                            secondary
                            @click="openShell(detail)"
                          >
                            <template #icon>
                              <n-icon :component="TerminalIcon" />
                            </template>
                            {{ t("container.actions.shell") }}
                          </n-button>
                          <n-button
                            size="tiny"
                            secondary
                            @click="openInspect(detail)"
                          >
                            <template #icon>
                              <n-icon :component="InfoIcon" />
                            </template>
                            {{ t("container.actions.inspect") }}
                          </n-button>
                          <n-button
                            size="tiny"
                            secondary
                            @click="openFiles(detail)"
                          >
                            <template #icon>
                              <n-icon :component="ArchiveIcon" />
                            </template>
                            {{ t("container.actions.files") }}
                          </n-button>
                          <n-button
                            size="tiny"
                            secondary
                            @click="openLogs(detail)"
                          >
                            <template #icon>
                              <n-icon :component="LogsIcon" />
                            </template>
                            {{ t("container.actions.logs") }}
                          </n-button>
                          <n-button
                            size="tiny"
                            secondary
                            @click="openEditContainer(detail.container)"
                          >
                            <template #icon
                              ><n-icon :component="EditIcon"
                            /></template>
                            {{ t("common.edit") }}
                          </n-button>
                          <n-popconfirm
                            @positive-click="handleDeleteContainer(detail)"
                          >
                            <template #trigger>
                              <n-button
                                size="tiny"
                                type="error"
                                secondary
                                :loading="
                                  detail.container.id
                                    ? Boolean(actionBusy[detail.container.id])
                                    : false
                                "
                              >
                                <template #icon>
                                  <n-icon :component="TrashIcon" />
                                </template>
                              </n-button>
                            </template>
                            {{
                              isContainerActive(detail.runtime.status)
                                ? t(
                                    "container.container.force_delete_confirm",
                                    {
                                      name: frontEndStore.MASK_INFO(
                                        containerDisplayName(detail.container),
                                      ),
                                    },
                                  )
                                : t("container.container.delete_confirm", {
                                    name: frontEndStore.MASK_INFO(
                                      containerDisplayName(detail.container),
                                    ),
                                  })
                            }}
                          </n-popconfirm>
                        </n-flex>
                      </n-flex>
                    </template>
                  </n-card>
                </n-grid-item>
              </n-grid>
            </n-spin>
          </n-flex>
        </n-tab-pane>

        <!-- Networks Tab -->
        <n-tab-pane
          name="networks"
          :tab="`${t('container.tabs.networks')} (${networks.length})`"
        >
          <n-flex vertical :size="12">
            <n-flex justify="space-between" align="center">
              <n-button type="primary" size="small" @click="openCreateNetwork">
                <template #icon><n-icon :component="AddIcon" /></template>
                {{ t("container.actions.create_network") }}
              </n-button>
              <n-button
                size="small"
                secondary
                :loading="loadingNetworks"
                @click="refreshNetworks"
              >
                <template #icon><n-icon :component="RefreshIcon" /></template>
                {{ t("container.actions.refresh") }}
              </n-button>
            </n-flex>

            <n-data-table
              :columns="networkColumns"
              :data="networks"
              :row-props="networkFocus.props"
              :loading="loadingNetworks"
              :bordered="false"
              :row-key="(row: ContainerNetwork) => row.id || row.name"
            >
              <template #empty>
                <n-empty :description="t('container.network.empty')" />
              </template>
            </n-data-table>
          </n-flex>
        </n-tab-pane>

        <!-- Images Tab -->
        <n-tab-pane
          name="images"
          :tab="`${t('container.tabs.images')} (${images.length})`"
        >
          <ContainerImagePanel
            :images="images"
            :registries="registries"
            :row-props="imageFocus.props"
            :loading="loadingImages"
            @refresh="refreshImages"
          />
        </n-tab-pane>

        <!-- Registries Tab -->
        <n-tab-pane
          name="registries"
          :tab="`${t('container.tabs.registries')} (${registries.length})`"
        >
          <n-flex vertical :size="12">
            <n-flex justify="space-between" align="center">
              <n-button type="primary" size="small" @click="openCreateRegistry">
                <template #icon><n-icon :component="AddIcon" /></template>
                {{ t("container.actions.create_registry") }}
              </n-button>
              <n-button
                size="small"
                secondary
                :loading="loadingRegistries"
                @click="refreshRegistries"
              >
                <template #icon><n-icon :component="RefreshIcon" /></template>
                {{ t("container.actions.refresh") }}
              </n-button>
            </n-flex>

            <n-data-table
              :columns="registryColumns"
              :data="registries"
              :row-props="registryFocus.props"
              :loading="loadingRegistries"
              :bordered="false"
              :scroll-x="950"
              :row-key="(row: ContainerRegistry) => row.id || row.name"
            >
              <template #empty>
                <n-empty :description="t('container.registry.empty')" />
              </template>
            </n-data-table>
          </n-flex>
        </n-tab-pane>
      </n-tabs>
    </n-flex>

    <ContainerEditModal
      v-model:show="showContainerModal"
      :container="editingContainer"
      :networks="networks"
      :images="images"
      :row-props="imageFocus.props"
      @saved="handleContainerMutated()"
    />

    <ContainerLogsModal
      v-model:show="showLogsModal"
      :container-id="logsContainerId"
      :container-name="logsContainerName"
    />

    <ContainerFilesModal
      v-model:show="showFilesModal"
      :container-id="filesContainerId"
      :container-name="filesContainerName"
    />

    <ContainerNetworkEditModal
      v-model:show="showNetworkModal"
      :network="editingNetwork"
      @saved="refreshNetworks()"
    />

    <ContainerRegistryEditModal
      v-model:show="showRegistryModal"
      :registry="editingRegistry"
      @saved="refreshRegistries()"
    />

    <ContainerInspectDrawer
      v-model:show="showInspectDrawer"
      :container-id="inspectContainerId"
      :container-name="inspectContainerName"
      @updated="handleContainerMutated(true)"
    />

    <ContainerShellModal />
  </div>
</template>
