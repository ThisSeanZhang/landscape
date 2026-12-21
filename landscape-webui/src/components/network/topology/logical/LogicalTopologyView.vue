<script setup lang="ts">
import { useRouteFocus } from "@/composables/useRouteFocus";
import { VueFlow, useVueFlow } from "@vue-flow/core";
import { MiniMap } from "@vue-flow/minimap";
import {
  useElementSize,
  useEventListener,
  useLocalStorage,
} from "@vueuse/core";
import { DevicesIcon, FitIcon, TopologyIcon } from "@/icons";
import { useThemeVars } from "naive-ui";
import { changeColor } from "seemly";
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from "vue";
import { useI18n } from "vue-i18n";

import {
  buildLogicalTopology,
  computeLogicalLayout,
  formatDeviceName,
  type LogicalNodeData,
} from "@/lib/network/logical_topology";
import { useLanTopologyStore } from "@/stores/network/lan_topology";
import { useIfaceNodeStore } from "@/stores/network/iface_node";
import { useLanDeviceStore } from "@/stores/network/lan_device";
import { useDHCPv4ConfigStore } from "@/stores/network/status_dhcp_v4";
import { useLanIPv6Store } from "@/stores/network/status_lan_ipv6";
import { useTopologyMetricsStore } from "@/stores/network/topology_metrics";
import { useRouteWanConfigStore } from "@/stores/network/status_route_wan";
import { useWanLinkStore } from "@/stores/network/wan_link";
import LogicalDetailPanel from "./LogicalDetailPanel.vue";
import ServiceEditor from "../ServiceEditor.vue";
import type { ServiceEditorKey } from "@/lib/network/services";
import type { WanLink } from "@/lib/network/wan/wan_link";
import LogicalNode from "./LogicalNode.vue";

const props = defineProps<{ dashboard?: boolean; ready?: boolean }>();

const { t } = useI18n();
const themeVars = useThemeVars();
const lanTopology = useLanTopologyStore();
const ifaceNodeStore = useIfaceNodeStore();
const wanLinkStore = useWanLinkStore();
const wrStore = useRouteWanConfigStore();
const topologyMetrics = useTopologyMetricsStore();
const lanDeviceStore = useLanDeviceStore();
const dhcpv4Store = useDHCPv4ConfigStore();
const lanIpv6Store = useLanIPv6Store();

const showInactiveNetworks = props.dashboard
  ? useLocalStorage("dashboard.topology.showInactiveNetworks", false)
  : ref(true);
const showAllClients = props.dashboard
  ? useLocalStorage("dashboard.topology.showAllClients", false)
  : ref(true);
const visibleClientIds = computed(() =>
  props.dashboard && !showAllClients.value
    ? lanDeviceStore.dashboardEntryIds
    : undefined,
);
const showClientSummary = computed(
  () => showAllClients.value || !!visibleClientIds.value?.size,
);
const clientLabel = computed(() =>
  props.dashboard
    ? t("topology.logical.show_all_devices")
    : t("topology.logical.toggle_clients"),
);
onMounted(() => {
  topologyMetrics.src_ip_active = showClientSummary.value;
});
watch(showClientSummary, (visible) => {
  topologyMetrics.src_ip_active = visible;
  if (visible) void topologyMetrics.UPDATE_INFO();
});

onUnmounted(() => {
  if (fitRafHandle !== null) cancelAnimationFrame(fitRafHandle);
  topologyMetrics.src_ip_active = false;
});

const {
  fitView,
  onNodeClick,
  onNodesChange,
  onPaneClick,
  setCenter,
  getViewport,
  setViewport,
} = useVueFlow({ id: "logical-topology-flow" });

const containerRef = ref<HTMLElement | null>(null);
const { width, height } = useElementSize(containerRef);
const surfaceRef = ref<HTMLElement>();

const compact = computed(() => width.value > 0 && width.value < 760);
const editing = ref<{ service: ServiceEditorKey; link: WanLink }>();
function openEditor(service: ServiceEditorKey, link: WanLink) {
  editing.value = { service, link };
}
const focus = useRouteFocus(["entry", "link", "lan", "node"]);
const localNode = ref<string | null>(null);
const localEntry = ref<string>();
const measuredHeights = ref<Map<string, number>>(new Map());
const nodesInitialized = ref(false);
const lastFittedSignature = ref<string | null>(null);
let fitRafHandle: number | null = null;

const graphData = computed(() =>
  buildLogicalTopology({
    devs: ifaceNodeStore.net_devs,
    topology: lanTopology.snapshot ?? { networks: [], members: [] },
    svis: lanTopology.status?.svis,
    wanLinks: wanLinkStore.links,
    wanStatuses: wanLinkStore.status,
    deviceLoadState: ifaceNodeStore.loadState,
    statusLoadState: wanLinkStore.statusLoadState,
    wrLoadState: wrStore.loadState,
    wrStatuses: wrStore.status,
    wanHealths: wanLinkStore.health,
    routeStatus: wanLinkStore.routeStatus,
    ifaceStats: topologyMetrics.iface_stats,
    srcIpStats: showClientSummary.value
      ? topologyMetrics.src_ip_stats
      : undefined,
    lanDevices: lanDeviceStore.devicesWithInterfaces,
    dhcpV4StatusOf: (name) => dhcpv4Store.GET_STATUS_BY_IFACE_NAME(name).value,
    lanIpv6StatusOf: (name) =>
      lanIpv6Store.GET_STATUS_BY_IFACE_NAME(name).value,
    showClientSummary: showClientSummary.value,
    visibleClientIds: visibleClientIds.value,
    hideInactiveNetworks: !showInactiveNetworks.value,
  }),
);

const layoutResult = computed(() =>
  computeLogicalLayout(
    graphData.value.nodes,
    graphData.value.edges,
    measuredHeights.value,
  ),
);

// Keep each network and its clients together in the narrow-screen list.
const compactNodes = computed(() => {
  const { nodes } = graphData.value;
  return nodes
    .filter((n) => n.column !== 3)
    .flatMap((n) =>
      n.column === 2
        ? [n, ...nodes.filter((child) => child.parentId === n.id)]
        : [n],
    );
});

const nodeMap = computed(
  () => new Map(layoutResult.value.nodes.map((n) => [n.id, n])),
);

// Client cards become a group above the aggregation threshold. Keep links
// independent of that layout and resolve the current card by entry ID.
const selectedNodeId = computed(() => {
  if (props.dashboard) return localNode.value;
  const id = focus.id.value;
  if (!id) return null;
  const nodes = nodeMap.value;
  switch (focus.key.value) {
    case "entry":
      for (const { id: nodeId, data } of nodes.values()) {
        if (data.kind === "lan_client" && data.device.entry_id === id)
          return nodeId;
        if (
          data.kind === "lan_clients" &&
          data.devices.some((d) => d.entry_id === id)
        )
          return nodeId;
      }
      return null;
    case "link":
      return nodes.get("wan:" + id)?.id ?? null;
    case "lan":
      return nodes.get("lan:" + id)?.id ?? null;
    default:
      return nodes.get(id)?.id ?? null;
  }
});
const selectedEntry = computed(() =>
  props.dashboard
    ? localEntry.value
    : focus.key.value === "entry"
      ? focus.id.value
      : undefined,
);

watch(
  [focus.key, focus.id],
  ([key]) => {
    if (!props.dashboard && key === "entry") showAllClients.value = true;
  },
  { immediate: true },
);

watch(
  [() => props.ready, focus.id, selectedNodeId],
  ([ready, id, node]) => {
    if (!props.dashboard && ready && id && !node) focus.missing();
  },
  { immediate: true, flush: "post" },
);

const detail = computed<LogicalNodeData | undefined>(() => {
  const data = selectedNodeId.value
    ? nodeMap.value.get(selectedNodeId.value)?.data
    : undefined;
  if (data?.kind !== "lan_clients" || !selectedEntry.value) return data;
  const device = data.devices.find(
    (dev) => dev.entry_id === selectedEntry.value,
  );
  if (!device) return data;
  return {
    kind: "lan_client",
    device,
    title: formatDeviceName(device),
    parentLanName: data.parentLanName,
    online: device.online,
    speed: data.speedByEntryId[device.entry_id],
  };
});

function selectNode(id: string | null, entry?: string) {
  if (props.dashboard) {
    localEntry.value = entry;
    localNode.value = id;
    return;
  }
  if (!id) return focus.clear();
  const data = nodeMap.value.get(id)?.data;
  if (data?.kind === "wan_link") focus.set({ link: data.link.id });
  else if (data?.kind === "lan_network") focus.set({ lan: data.networkId });
  else if (data?.kind === "lan_client")
    focus.set({ entry: data.device.entry_id });
  else if (entry) focus.set({ entry });
  else focus.set({ node: id });
}

function toggleClients() {
  if (
    showAllClients.value &&
    (detail.value?.kind === "lan_client" ||
      detail.value?.kind === "lan_clients")
  )
    selectNode(null);
  showAllClients.value = !showAllClients.value;
}

useEventListener("keydown", (event) => {
  if (event.key === "Escape" && !editing.value && selectedNodeId.value)
    selectNode(null);
});

// Use the rendered bounds so opening a panel never changes the graph's zoom.
function revealSelection() {
  const panel = containerRef.value
    ?.querySelector(".logical-side-panel")
    ?.getBoundingClientRect();
  const card = containerRef.value
    ?.querySelector(".logical-node.is-selected")
    ?.getBoundingClientRect();
  if (!panel || !card) return;
  if (compact.value && surfaceRef.value) {
    const list = surfaceRef.value;
    const top = list.getBoundingClientRect().top;
    list.scrollTop += Math.min(
      card.top - top,
      Math.max(0, card.bottom - panel.top + 8),
    );
    return;
  }
  const map = surfaceRef.value?.getBoundingClientRect();
  if (
    map &&
    (card.left < map.left ||
      card.top < map.top ||
      card.bottom > map.bottom ||
      card.left > map.right)
  ) {
    const viewport = getViewport();
    void setViewport(
      {
        ...viewport,
        x: viewport.x + (map.left + panel.left - card.left - card.right) / 2,
        y: viewport.y + (map.top + map.bottom - card.top - card.bottom) / 2,
      },
      { duration: 160 },
    );
    return;
  }
  if (card.top >= panel.bottom || card.bottom <= panel.top) return;
  const dx = Math.min(0, panel.left - 12 - card.right);
  if (dx < 0) {
    const viewport = getViewport();
    void setViewport({ ...viewport, x: viewport.x + dx }, { duration: 160 });
  }
}

watch([selectedNodeId, selectedEntry, compact], revealSelection, {
  flush: "post",
});

const highlightedIds = computed(() => {
  if (!selectedNodeId.value) return undefined;
  const set = new Set<string>([selectedNodeId.value]);
  for (const edge of layoutResult.value.edges) {
    if (edge.source === selectedNodeId.value) set.add(edge.target);
    if (edge.target === selectedNodeId.value) set.add(edge.source);
  }
  return set;
});

const flowNodes = computed(() =>
  layoutResult.value.nodes.map((node) => ({
    id: node.id,
    type: "logical",
    position: node.position,
    draggable: false,
    selectable: false,
    connectable: false,
    data: {
      node: node.data,
      width: node.width,
    },
  })),
);

const flowEdges = computed(() => {
  const highlighted = highlightedIds.value;
  return layoutResult.value.edges.map((edge) => {
    const dimmed =
      highlighted &&
      (!highlighted.has(edge.source) || !highlighted.has(edge.target));
    return {
      id: edge.id,
      source: edge.source,
      target: edge.target,
      type: "default",
      animated: edge.animated,
      class: [
        `edge-tone-${edge.tone}`,
        edge.active ? "is-active" : "is-inactive",
        dimmed ? "is-dimmed" : "",
      ]
        .filter(Boolean)
        .join(" "),
    };
  });
});

function scheduleFit(mode: "readable" | "overview" = "readable") {
  if (compact.value || !nodesInitialized.value) return;
  if (fitRafHandle !== null) {
    cancelAnimationFrame(fitRafHandle);
  }
  void nextTick(() => {
    fitRafHandle = requestAnimationFrame(() => {
      fitRafHandle = requestAnimationFrame(() => {
        fitRafHandle = null;
        void fitView({
          padding: 0.08,
          duration: 200,
          minZoom: mode === "readable" ? 0.9 : undefined,
          maxZoom: 1.05,
        }).then(revealSelection);
      });
    });
  });
}

// Fit when node structure changes (not on metric ticks), once nodes are measured.
const structureSignature = computed(() =>
  graphData.value.nodes.map((n) => n.id).join("|"),
);

function allNodesMeasured() {
  const nodes = graphData.value.nodes;
  return (
    nodes.length > 0 && nodes.every((n) => measuredHeights.value.has(n.id))
  );
}

function fitIfReady() {
  const sig = structureSignature.value;
  if (!sig || !nodesInitialized.value) return;
  if (lastFittedSignature.value === sig) return;
  if (!allNodesMeasured()) return;
  lastFittedSignature.value = sig;
  scheduleFit();
}

function handleNodesInitialized() {
  nodesInitialized.value = true;
  lastFittedSignature.value = structureSignature.value;
  scheduleFit();
}

watch(
  structureSignature,
  (sig) => {
    if (!sig) return;
    if (
      props.dashboard &&
      selectedNodeId.value &&
      !nodeMap.value.has(selectedNodeId.value)
    ) {
      selectNode(null);
    }
    fitIfReady();
  },
  { immediate: true },
);

watch(
  [width, height],
  () => {
    if (compact.value) revealSelection();
    else scheduleFit();
  },
  { flush: "post" },
);

onNodesChange((changes) => {
  let changed = false;
  const next = new Map(measuredHeights.value);
  for (const change of changes) {
    if (change.type !== "dimensions" || !change.dimensions?.height) continue;
    const prev = next.get(change.id);
    if (prev === undefined || Math.abs(prev - change.dimensions.height) > 1) {
      next.set(change.id, change.dimensions.height);
      changed = true;
    }
  }
  if (changed) {
    measuredHeights.value = next;
    fitIfReady();
  }
});

onNodeClick(({ node }) => {
  selectNode(node.id);
});

onPaneClick(() => {
  selectNode(null);
});

function handleMiniMapClick(params: { position: { x: number; y: number } }) {
  const vp = getViewport();
  void setCenter(params.position.x, params.position.y, {
    duration: 180,
    zoom: vp.zoom,
  });
}

function miniMapNodeColor(node: any) {
  const kind = node?.data?.node?.kind;
  if (kind === "wan_link")
    return changeColor(themeVars.value.warningColor, { alpha: 0.88 });
  if (kind === "router")
    return changeColor(themeVars.value.primaryColor, { alpha: 0.9 });
  if (kind === "lan_network")
    return changeColor(themeVars.value.infoColor, { alpha: 0.85 });
  return changeColor(themeVars.value.textColor3, { alpha: 0.65 });
}

const miniMapMaskColor = computed(() =>
  changeColor(themeVars.value.primaryColor, { alpha: 0.08 }),
);
const miniMapMaskStrokeColor = computed(() =>
  changeColor(themeVars.value.primaryColor, { alpha: 0.4 }),
);
const flowStyle = computed(() => ({
  "--lt-bg": changeColor(themeVars.value.bodyColor, { alpha: 0.98 }),
  "--lt-wan": themeVars.value.warningColor,
  "--lt-lan": themeVars.value.infoColor,
  "--lt-muted": themeVars.value.textColor3,
  "--lt-border": themeVars.value.borderColor,
  "--lt-card": changeColor(themeVars.value.cardColor, { alpha: 0.94 }),
}));
</script>

<template>
  <div
    ref="containerRef"
    class="logical-canvas"
    :class="{ compact, dashboard }"
    :style="flowStyle"
  >
    <div
      ref="surfaceRef"
      :class="
        compact ? ['logical-list', { 'has-detail': detail }] : 'logical-map'
      "
      @click.self="selectNode(null)"
    >
      <div class="logical-toolbar">
        <n-button
          v-if="!compact"
          size="small"
          secondary
          :aria-label="t('topology.fit_view')"
          :title="t('topology.fit_view')"
          @click="scheduleFit('overview')"
        >
          <template #icon><n-icon :component="FitIcon" /></template>
        </n-button>
        <n-button
          v-if="dashboard"
          size="small"
          :type="showInactiveNetworks ? 'primary' : 'default'"
          secondary
          :aria-pressed="showInactiveNetworks"
          :aria-label="t('topology.logical.show_inactive_networks')"
          :title="t('topology.logical.show_inactive_networks')"
          @click="showInactiveNetworks = !showInactiveNetworks"
        >
          <template v-if="!compact" #icon
            ><n-icon :component="TopologyIcon"
          /></template>
          {{ t("topology.logical.show_inactive_networks") }}
        </n-button>
        <n-button
          size="small"
          :type="showAllClients ? 'primary' : 'default'"
          secondary
          :aria-pressed="showAllClients"
          :aria-label="clientLabel"
          :title="
            dashboard ? clientLabel : t('topology.logical.toggle_clients_hint')
          "
          @click="toggleClients"
        >
          <template v-if="!dashboard || !compact" #icon
            ><n-icon :component="DevicesIcon"
          /></template>
          <template v-if="dashboard || !compact">{{ clientLabel }}</template>
        </n-button>
      </div>
      <template v-if="compact">
        <div
          v-for="node in compactNodes"
          :key="node.id"
          class="logical-list__item"
          :class="{ 'is-client': node.column === 3 }"
          role="button"
          tabindex="0"
          @click="selectNode(node.id)"
          @keydown.enter.prevent="selectNode(node.id)"
          @keydown.space.prevent="selectNode(node.id)"
        >
          <LogicalNode
            @edit="openEditor"
            :data="node.data"
            @client="selectNode(node.id, $event)"
            :selected="selectedNodeId === node.id"
          />
        </div>
      </template>
      <VueFlow
        v-else
        id="logical-topology-flow"
        class="logical-flow"
        :nodes="flowNodes"
        :edges="flowEdges"
        :nodes-draggable="false"
        :nodes-focusable="false"
        :nodes-connectable="false"
        :elements-selectable="false"
        :zoom-on-scroll="true"
        :fit-view-on-init="false"
        :min-zoom="0.25"
        :max-zoom="1.5"
        :pane-click-distance="4"
        @nodes-initialized="handleNodesInitialized"
      >
        <template #node-logical="nodeProps">
          <LogicalNode
            @edit="openEditor"
            :data="nodeProps.data.node"
            role="button"
            tabindex="0"
            @keydown.enter.prevent="selectNode(nodeProps.id)"
            @keydown.space.prevent="selectNode(nodeProps.id)"
            @client="selectNode(nodeProps.id, $event)"
            :width="nodeProps.data.width"
            :selected="selectedNodeId === nodeProps.id"
            :dimmed="
              Boolean(highlightedIds && !highlightedIds.has(nodeProps.id))
            "
          />
        </template>

        <MiniMap
          v-if="width >= 1080 && !detail && flowNodes.length > 10"
          class="logical-minimap"
          position="bottom-left"
          :width="176"
          :height="108"
          :mask-border-radius="6"
          :mask-color="miniMapMaskColor"
          :mask-stroke-color="miniMapMaskStrokeColor"
          :mask-stroke-width="1.25"
          :node-color="miniMapNodeColor"
          :node-border-radius="6"
          :pannable="true"
          :zoomable="false"
          @click="handleMiniMapClick"
        />
      </VueFlow>
    </div>
    <ServiceEditor
      v-if="editing"
      :service="editing.service"
      :link="editing.link"
      :iface-name="editing.link.section_iface_name()"
      @close="editing = undefined"
    />
    <LogicalDetailPanel
      v-if="detail && selectedNodeId"
      class="logical-side-panel"
      :key="selectedEntry ?? selectedNodeId"
      :node="detail"
      @close="selectNode(null)"
      @client="selectNode(selectedNodeId, $event)"
    />
  </div>
</template>

<style>
@import "@vue-flow/core/dist/style.css";
@import "@vue-flow/core/dist/theme-default.css";
@import "@vue-flow/minimap/dist/style.css";
</style>

<style scoped>
.logical-canvas {
  position: relative;
  isolation: isolate;
  width: 100%;
  min-height: 0;
  min-width: 0;
  --panel-height: min(60%, 360px);
}
.logical-map {
  height: 100%;
}
.logical-flow {
  height: 100%;
  box-sizing: border-box;
  border-radius: 3px;
  border: 1px solid var(--lt-border);
  background: var(--lt-bg);
}

.logical-list {
  position: relative;
  height: 100%;
  box-sizing: border-box;
  overflow: auto;
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 2px;
}
.logical-list.has-detail::after {
  content: "";
  flex: 0 0 calc(var(--panel-height) + 16px);
}
.logical-canvas:not(.dashboard)
  .logical-toolbar
  + .logical-list__item
  :deep(.logical-node__header) {
  padding-left: 46px;
}
.logical-list__item.is-client {
  margin-left: 24px;
}
.logical-list__item:focus-visible,
.logical-flow :deep(.logical-node:focus-visible) {
  outline: 2px solid var(--lt-lan);
  border-radius: 6px;
}

.logical-flow :deep(.vue-flow__node-logical) {
  background: transparent;
  border: none;
  box-shadow: none;
  padding: 0;
}

.logical-flow :deep(.vue-flow__edge-path) {
  stroke-width: 2;
  stroke: var(--lt-muted);
  transition: opacity 0.18s ease;
}

.logical-flow
  :deep(.vue-flow__edge.edge-tone-wan:not(.is-active) .vue-flow__edge-path) {
  stroke-dasharray: 4 5;
}

.logical-flow
  :deep(.vue-flow__edge.edge-tone-wan.is-active .vue-flow__edge-path) {
  stroke: var(--lt-wan);
  stroke-width: 2.2;
}

.logical-flow
  :deep(.vue-flow__edge.edge-tone-lan.is-active .vue-flow__edge-path) {
  stroke: var(--lt-lan);
  stroke-width: 2.2;
}

.logical-flow :deep(.vue-flow__edge.is-inactive .vue-flow__edge-path) {
  opacity: 0.22;
  stroke-width: 1.5;
}

.logical-flow :deep(.vue-flow__edge.is-dimmed .vue-flow__edge-path) {
  opacity: 0.14;
}

.logical-toolbar {
  position: absolute;
  top: 12px;
  left: 12px;
  z-index: 6;
  display: flex;
  gap: 4px;
  border-radius: 4px;
  background: var(--lt-card);
}
.compact .logical-toolbar {
  top: 18px;
  left: 14px;
}

.dashboard.compact .logical-toolbar {
  position: static;
  align-self: flex-start;
  flex-wrap: wrap;
  background: transparent;
}

.logical-flow :deep(.logical-minimap) {
  background: var(--lt-card);
  border: 1px solid var(--lt-border);
  border-radius: 6px;
  overflow: hidden;
}

.logical-side-panel {
  position: absolute;
  z-index: 10;
  top: 12px;
  right: 12px;
  width: clamp(300px, 32%, 380px);
  max-height: calc(100% - 24px);
}
.compact .logical-side-panel {
  inset: auto 4px 4px;
  width: auto;
  max-height: var(--panel-height);
}
</style>
