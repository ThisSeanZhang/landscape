<script setup lang="ts">
import { VueFlow, useVueFlow } from "@vue-flow/core";
import { MiniMap } from "@vue-flow/minimap";
import { useElementSize } from "@vueuse/core";
import { DevicesIcon, EyeIcon, EyeOffIcon, FitIcon } from "@/icons";
import type { RouteStatusView } from "@landscape-router/types/api/schemas";
import { useThemeVars } from "naive-ui";
import { changeColor } from "seemly";
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from "vue";
import { useI18n } from "vue-i18n";

import {
  buildLogicalTopology,
  computeLogicalLayout,
  type LogicalGraphNode,
} from "@/lib/network/logical_topology";
import { useLanTopologyStore } from "@/stores/network/lan_topology";
import { useIfaceNodeStore } from "@/stores/network/iface_node";
import { useLanDeviceStore } from "@/stores/network/lan_device";
import { useDHCPv4ConfigStore } from "@/stores/network/status_dhcp_v4";
import { useLanIPv6Store } from "@/stores/network/status_lan_ipv6";
import { useTopologyMetricsStore } from "@/stores/network/topology_metrics";
import { useWanLinkStore } from "@/stores/network/wan_link";
import LogicalDetailPanel from "./LogicalDetailPanel.vue";
import LogicalNode from "./LogicalNode.vue";

const props = defineProps<{
  routeStatus?: RouteStatusView;
}>();

const emit = defineEmits<{
  manage: [ifaceName: string];
}>();

const { t } = useI18n();
const themeVars = useThemeVars();
const lanTopology = useLanTopologyStore();
const ifaceNodeStore = useIfaceNodeStore();
const wanLinkStore = useWanLinkStore();
const topologyMetrics = useTopologyMetricsStore();
const lanDeviceStore = useLanDeviceStore();
const dhcpv4Store = useDHCPv4ConfigStore();
const lanIpv6Store = useLanIPv6Store();

onMounted(() => {
  topologyMetrics.src_ip_active = true;
});

onUnmounted(() => {
  topologyMetrics.src_ip_active = false;
});

const {
  fitView,
  onNodeClick,
  onNodesChange,
  onPaneClick,
  setCenter,
  getViewport,
} = useVueFlow({ id: "logical-topology-flow" });

const containerRef = ref<HTMLElement | null>(null);
const { width } = useElementSize(containerRef);
const isDrawerMode = computed(() => width.value > 0 && width.value < 960);

const hideMissing = ref(true);
const showClientSummary = ref(true);
const selectedNodeId = ref<string | null>(null);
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
    wanHealths: wanLinkStore.health,
    routeStatus: props.routeStatus,
    ifaceStats: topologyMetrics.iface_stats,
    srcIpStats: topologyMetrics.src_ip_stats,
    lanDevices: lanDeviceStore.devices,
    dhcpV4StatusOf: (name) => dhcpv4Store.GET_STATUS_BY_IFACE_NAME(name).value,
    lanIpv6StatusOf: (name) =>
      lanIpv6Store.GET_STATUS_BY_IFACE_NAME(name).value,
    hideMissing: hideMissing.value,
    showClientSummary: showClientSummary.value,
  }),
);

const layoutResult = computed(() =>
  computeLogicalLayout(
    graphData.value.nodes,
    graphData.value.edges,
    measuredHeights.value,
  ),
);

const nodeMap = computed(
  () => new Map(layoutResult.value.nodes.map((n) => [n.id, n])),
);

const selectedNode = computed<LogicalGraphNode | undefined>(() =>
  selectedNodeId.value ? nodeMap.value.get(selectedNodeId.value) : undefined,
);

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

function scheduleFit(force = false) {
  if (!force && !nodesInitialized.value) return;
  if (fitRafHandle !== null) {
    cancelAnimationFrame(fitRafHandle);
  }
  void nextTick(() => {
    fitRafHandle = requestAnimationFrame(() => {
      fitRafHandle = requestAnimationFrame(() => {
        fitRafHandle = null;
        void fitView({ padding: 0.16, duration: 200, maxZoom: 1.05 });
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
  scheduleFit(true);
}

watch(
  structureSignature,
  (sig) => {
    if (!sig) return;
    if (selectedNodeId.value && !nodeMap.value.has(selectedNodeId.value)) {
      selectedNodeId.value = null;
    }
    fitIfReady();
  },
  { immediate: true },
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
  selectedNodeId.value = node.id;
});

onPaneClick(() => {
  selectedNodeId.value = null;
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
  "--lt-bg-soft": changeColor(themeVars.value.cardColor, { alpha: 0.98 }),
  "--lt-accent": changeColor(themeVars.value.primaryColor, { alpha: 0.14 }),
  "--lt-accent-soft": changeColor(themeVars.value.infoColor, { alpha: 0.08 }),
  "--lt-wan": themeVars.value.warningColor,
  "--lt-lan": themeVars.value.infoColor,
  "--lt-muted": themeVars.value.textColor3,
  "--lt-border": themeVars.value.borderColor,
  "--lt-card": changeColor(themeVars.value.cardColor, { alpha: 0.94 }),
}));
</script>

<template>
  <div ref="containerRef" class="logical-shell" :style="flowStyle">
    <VueFlow
      id="logical-topology-flow"
      class="logical-flow"
      :nodes="flowNodes"
      :edges="flowEdges"
      :nodes-draggable="false"
      :nodes-connectable="false"
      :elements-selectable="false"
      :zoom-on-scroll="false"
      :fit-view-on-init="false"
      :min-zoom="0.25"
      :max-zoom="1.5"
      :pane-click-distance="4"
      @nodes-initialized="handleNodesInitialized"
    >
      <template #node-logical="nodeProps">
        <LogicalNode
          :data="nodeProps.data.node"
          :width="nodeProps.data.width"
          :selected="selectedNodeId === nodeProps.id"
          :dimmed="Boolean(highlightedIds && !highlightedIds.has(nodeProps.id))"
        />
      </template>

      <!-- Floating Toolbar -->
      <div class="logical-toolbar nopan nowheel">
        <n-tooltip trigger="hover">
          <template #trigger>
            <n-button size="small" secondary @click="scheduleFit(true)">
              <template #icon><n-icon :component="FitIcon" /></template>
            </n-button>
          </template>
          {{ t("topology.fit_view") }}
        </n-tooltip>

        <n-tooltip trigger="hover">
          <template #trigger>
            <n-button
              size="small"
              :type="hideMissing ? 'primary' : 'default'"
              secondary
              @click="hideMissing = !hideMissing"
            >
              <template #icon>
                <n-icon :component="hideMissing ? EyeIcon : EyeOffIcon" />
              </template>
              {{
                hideMissing
                  ? t("topology.logical.show_missing")
                  : t("topology.logical.hide_missing")
              }}
            </n-button>
          </template>
          {{ t("topology.logical.toggle_missing_hint") }}
        </n-tooltip>

        <n-tooltip trigger="hover">
          <template #trigger>
            <n-button
              size="small"
              :type="showClientSummary ? 'primary' : 'default'"
              secondary
              @click="showClientSummary = !showClientSummary"
            >
              <template #icon><n-icon :component="DevicesIcon" /></template>
              {{ t("topology.logical.toggle_clients") }}
            </n-button>
          </template>
          {{ t("topology.logical.toggle_clients_hint") }}
        </n-tooltip>
      </div>

      <MiniMap
        v-if="!isDrawerMode"
        class="logical-minimap"
        position="bottom-left"
        :width="176"
        :height="108"
        :mask-border-radius="10"
        :mask-color="miniMapMaskColor"
        :mask-stroke-color="miniMapMaskStrokeColor"
        :mask-stroke-width="1.25"
        :node-color="miniMapNodeColor"
        :node-border-radius="6"
        :pannable="true"
        :zoomable="false"
        @click="handleMiniMapClick"
      />

      <transition name="logical-panel">
        <aside
          v-if="selectedNode && !isDrawerMode"
          class="logical-side-panel nopan nowheel"
        >
          <LogicalDetailPanel
            :node="selectedNode.data"
            @close="selectedNodeId = null"
            @manage="emit('manage', $event)"
          />
        </aside>
      </transition>

      <n-drawer
        v-if="isDrawerMode"
        :show="Boolean(selectedNode)"
        placement="right"
        :width="340"
        @update:show="(v: boolean) => !v && (selectedNodeId = null)"
      >
        <LogicalDetailPanel
          v-if="selectedNode"
          :node="selectedNode.data"
          in-drawer
          @close="selectedNodeId = null"
          @manage="emit('manage', $event)"
        />
      </n-drawer>
    </VueFlow>
  </div>
</template>

<style>
@import "@vue-flow/core/dist/style.css";
@import "@vue-flow/core/dist/theme-default.css";
@import "@vue-flow/minimap/dist/style.css";
</style>

<style scoped>
.logical-shell {
  position: relative;
  width: 100%;
  height: 100%;
  min-height: 580px;
}

.logical-flow {
  box-sizing: border-box;
  width: 100%;
  height: 100%;
  min-height: 580px;
  border-radius: 18px;
  border: 1px solid var(--lt-border);
  background:
    radial-gradient(circle at top left, var(--lt-accent), transparent 24%),
    radial-gradient(
      circle at bottom right,
      var(--lt-accent-soft),
      transparent 26%
    ),
    linear-gradient(180deg, var(--lt-bg), var(--lt-bg-soft));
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
  top: 16px;
  left: 16px;
  z-index: 6;
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  padding: 6px 8px;
  border-radius: 12px;
  border: 1px solid var(--lt-border);
  background: var(--lt-card);
  backdrop-filter: blur(8px);
}

.logical-flow :deep(.logical-minimap) {
  background: var(--lt-card);
  border: 1px solid var(--lt-border);
  border-radius: 14px;
  overflow: hidden;
}

.logical-side-panel {
  position: absolute;
  z-index: 6;
  top: 16px;
  right: 16px;
  bottom: 16px;
  width: 360px;
}

.logical-panel-enter-active,
.logical-panel-leave-active {
  transition:
    transform 0.2s ease,
    opacity 0.2s ease;
}

.logical-panel-enter-from,
.logical-panel-leave-to {
  opacity: 0;
  transform: translateX(12px);
}
</style>
