<script setup lang="ts">
import { CloseIcon } from "@/icons";
import { lanEditorKey } from "./lan/useLanEditor";
import LanIfaceEditor from "./lan/LanIfaceEditor.vue";
import { isLanIface } from "@/lib/network/lan";
import { externalBridgePorts, isBridge } from "@/lib/network/physical_topology";
import {
  healthFamilies,
  wanCaption,
  wanLinkEnabled,
} from "@/lib/network/wan/wan_link";
import InterfaceServices from "./InterfaceServices.vue";
import WanLinkRename from "./WanLinkRename.vue";
import IfaceChangeZone from "@/components/network/iface/IfaceChangeZone.vue";
import IfaceCpuSoftBalance from "@/components/network/iface/IfaceCpuSoftBalance.vue";
import IfaceDisableGuardModal from "@/components/network/iface/IfaceDisableGuardModal.vue";
import {
  add_controller,
  change_iface_boot_status,
  change_iface_status,
  create_dev,
  delete_bridge,
  delete_iface,
  delete_vlan,
} from "@/api/network";
import { get_wan_link_runtime_status } from "@/api/network/services/wan_link";
import { isContainerBridge, NetDev } from "@/lib/network/dev";
import {
  formatHealthRuntime,
  formatPdRuntime,
  formatServiceStatus,
  formatPortalRuntime,
  formatWanIpv4Runtime,
  upstreamDnsRows,
  type RuntimeDisplay,
  type RuntimeMask,
  type RuntimeT,
} from "@/lib/network/wan/wan_runtime";
import { IfaceZoneType } from "@landscape-router/types/api/schemas";
import type {
  PdLease,
  WanLinkSectionsSnapshot,
} from "@landscape-router/types/api/schemas";
import {
  canManageBridgeAttachment,
  getBridgeAttachIssue,
} from "@/lib/network/topology";
import { ServiceExhibitSwitch } from "@/lib/network/services";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import { useIfaceNodeStore } from "@/stores/network/iface_node";
import { useWanLinkStore } from "@/stores/network/wan_link";
import { useDialog, useMessage, useThemeVars } from "naive-ui";
import { changeColor } from "seemly";
import { computed, inject, onUnmounted, ref, watch } from "vue";
import { useI18n } from "vue-i18n";

const props = defineProps<{
  node: NetDev;
  inDrawer?: boolean;
  linkId?: string;
  deviceOnly?: boolean;
}>();

const emit = defineEmits(["close"]);

const { t } = useI18n();
const dialog = useDialog();
const message = useMessage();
const frontEndStore = useFrontEndStore();
const ifaceNodeStore = useIfaceNodeStore();
const lanEditor = inject(lanEditorKey, null);
const themeVars = useThemeVars();
const show_zone_change = ref(false);
const show_cpu_balance_btn = ref(false);
const delete_loading = ref(false);
const selected_bridge_ifindex = ref<number | null>(null);
const disable_guard_modal = ref<InstanceType<
  typeof IfaceDisableGuardModal
> | null>(null);

watch(
  () => props.node.index,
  () => {
    selected_bridge_ifindex.value = null;
  },
  { immediate: true },
);

const show_switch = computed(() => new ServiceExhibitSwitch(props.node));

const wanLinkStore = useWanLinkStore();
const node_link = computed(() =>
  props.deviceOnly
    ? undefined
    : props.linkId
      ? wanLinkStore.byId.get(props.linkId)
      : wanLinkStore.RESOLVE_NODE_LINK(props.node.name).value,
);

const linkState = computed(() => {
  const link = node_link.value;
  if (!link) return;
  if (!wanLinkEnabled(link))
    return { label: t("common.disabled"), tone: "default" } as const;
  const state = wanLinkStore.status.get(link.id)?.state;
  if (!state) return;
  const states = {
    running: { label: t("common.running"), tone: "success" },
    starting: { label: t("common.starting"), tone: "warning" },
    degraded: { label: t("topology.panel.degraded"), tone: "warning" },
    failed: { label: t("common.failed"), tone: "error" },
    stop: { label: t("common.stopped"), tone: "default" },
    idle: { label: t("topology.panel.runtime_not_running"), tone: "default" },
  } as const;
  return states[state];
});

const runtime_snapshot = ref<WanLinkSectionsSnapshot | undefined>(undefined);
const runtime_state = ref<"pending" | "ok" | "not_running" | "unavailable">(
  "pending",
);
let runtime_timer: ReturnType<typeof setInterval> | undefined;

const runtime_rt: RuntimeT = (key, params) => t(key, params ?? {});
const runtime_mask: RuntimeMask = (value) =>
  frontEndStore.MASK_INFO(value) || value;

async function refresh_runtime_status(link_id: string) {
  try {
    const snapshot = await get_wan_link_runtime_status(link_id);
    if (node_link.value?.id !== link_id) {
      return;
    }
    runtime_snapshot.value = snapshot;
    runtime_state.value = "ok";
  } catch (err) {
    if (node_link.value?.id !== link_id) {
      return;
    }
    runtime_state.value =
      (err as { error_id?: string })?.error_id === "service.config_not_found"
        ? "not_running"
        : "unavailable";
  }
}

watch(
  () => node_link.value?.id,
  (link_id) => {
    if (runtime_timer !== undefined) {
      clearInterval(runtime_timer);
      runtime_timer = undefined;
    }
    runtime_snapshot.value = undefined;
    runtime_state.value = "pending";
    if (link_id !== undefined) {
      void refresh_runtime_status(link_id);
      runtime_timer = setInterval(
        () => void refresh_runtime_status(link_id),
        2000,
      );
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  if (runtime_timer !== undefined) {
    clearInterval(runtime_timer);
  }
});

function deviceKindText(kind: NetDev["dev_kind"]): string | undefined {
  if (kind === null || kind === undefined) {
    return undefined;
  }
  const text = typeof kind === "string" ? kind : kind.other;
  return text === "" || text === "unknow" ? undefined : text;
}

const device_type_label = computed(() => {
  const type = displayValue(props.node.dev_type);
  const kind = deviceKindText(props.node.dev_kind);
  if (kind === undefined || kind === type) {
    return type;
  }
  return `${type}/${kind}`;
});

interface RuntimeRow {
  label: string;
  display: RuntimeDisplay;
  details?: string[];
  time?: number;
  time_label?: string;
}

function v4_lease_secs(rt: WanLinkSectionsSnapshot["v4"]): number | undefined {
  if (rt.t === "dhcp" && "bound" in rt) {
    return rt.bound.lease_secs;
  }
  return undefined;
}

function v4_connected_secs(
  rt: WanLinkSectionsSnapshot["v4"],
): number | undefined {
  let connected_at: number | undefined;
  if (rt.t === "pppoe" && "online" in rt) {
    connected_at = rt.online.connected_at;
  } else if (rt.t === "pppd" && "online" in rt) {
    connected_at = rt.online.connected_at;
  }
  if (connected_at === undefined || !Number.isFinite(connected_at)) {
    return undefined;
  }
  return Math.max(0, Math.floor((Date.now() - connected_at) / 1000));
}

function pd_lease(rt: WanLinkSectionsSnapshot["pd"]): PdLease | undefined {
  if (typeof rt === "string") {
    return undefined;
  }
  if ("bound" in rt) {
    return rt.bound;
  }
  if ("renewing" in rt) {
    return rt.renewing;
  }
  if ("rebinding" in rt) {
    return rt.rebinding;
  }
  return undefined;
}

const runtime_rows = computed<RuntimeRow[]>(() => {
  const link = node_link.value;
  const snapshot = runtime_snapshot.value;
  if (link === undefined || snapshot === undefined) {
    return [];
  }
  const rows: RuntimeRow[] = [];
  const ppp =
    snapshot.session?.t === "pppoe" || snapshot.session?.t === "pppd"
      ? snapshot.session
      : undefined;
  const address = ppp ?? snapshot.v4;
  if (link.session.v4.enable) {
    const connected_secs = v4_connected_secs(address);
    rows.push({
      label: ppp ? "IPv4 · IPCP" : t("topology.panel.runtime_v4"),
      display: formatWanIpv4Runtime(address, runtime_rt, runtime_mask),
      time: v4_lease_secs(address) ?? connected_secs,
      time_label:
        connected_secs === undefined
          ? undefined
          : t("topology.panel.runtime_connected"),
    });
  }
  rows.push(
    ...upstreamDnsRows(snapshot.upstream_dns, runtime_rt, runtime_mask),
  );
  if (link.portal.enable && snapshot.portal) {
    rows.push({
      label: t("network.portal.title"),
      display: formatPortalRuntime(snapshot.portal, runtime_rt),
    });
  }
  if (link.session.pd.enable) {
    const lease = pd_lease(snapshot.pd);
    if (lease?.wan_ip) {
      rows.push({
        label: t("topology.panel.runtime_ipv6"),
        display: { text: runtime_mask(lease.wan_ip), tone: "success" },
      });
    }
    rows.push({
      label: t("topology.panel.runtime_pd"),
      display: formatPdRuntime(snapshot.pd, runtime_rt, runtime_mask),
      time: lease?.preferred_secs,
    });
  }
  if (link.nat.enable && link.session.v4.enable) {
    rows.push({
      label: t("topology.panel.runtime_nat4"),
      display: formatServiceStatus(snapshot.nat4, runtime_rt),
    });
  }
  if (link.nat.enable && link.session.pd.enable) {
    rows.push({
      label: t("topology.panel.runtime_nat6"),
      display: formatServiceStatus(snapshot.nat6, runtime_rt),
    });
  }
  if (link.mss.enable) {
    rows.push({
      label: t("topology.panel.runtime_mss"),
      display: formatServiceStatus(snapshot.mss, runtime_rt),
    });
  }
  if (link.firewall.enable) {
    rows.push({
      label: t("topology.panel.runtime_firewall"),
      display: formatServiceStatus(snapshot.firewall, runtime_rt),
    });
  }
  for (const family of healthFamilies(link)) {
    const health = formatHealthRuntime(
      family === "IPv4" ? snapshot.health_check : snapshot.health_check_v6,
      runtime_rt,
      runtime_mask,
    );
    rows.push({
      label: family + " · " + t("topology.panel.runtime_health"),
      display: health.verdict,
      details: health.details,
    });
  }
  return rows;
});

const runtime_placeholder = computed(() => {
  if (runtime_state.value === "pending") {
    return "…";
  }
  if (runtime_state.value === "not_running") {
    return t("topology.panel.runtime_not_running");
  }
  if (runtime_state.value === "unavailable") {
    return t("topology.panel.runtime_unavailable");
  }
  if (runtime_rows.value.length === 0) {
    return t("topology.panel.runtime_not_running");
  }
  return undefined;
});

const has_controller = computed(() => props.node.controller_id !== undefined);
const controller_dev = computed(() => {
  if (!has_controller.value) {
    return undefined;
  }

  return ifaceNodeStore.FIND_DEV_BY_IFINDEX(props.node.controller_id!);
});
const staleController = computed(() => {
  const saved = props.node.controller_name;
  if (!props.node.managed || !saved) return undefined;
  if (!has_controller.value) return saved;
  const current = controller_dev.value;
  return current && current.name !== saved ? saved : undefined;
});
const dockerManaged = computed(
  () =>
    props.node.name === "docker0" ||
    (controller_dev.value?.name ?? props.node.controller_name) === "docker0",
);
const unmanagedBridge = computed(
  () => !props.node.managed && isBridge(props.node),
);
const child_devices = computed(() =>
  ifaceNodeStore.net_devs.filter(
    (dev) => dev.controller_id === props.node.index,
  ),
);
const externalPorts = computed(() =>
  props.node.dev_kind === "bridge" &&
  props.node.owns_device &&
  !linkedBridge(props.node.name)
    ? externalBridgePorts({ dev: props.node, members: child_devices.value })
    : [],
);
// LAN bridge membership is controlled by the LAN editor or by an external owner.
function linkedBridge(name?: string) {
  return !!name && !!lanEditor?.directByIface.value.has(name);
}
const controllerLinked = computed(() =>
  linkedBridge(controller_dev.value?.name ?? props.node.controller_name),
);
const available_bridge_options = computed(() =>
  ifaceNodeStore.bridges
    .filter(
      (bridge) =>
        bridge.ifindex !== props.node.index &&
        bridge.label !== "docker0" &&
        !isContainerBridge(bridge.label) &&
        !linkedBridge(bridge.label),
    )
    .map((bridge) => ({ label: bridge.label, value: bridge.ifindex })),
);
const can_manage_controller = computed(
  () =>
    props.node.managed &&
    !dockerManaged.value &&
    !controllerLinked.value &&
    props.node.present &&
    canManageBridgeAttachment(props.node),
);
const can_attach_bridge = computed(
  () =>
    can_manage_controller.value &&
    props.node.zone_type === IfaceZoneType.undefined,
);
const can_manage_device_state = computed(
  () => props.node.present && props.node.dev_type !== "ppp",
);
const controller_hint = computed(() => {
  if (!can_attach_bridge.value) {
    return t("topology.panel.connect_unavailable");
  }
  if (has_controller.value) {
    return "";
  }
  if (props.node.wifi_info && props.node.wifi_info.wifi_type.t !== "Ap") {
    return t("topology.panel.wifi_client_hint");
  }
  if (available_bridge_options.value.length === 0) {
    return t("topology.panel.no_bridges");
  }
  return t("topology.panel.connect_hint");
});
const action_sections = computed(() => {
  const sections: Array<{
    key: string;
    short_label: string;
    menuLabel: string;
    label: string;
  }> = [];

  if (
    !props.node.managed ||
    props.node.dev_type === "ppp" ||
    isContainerBridge(props.node.name)
  )
    return sections;
  if (props.node.can_create_dev) {
    sections.push({
      key: "create_dev",
      menuLabel: t("topology.panel.create_dev"),
      short_label: "NEW",
      label: t("topology.panel.action_create_dev", { name: props.node.name }),
    });
  }

  if (can_manage_device_state.value) {
    sections.push({
      key: "toggle_device",
      menuLabel: t(
        props.node.dev_status.t === "up"
          ? "topology.panel.disable_iface"
          : "topology.panel.enable_iface",
      ),
      short_label: props.node.dev_status.t === "up" ? "OFF" : "ON",
      label:
        props.node.dev_status.t === "up"
          ? t("topology.panel.action_toggle_off", { name: props.node.name })
          : t("topology.panel.action_toggle_on", { name: props.node.name }),
    });

    sections.push({
      key: "boot",
      menuLabel: t(
        props.node.enable_in_boot
          ? "topology.panel.disable_boot"
          : "topology.panel.enable_boot",
      ),
      short_label: "BOOT",
      label: props.node.enable_in_boot
        ? t("topology.panel.action_boot_disable", { name: props.node.name })
        : t("topology.panel.action_boot_enable", { name: props.node.name }),
    });
  }

  if (show_switch.value.zone_type) {
    sections.push({
      key: "change_zone",
      menuLabel: t("topology.panel.change_zone"),
      short_label: "ZONE",
      label: t("topology.panel.action_zone", {
        name: props.node.name,
        zone: props.node.zone_type,
      }),
    });
  }
  if (props.node.present) {
    sections.push({
      key: "cpu_balance",
      menuLabel: t("topology.node.cpu_balance"),
      short_label: "CPU",
      label: t("topology.panel.action_cpu", { name: props.node.name }),
    });
  }

  if (props.node.can_delete_offline) {
    if (props.node.controller_name) return sections;
    sections.push({
      key: "delete_offline",
      menuLabel: t("interface.release"),
      short_label: "DEL",
      label: t("topology.panel.action_del_offline", { name: props.node.name }),
    });
  } else if (
    props.node.dev_kind === "bridge" &&
    props.node.owns_device &&
    !linkedBridge(props.node.name) &&
    !child_devices.value.length
  ) {
    sections.push({
      key: "delete_bridge",
      menuLabel: t("topology.panel.delete_bridge"),
      short_label: "DEL",
      label: t("topology.panel.action_del_bridge", { name: props.node.name }),
    });
  } else if (
    props.node.dev_kind === "vlan" &&
    props.node.controller_id === undefined &&
    props.node.owns_device &&
    !linkedBridge(props.node.name) &&
    props.node.zone_type === IfaceZoneType.undefined
  ) {
    sections.push({
      key: "delete_vlan",
      menuLabel: t("topology.panel.delete_vlan"),
      short_label: "DEL",
      label: t("topology.panel.action_del_vlan", { name: props.node.name }),
    });
  }

  return sections;
});
const panelStyle = computed(() => ({
  "--topology-panel-border": themeVars.value.borderColor,
  "--topology-panel-bg": changeColor(themeVars.value.cardColor, {
    alpha: 0.98,
  }),
  "--topology-panel-header-bg": changeColor(themeVars.value.bodyColor, {
    alpha: 0.92,
  }),
  "--topology-panel-card-border": themeVars.value.borderColor,
  "--topology-panel-card-shadow": "none",
  "--topology-panel-rail-bg": changeColor(themeVars.value.bodyColor, {
    alpha: 0.9,
  }),
  "--topology-panel-rail-hover": changeColor(themeVars.value.primaryColor, {
    alpha: 0.08,
  }),
  "--topology-panel-rail-active-bg": changeColor(themeVars.value.successColor, {
    alpha: 0.14,
  }),
  "--topology-panel-rail-active-border": changeColor(
    themeVars.value.successColor,
    {
      alpha: 0.42,
    },
  ),
  "--topology-panel-rail-active-text": themeVars.value.successColor,
  "--topology-panel-rail-wan-bg": changeColor(themeVars.value.warningColor, {
    alpha: 0.14,
  }),
  "--topology-panel-rail-wan-border": changeColor(
    themeVars.value.warningColor,
    {
      alpha: 0.42,
    },
  ),
  "--topology-panel-rail-wan-text": themeVars.value.warningColor,
  "--topology-panel-rail-lan-bg": changeColor(themeVars.value.infoColor, {
    alpha: 0.14,
  }),
  "--topology-panel-rail-lan-border": changeColor(themeVars.value.infoColor, {
    alpha: 0.42,
  }),
  "--topology-panel-rail-lan-text": themeVars.value.infoColor,
  "--topology-panel-muted": themeVars.value.textColor3,
  "--topology-panel-text": themeVars.value.textColor1,
}));

function isActiveAction(action_key: string) {
  switch (action_key) {
    case "toggle_device":
      return props.node.dev_status.t === "up";
    case "boot":
      return props.node.enable_in_boot;
    default:
      return false;
  }
}

function zoneActionClass(action_key: string) {
  if (action_key !== "change_zone") {
    return undefined;
  }

  if (props.node.zone_type === IfaceZoneType.wan) {
    return "is-wan";
  }

  if (props.node.zone_type === IfaceZoneType.lan) {
    return "is-lan";
  }

  return undefined;
}

function closePanel() {
  emit("close");
}

function maskValue(value?: string | null) {
  const masked = frontEndStore.MASK_INFO(value ?? "N/A");
  return masked || "N/A";
}

function displayValue(value?: string | number | null) {
  if (value === undefined || value === null || value === "") {
    return "N/A";
  }
  return `${value}`;
}

function statusTagType(state: string) {
  if (state === "up") {
    return "success";
  }
  if (state === "down") {
    return "error";
  }
  return "warning";
}

function zoneTagType(zone: IfaceZoneType) {
  if (zone === IfaceZoneType.wan) {
    return "warning";
  }
  if (zone === IfaceZoneType.lan) {
    return "info";
  }
  return "default";
}

function bridgeAttachWarning(
  controller: NetDev | undefined,
  child: NetDev | undefined,
) {
  const issue = getBridgeAttachIssue(controller, child);

  switch (issue) {
    case "device_not_found":
      return t("topology.device_not_found");
    case "bridge_connection_rule":
      return t("topology.bridge_connection_rule");
    case "device_has_parent":
      return t("topology.device_has_parent");
    case "connect_unavailable":
      return t("topology.panel.connect_unavailable");
    case "wifi_client_mode_warning":
      return t("topology.wifi_client_mode_warning");
  }
}

async function refreshGraph() {
  await ifaceNodeStore.UPDATE_INFO();
}

function openQuickAction(action_key: string) {
  switch (action_key) {
    case "create_dev":
      void handleCreateDev();
      break;
    case "toggle_device":
      dialog.warning({
        title: t("topology.panel.actions"),
        content: t("topology.node.confirm_toggle_iface", {
          action:
            props.node.dev_status.t === "up"
              ? t("topology.node.action_disable")
              : t("topology.node.action_enable"),
        }),
        positiveText: t("topology.panel.yes"),
        negativeText: t("topology.panel.close"),
        onPositiveClick: () => changeDeviceStatus(),
      });
      break;
    case "change_zone":
      show_zone_change.value = true;
      break;
    case "boot":
      dialog.warning({
        title: t("topology.panel.actions"),
        content: props.node.enable_in_boot
          ? t("topology.panel.confirm_disable_boot")
          : t("topology.panel.confirm_enable_boot"),
        positiveText: t("topology.panel.yes"),
        negativeText: t("topology.panel.close"),
        onPositiveClick: async () => {
          await change_iface_boot_status(
            props.node.name,
            !props.node.enable_in_boot,
          );
          await refreshGraph();
        },
      });
      break;
    case "cpu_balance":
      show_cpu_balance_btn.value = true;
      break;
    case "delete_offline":
      dialog.error({
        title: t("interface.release"),
        content: t("interface.release_hint"),
        positiveText: t("interface.release"),
        negativeText: t("topology.panel.close"),
        onPositiveClick: () => handleDeleteOffline(),
      });
      break;
    case "delete_bridge":
      dialog.error({
        title: t("topology.panel.delete_bridge"),
        content: t("topology.node.delete_bridge"),
        positiveText: t("topology.node.delete_btn"),
        negativeText: t("topology.panel.close"),
        onPositiveClick: () => handleDeleteBridge(),
      });
      break;
    case "delete_vlan":
      dialog.error({
        title: t("topology.panel.delete_vlan"),
        content: t("topology.panel.delete_vlan_confirm"),
        positiveText: t("topology.node.delete_btn"),
        negativeText: t("topology.panel.close"),
        onPositiveClick: () => handleDeleteVlan(),
      });
      break;
  }
}

async function handleCreateDev() {
  await create_dev(props.node.name);
  await Promise.all([wanLinkStore.UPDATE_INFO(), ifaceNodeStore.UPDATE_INFO()]);
}

async function handleDeleteOffline() {
  try {
    delete_loading.value = true;
    await delete_iface(props.node.name);
    await Promise.all([
      wanLinkStore.UPDATE_INFO(),
      ifaceNodeStore.UPDATE_INFO(),
    ]);
    emit("close");
  } finally {
    delete_loading.value = false;
  }
}

async function changeDeviceStatus() {
  if (props.node.dev_status.t === "up") {
    if (disable_guard_modal.value) {
      await disable_guard_modal.value.check_and_execute(async () => {
        await change_iface_status(props.node.name, false);
        await refreshGraph();
      });
    } else {
      await change_iface_status(props.node.name, false);
      await refreshGraph();
    }
  } else {
    await change_iface_status(props.node.name, true);
    await refreshGraph();
  }
}

async function removeController(savedOnly?: string) {
  await add_controller({
    link_name: props.node.name,
    link_ifindex: props.node.present ? props.node.index : 0,
    master_name: null,
    master_ifindex: null,
    clear_saved_controller: savedOnly,
  });
  await refreshGraph();
}

async function attachController() {
  if (selected_bridge_ifindex.value === null) {
    return;
  }

  const bridge = ifaceNodeStore.bridges.find(
    (item) => item.ifindex === selected_bridge_ifindex.value,
  );
  const bridge_dev = bridge
    ? ifaceNodeStore.FIND_DEV_BY_IFINDEX(bridge.ifindex)
    : undefined;
  const warning = bridgeAttachWarning(bridge_dev, props.node);

  if (warning) {
    message.warning(warning);
    return;
  }

  if (!bridge) {
    return;
  }

  await add_controller({
    link_name: props.node.name,
    link_ifindex: props.node.index,
    master_name: bridge.label,
    master_ifindex: bridge.ifindex,
  });
  selected_bridge_ifindex.value = null;
  await refreshGraph();
}

async function handleDeleteBridge() {
  try {
    delete_loading.value = true;
    await delete_bridge(props.node.name);
    await refreshGraph();
    message.info(t("topology.node.delete_success"));
    closePanel();
  } catch (_error) {
    message.error(t("topology.node.delete_failed"));
  } finally {
    delete_loading.value = false;
  }
}

async function handleDeleteVlan() {
  try {
    delete_loading.value = true;
    await delete_vlan(props.node.name);
    await refreshGraph();
    message.info(t("topology.node.delete_success"));
    closePanel();
  } catch (_error) {
    message.error(t("topology.node.delete_failed"));
  } finally {
    delete_loading.value = false;
  }
}
</script>

<template>
  <div
    class="topology-detail-shell nopan nowheel"
    :class="{ 'in-drawer': inDrawer }"
    :data-testid="`topology-detail-${node.index}`"
    :style="panelStyle"
  >
    <div
      v-if="!linkId && !inDrawer && action_sections.length"
      class="topology-detail__rail-shell"
    >
      <div class="topology-detail__rail">
        <n-tooltip
          v-for="section in action_sections"
          :key="section.key"
          trigger="hover"
          placement="left"
        >
          <template #trigger>
            <button
              type="button"
              class="topology-detail__rail-button"
              :class="[
                { 'is-active': isActiveAction(section.key) },
                zoneActionClass(section.key),
              ]"
              :aria-label="section.label"
              :data-testid="`topology-detail-${node.index}-action-${section.key}`"
              @click="openQuickAction(section.key)"
            >
              <span class="topology-detail__rail-label">
                {{ section.short_label }}
              </span>
            </button>
          </template>
          {{ section.label }}
        </n-tooltip>
      </div>
    </div>

    <div class="topology-detail">
      <div class="topology-detail__header">
        <div class="topology-detail__header-main">
          <div class="topology-detail__title-row">
            <div class="topology-detail__identity">
              <h3 class="topology-detail__title">
                {{
                  linkId
                    ? node_link?.name || node_link?.ppp_iface_name || node.name
                    : node.name
                }}<span
                  v-if="!linkId && node.present"
                  class="topology-detail__title-suffix"
                  :title="t('topology.panel.ifindex')"
                  :style="{ color: themeVars.textColor3 }"
                >
                  #{{ node.index }}</span
                >
              </h3>
              <WanLinkRename
                v-if="linkId && node_link"
                :key="linkId"
                :link="node_link"
              />
            </div>
            <div class="topology-detail__title-actions">
              <n-tag
                v-if="linkId && linkState"
                size="small"
                :type="linkState.tone"
                >{{ linkState.label }}</n-tag
              >
              <n-tag
                v-else-if="node.name === 'docker0'"
                size="small"
                type="info"
                >{{ t("topology.physical.docker_managed") }}</n-tag
              >
              <n-tag v-else-if="unmanagedBridge" size="small">{{
                t(
                  lanEditor?.isLanBridge(node.name)
                    ? "lan.bridge"
                    : "topology.physical.external_bridge",
                )
              }}</n-tag>
              <n-tag v-else size="small" :type="zoneTagType(node.zone_type)">
                {{
                  node.zone_type === IfaceZoneType.undefined
                    ? t("interface.zone_undefined")
                    : node.zone_type.toUpperCase()
                }}
              </n-tag>
              <n-dropdown
                v-if="!linkId && inDrawer && action_sections.length"
                trigger="click"
                placement="bottom-end"
                :options="
                  action_sections.map((section) => ({
                    key: section.key,
                    label: section.menuLabel,
                  }))
                "
                @select="openQuickAction"
              >
                <n-button size="small" secondary>{{
                  t("topology.panel.actions")
                }}</n-button>
              </n-dropdown>
              <n-button
                quaternary
                circle
                size="small"
                :aria-label="t('common.close')"
                @click="closePanel"
              >
                <template #icon><n-icon :component="CloseIcon" /></template>
              </n-button>
            </div>
          </div>
          <n-text
            v-if="linkId && node_link"
            depth="3"
            style="overflow-wrap: anywhere"
            >{{ node_link.attach_iface_name }} ·
            {{
              node_link.ppp_iface_name
                ? "PPPD · " + node_link.ppp_iface_name
                : wanCaption(node_link, t)
            }}</n-text
          >
          <n-flex v-else size="small" wrap align="center">
            <n-tag
              v-if="
                node.managed && (isBridge(node) || node.dev_kind === 'vlan')
              "
              size="small"
            >
              {{
                t(
                  node.owns_device
                    ? "interface.landscape"
                    : "interface.external",
                )
              }}
            </n-tag>
            <n-tag
              size="small"
              v-if="
                node.present &&
                node.name !== 'docker0' &&
                node.dev_kind !== 'bridge' &&
                node.dev_type === 'ethernet' &&
                !node.wifi_info
              "
              :type="node.carrier ? 'success' : 'default'"
            >
              <span
                class="topology-detail__carrier-dot"
                :style="{
                  backgroundColor: node.carrier
                    ? themeVars.successColor
                    : themeVars.borderColor,
                }"
              />
              {{
                node.carrier
                  ? t("topology.panel.carrier_connected")
                  : t("topology.panel.carrier_disconnected")
              }}
            </n-tag>
            <n-tag size="small" :type="statusTagType(node.dev_status.t)">
              {{ t("topology.link_state." + node.dev_status.t) }}
            </n-tag>
            <n-tag
              size="small"
              v-if="node.managed"
              :type="node.enable_in_boot ? 'success' : 'default'"
            >
              {{
                node.enable_in_boot
                  ? t("topology.panel.boot_enabled")
                  : t("topology.panel.boot_disabled")
              }}
            </n-tag>
          </n-flex>
          <n-flex v-if="!linkId" size="small" wrap align="center">
            <n-tag size="small" tertiary>
              {{ device_type_label }}
            </n-tag>
            <n-tag v-if="node.wifi_info" size="small" tertiary>
              {{ node.wifi_info.wifi_type.t }}
            </n-tag>
            <template v-if="inDrawer">
              <n-tag v-if="node.mac" size="small" tertiary>{{
                maskValue(node.mac)
              }}</n-tag>
              <n-tag
                v-if="node.perm_mac && node.perm_mac !== node.mac"
                size="small"
                tertiary
                >{{ t("topology.node.perm_mac") }} ·
                {{ maskValue(node.perm_mac) }}</n-tag
              >
            </template>
            <n-tooltip
              v-else-if="node.mac"
              trigger="hover"
              placement="bottom-start"
            >
              <template #trigger>
                <n-tag size="small" tertiary>
                  {{ maskValue(node.mac) }}
                </n-tag>
              </template>
              {{ t("topology.node.perm_mac") }}: {{ maskValue(node.perm_mac) }}
            </n-tooltip>
          </n-flex>
        </div>
      </div>

      <n-scrollbar class="topology-detail__content nowheel">
        <div class="topology-detail__content-inner">
          <n-flex vertical size="large">
            <n-alert
              v-if="externalPorts.length"
              type="warning"
              :show-icon="false"
              style="overflow-wrap: anywhere"
            >
              {{
                t("interface.external_ports", {
                  members: externalPorts.map((d) => d.name).join(", "),
                })
              }}
            </n-alert>
            <LanIfaceEditor
              v-if="lanEditor && !linkId"
              :key="node.name"
              :dev="node"
            />
            <router-link
              v-else-if="!lanEditor && node.zone_type === IfaceZoneType.lan"
              :to="{
                name: 'routes.topology-physical',
                query: { iface: node.name },
              }"
              :style="{ color: themeVars.primaryColor }"
            >
              {{ t("lan.manage") }}
            </router-link>
            <n-card
              v-if="node_link !== undefined"
              size="small"
              embedded
              class="topology-detail__card--plain"
            >
              <template #header>
                {{ t("topology.panel.runtime_status") }}
              </template>
              <div
                v-if="runtime_placeholder === undefined"
                class="topology-detail__runtime-list"
              >
                <div
                  v-for="row in runtime_rows"
                  :key="row.label"
                  class="topology-detail__runtime-row"
                >
                  <span class="topology-detail__runtime-label">
                    {{ row.label }}
                  </span>
                  <div class="topology-detail__runtime-value">
                    <n-tag
                      class="topology-detail__runtime-tag"
                      size="small"
                      :type="row.display.tone"
                    >
                      {{ row.display.text
                      }}<template v-if="row.time !== undefined">
                        ·
                        <template v-if="row.time_label">
                          {{ row.time_label }}:
                        </template>
                        <DurationTime :seconds="row.time" mode="detailed"
                      /></template>
                    </n-tag>
                    <span
                      v-for="detail in row.details ?? []"
                      :key="detail"
                      class="topology-detail__runtime-detail"
                    >
                      {{ detail }}
                    </span>
                  </div>
                </div>
              </div>
              <span v-else class="topology-detail__runtime-placeholder">
                {{ runtime_placeholder }}
              </span>
            </n-card>

            <InterfaceServices
              :key="linkId ?? node.name"
              :device-only="deviceOnly"
              :link-id="linkId"
              :node="node"
              list
              @refresh="refreshGraph"
            />
            <details v-if="linkId && node_link" :key="linkId" class="link-info">
              <summary>{{ t("topology.panel.link_details") }}</summary>
              <dl>
                <dt>Chain ID</dt>
                <dd>{{ node_link.link_chain_id }}</dd>
                <dt>WAN Link ID</dt>
                <dd>{{ node_link.id }}</dd>
              </dl>
            </details>

            <n-card
              v-if="!linkId && !isLanIface(node)"
              size="small"
              embedded
              class="topology-detail__card--plain"
            >
              <template #header>
                {{ t("topology.panel.relationship") }}
              </template>
              <n-flex vertical size="small">
                <n-descriptions label-placement="left" :column="1" size="small">
                  <n-descriptions-item :label="t('topology.panel.parent')">
                    <n-flex align="center" justify="space-between" wrap>
                      <span>
                        {{
                          controller_dev?.name ??
                          (has_controller
                            ? "#" + node.controller_id
                            : t("topology.panel.no_parent"))
                        }}
                      </span>
                      <n-button
                        data-testid="topology-detach-controller"
                        v-if="
                          node.managed &&
                          node.controller_name &&
                          controller_dev?.name === node.controller_name &&
                          !dockerManaged &&
                          !controllerLinked
                        "
                        tertiary
                        size="tiny"
                        @click="removeController()"
                      >
                        {{ t("topology.node.disconnect") }}
                      </n-button>
                    </n-flex>
                  </n-descriptions-item>
                  <n-descriptions-item
                    v-if="staleController"
                    :label="t('interface.saved_attachment')"
                  >
                    <n-flex vertical :size="4">
                      <n-flex align="center" wrap size="small">
                        <span>{{ staleController }}</span>
                        <n-button
                          data-testid="topology-clear-controller"
                          tertiary
                          size="tiny"
                          @click="removeController(staleController)"
                        >
                          {{ t("interface.clear_attachment") }}
                        </n-button>
                      </n-flex>
                      <n-text v-if="controller_dev" depth="3">
                        {{
                          t("interface.keep_attachment", {
                            name: controller_dev.name,
                          })
                        }}
                      </n-text>
                    </n-flex>
                  </n-descriptions-item>
                  <n-descriptions-item :label="t('topology.panel.children')">
                    <n-flex v-if="child_devices.length" wrap size="small">
                      <n-tag
                        v-for="child in child_devices"
                        :key="child.index"
                        size="small"
                        tertiary
                      >
                        {{ child.name }}
                      </n-tag>
                    </n-flex>
                    <span v-else>{{ t("topology.panel.no_children") }}</span>
                  </n-descriptions-item>
                  <n-descriptions-item :label="t('topology.panel.peer_link')">
                    {{ displayValue(node.peer_link_id) }}
                  </n-descriptions-item>
                </n-descriptions>

                <div
                  v-if="can_manage_controller && !node.controller_name"
                  class="topology-detail__controller-box"
                >
                  <n-text depth="3">
                    {{ controller_hint }}
                  </n-text>
                  <n-input-group
                    v-if="
                      can_attach_bridge &&
                      !has_controller &&
                      available_bridge_options.length > 0 &&
                      (!node.wifi_info || node.wifi_info.wifi_type.t === 'Ap')
                    "
                  >
                    <n-select
                      v-model:value="selected_bridge_ifindex"
                      :options="available_bridge_options"
                      :placeholder="t('topology.panel.select_bridge')"
                      clearable
                    />
                    <n-button
                      data-testid="topology-attach-controller"
                      type="primary"
                      ghost
                      :disabled="selected_bridge_ifindex === null"
                      @click="attachController"
                    >
                      {{ t("topology.panel.attach_bridge") }}
                    </n-button>
                  </n-input-group>
                </div>
              </n-flex>
            </n-card>
          </n-flex>
        </div>
      </n-scrollbar>
    </div>
    <IfaceChangeZone
      v-model:show="show_zone_change"
      :zone="node.zone_type"
      :iface_name="node.name"
      @refresh="refreshGraph"
    />
    <IfaceCpuSoftBalance
      v-model:show="show_cpu_balance_btn"
      :iface_name="node.name"
    />
    <IfaceDisableGuardModal
      ref="disable_guard_modal"
      :iface_name="node.name"
      @refresh="refreshGraph"
    />
  </div>
</template>

<style scoped>
.topology-detail-shell {
  display: flex;
  width: 100%;
  height: 100%;
  align-items: flex-start;
  gap: 14px;
}

.topology-detail {
  display: flex;
  height: 100%;
  min-width: 0;
  flex: 1;
  min-height: 0;
  flex-direction: column;
  overflow: hidden;
  border: 1px solid var(--topology-panel-border);
  border-radius: 6px;
  background: var(--topology-panel-bg);
  color: var(--topology-panel-text);
}

.topology-detail__header {
  flex: none;
  padding: 14px 16px;
  border-bottom: 1px solid var(--topology-panel-border);
  background: var(--topology-panel-header-bg);
}

.topology-detail__header-main {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.topology-detail__title-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.topology-detail__identity {
  display: flex;
  align-items: center;
  gap: 4px;
  min-width: 0;
}

.topology-detail__title {
  margin: 0;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 16px;
  line-height: 1.1;
}

.topology-detail__title-suffix {
  margin-left: 6px;
  font-size: 13px;
  font-weight: 400;
}

.topology-detail__title-actions {
  display: flex;
  align-items: center;
  flex: none;
  gap: 8px;
}

.topology-detail__carrier-dot {
  width: 8px;
  height: 8px;
  flex: none;
  border-radius: 999px;
  margin-right: 5px;
  display: inline-block;
}

.topology-detail__runtime-placeholder {
  color: var(--n-text-color-disabled, inherit);
  font-size: 13px;
}

.topology-detail__runtime-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.topology-detail__runtime-row {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}

.topology-detail__runtime-label {
  flex: none;
  font-size: 13px;
  line-height: 22px;
  white-space: nowrap;
}

.topology-detail__runtime-value {
  display: flex;
  min-width: 0;
  flex-direction: column;
  align-items: flex-end;
  gap: 4px;
}

.topology-detail__runtime-tag {
  white-space: nowrap;
}

.topology-detail__runtime-detail {
  font-size: 12px;
  color: var(--n-text-color-disabled, inherit);
  white-space: nowrap;
}

.topology-detail__rail-shell {
  display: flex;
  height: 100%;
  flex: none;
  align-items: flex-start;
  padding-top: 76px;
}

.topology-detail__rail {
  display: flex;
  width: 54px;
  flex: none;
  flex-direction: column;
  align-items: center;
  gap: 10px;
}

.topology-detail__rail-button {
  display: inline-flex;
  width: 46px;
  height: 46px;
  align-items: center;
  justify-content: center;
  flex-direction: column;
  gap: 4px;
  border: 1px solid var(--topology-panel-card-border);
  border-radius: 6px;
  background: var(--topology-panel-bg);
  color: var(--topology-panel-text);
  cursor: pointer;
  transition:
    background-color 0.18s ease,
    border-color 0.18s ease,
    transform 0.18s ease;
}

.topology-detail__rail-button:hover {
  background: var(--topology-panel-rail-hover);
  transform: translateY(-1px);
}

.topology-detail__rail-button.is-active {
  border-color: var(--topology-panel-rail-active-border);
  background: var(--topology-panel-rail-active-bg);
  color: var(--topology-panel-rail-active-text);
}

.topology-detail__rail-button.is-active:hover {
  border-color: var(--topology-panel-rail-active-border);
  background: var(--topology-panel-rail-active-bg);
}

.topology-detail__rail-button.is-wan {
  border-color: var(--topology-panel-rail-wan-border);
  background: var(--topology-panel-rail-wan-bg);
  color: var(--topology-panel-rail-wan-text);
}

.topology-detail__rail-button.is-wan:hover {
  border-color: var(--topology-panel-rail-wan-border);
  background: var(--topology-panel-rail-wan-bg);
}

.topology-detail__rail-button.is-lan {
  border-color: var(--topology-panel-rail-lan-border);
  background: var(--topology-panel-rail-lan-bg);
  color: var(--topology-panel-rail-lan-text);
}

.topology-detail__rail-button.is-lan:hover {
  border-color: var(--topology-panel-rail-lan-border);
  background: var(--topology-panel-rail-lan-bg);
}

.topology-detail__rail-label {
  font-size: 11px;
  line-height: 1;
  font-weight: 600;
}

.topology-detail__content {
  min-width: 0;
  flex: 1;
}

.topology-detail__content-inner {
  padding: 12px;
}

.topology-detail :deep(.n-card) {
  border: 1px solid var(--topology-panel-card-border);
  box-shadow: var(--topology-panel-card-shadow);
}

.topology-detail :deep(.topology-detail__card--plain.n-card) {
  border-color: transparent;
  box-shadow: none;
  --n-padding-left: 8px;
  --n-padding-right: 8px;
}

.topology-detail__controller-box {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding-top: 4px;
}

.in-drawer {
  align-items: stretch;
  box-sizing: border-box;
}
.in-drawer .topology-detail {
  border: 0;
  border-radius: 0;
  background: var(--topology-panel-bg);
  box-shadow: none;
  backdrop-filter: none;
}
.in-drawer .topology-detail__header {
  padding: 12px 16px;
}
.in-drawer .topology-detail__header-main {
  gap: 6px;
}
.in-drawer .topology-detail__title {
  font-size: 18px;
}
.in-drawer .topology-detail__content {
  min-height: 0;
}
.in-drawer .topology-detail__content-inner {
  padding-bottom: max(12px, env(safe-area-inset-bottom));
}
.in-drawer .topology-detail__runtime-row {
  flex-wrap: wrap;
}
.in-drawer .topology-detail__runtime-value {
  max-width: 100%;
}
.in-drawer .topology-detail__runtime-detail,
.in-drawer .topology-detail__runtime-tag {
  white-space: normal;
  overflow-wrap: anywhere;
}
.in-drawer .topology-detail__runtime-tag {
  height: auto;
  min-height: 22px;
  max-width: 100%;
}
.link-info {
  padding: 0 12px;
  font-size: 13px;
  color: v-bind("themeVars.textColor2");
}
.link-info summary {
  cursor: pointer;
}
.link-info dl {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr);
  gap: 8px 16px;
}
.link-info dd {
  margin: 0;
  overflow-wrap: anywhere;
  font-family: monospace;
  user-select: all;
}
</style>
