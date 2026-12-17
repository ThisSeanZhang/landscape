<script setup lang="ts">
import IfaceMemberships from "../lan/IfaceMemberships.vue";
import OrphanLanServices from "./OrphanLanServices.vue";
import { useElementSize, createReusableTemplate } from "@vueuse/core";
import { useRoute } from "vue-router";
import { provideLanEditor } from "../lan/useLanEditor";
import LanDetailPanel from "../lan/LanDetailPanel.vue";
import LanSaveActions from "../lan/LanSaveActions.vue";
import { lanIface, lanVid } from "@/lib/network/lan";
import {
  AddIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  EditIcon,
  EyeIcon,
  EyeOffIcon,
  LanIcon,
  SearchIcon,
  TrashIcon,
} from "@/icons";
import { IfaceZoneType } from "@landscape-router/types/api/schemas";
import { useThemeVars } from "naive-ui";
import { changeColor } from "seemly";
import { computed, ref, watch } from "vue";
import { useI18n } from "vue-i18n";

import {
  create_dev,
  delete_iface,
  delete_vlan,
  manage_iface,
} from "@/api/network";
import { stop_and_del_wan_link } from "@/api/network/services/wan_link";
import VlanCreateModal from "@/components/network/iface/VlanCreateModal.vue";
import PPPDCreateConfigModal from "@/components/network/pppd/CreatePPPDConfigModal.vue";
import InterfaceServices from "@/components/network/topology/InterfaceServices.vue";
import { ifaceIcon } from "@/components/network/topology/ifaceIcon";
import TopologyDetailPanel from "@/components/network/topology/TopologyDetailPanel.vue";
import WifiModeChange from "@/components/network/wifi/WifiModeChange.vue";
import type { NetDev } from "@/lib/network/dev";
import {
  buildPhysicalInventory,
  isAdoptableIface,
  type PhysicalNicEntry,
  type PhysicalPppDependent,
} from "@/lib/network/physical_topology";
import { ServiceExhibitSwitch } from "@/lib/network/services";
import type { WanLink } from "@/lib/network/wan/wan_link";
import { formatRate } from "@/lib/util";
import { useIfaceNodeStore } from "@/stores/network/iface_node";
import { useTopologyMetricsStore } from "@/stores/network/topology_metrics";
import { useWanLinkStore } from "@/stores/network/wan_link";

const props = defineProps<{
  focusIfaceName?: string | null;
}>();

const emit = defineEmits<{
  "focus-consumed": [];
  refresh: [];
}>();

const { t } = useI18n();
const themeVars = useThemeVars();
const ifaceNodeStore = useIfaceNodeStore();
const wanLinkStore = useWanLinkStore();
const topologyMetrics = useTopologyMetricsStore();

const containerRef = ref<HTMLElement | null>(null);
const { width } = useElementSize(containerRef);
const isDrawerMode = computed(() => width.value > 0 && width.value < 1080);

const searchQuery = ref("");
const filteredOrphanLanCount = ref(0);
const selectedIfaceId = ref<number | null>(null);
const route = useRoute();
const [DefineDetail, Detail] = createReusableTemplate();
const {
  base,
  topology,
  selected: selectedLan,
  busy,
  active,
  add,
  dirty,
} = provideLanEditor(() => emit("refresh"));
const lans = computed(() => {
  const q = searchQuery.value.trim().toLowerCase();
  return topology.value.networks.map((n) => ({
    ...n,
    matchesNetwork: matchesQuery(
      q,
      n.name,
      lanIface(n),
      lanVid(n) ? "vid " + lanVid(n) : undefined,
    ),
    members: topology.value.members
      .filter((m) => m.lan_network_id === n.id)
      .map((m) => m.iface_name),
  }));
});
const filteredLans = computed(() => {
  const q = searchQuery.value.trim().toLowerCase();
  return lans.value.filter(
    (n) => n.matchesNetwork || matchesQuery(q, ...n.members),
  );
});
const matchingLanIfaces = computed(
  () =>
    new Set(
      lans.value
        .filter((n) => n.matchesNetwork)
        .flatMap((n) => [lanIface(n), ...n.members]),
    ),
);
function closeDetail() {
  selectedLan.value = undefined;
  selectedIfaceId.value = null;
}
watch(
  selectedLan,
  (id) => {
    if (id) selectedIfaceId.value = null;
  },
  { flush: "sync" },
);
watch(
  selectedIfaceId,
  (index) => {
    if (index !== null) {
      selectedLan.value = undefined;
      if (selectedLan.value) selectedIfaceId.value = null;
    }
  },
  { flush: "sync" },
);
watch(
  () => [route.query.lan, base.value] as const,
  ([id, snapshot]) => {
    if (!snapshot || typeof id !== "string") return;
    if (topology.value.networks.some((n) => n.id === id))
      selectedLan.value = id;
    emit("focus-consumed");
  },
  { immediate: true },
);
const collapsedKeys = ref<Set<string>>(new Set());

const pppdCreateAttachIface = ref<string | null>(null);
const pppdEditLink = ref<WanLink | undefined>(undefined);
const vlanCreateParentIface = ref<string | null>(null);
const managingIfaceName = ref<string | null>(null);
const creatingDevName = ref<string | null>(null);

const statByIfindex = computed(
  () =>
    new Map(topologyMetrics.iface_stats.map((item) => [item.ifindex, item])),
);

const inventory = computed(() =>
  buildPhysicalInventory(ifaceNodeStore.net_devs, wanLinkStore.links),
);

function isHiddenDown(dev: NetDev) {
  return (
    dev.name !== "docker0" &&
    ifaceNodeStore.hide_down_dev &&
    !dev.virtual &&
    dev.dev_status.t === "down"
  );
}

function isVlanDev(dev: NetDev) {
  return dev.dev_kind === "vlan" || dev.create_dev_type?.t === "vlan";
}

function toggleCollapse(key: string) {
  const next = new Set(collapsedKeys.value);
  if (next.has(key)) {
    next.delete(key);
  } else {
    next.add(key);
  }
  collapsedKeys.value = next;
}

function isExpanded(key: string) {
  return !collapsedKeys.value.has(key);
}

function nicHasChildren(entry: PhysicalNicEntry) {
  return entry.vlanDependents.length > 0 || entry.pppDependents.length > 0;
}

function matchesQuery(q: string, ...fields: Array<string | undefined>) {
  if (!q) return true;
  return fields.some((f) => f && f.toLowerCase().includes(q));
}

const filteredPhysicalNics = computed(() => {
  const q = searchQuery.value.trim().toLowerCase();
  const base = inventory.value.physicalNics.filter(
    (entry) => !isHiddenDown(entry.dev),
  );
  if (!q) return base;
  return base.filter(
    (entry) =>
      matchingLanIfaces.value.has(entry.dev.name) ||
      matchesQuery(
        q,
        entry.dev.name,
        entry.dev.mac,
        entry.parentBridge?.name,
        entry.ethernetLink?.name,
        ...entry.vlanDependents.flatMap((v) => [
          v.dev.name,
          v.dev.mac,
          v.vlanId !== undefined ? `vlan${v.vlanId}` : undefined,
          v.parentBridge?.name,
          v.ethernetLink?.name,
          ...v.pppDependents.flatMap((p) => [p.pppIfaceName, p.link.name]),
        ]),
        ...entry.pppDependents.flatMap((p) => [p.pppIfaceName, p.link.name]),
      ) ||
      entry.vlanDependents.some((v) => matchingLanIfaces.value.has(v.dev.name)),
  );
});

const filteredBridges = computed(() => {
  const q = searchQuery.value.trim().toLowerCase();
  const base = inventory.value.bridges
    .filter((entry) => !isHiddenDown(entry.dev))
    .map((entry) => ({
      ...entry,
      members: entry.members.filter((m) => !isHiddenDown(m)),
    }));
  if (!q) return base;
  return base.filter(
    (entry) =>
      matchingLanIfaces.value.has(entry.dev.name) ||
      matchesQuery(
        q,
        entry.dev.name,
        entry.dev.mac,
        ...entry.members.map((m) => m.name),
      ),
  );
});

const filteredOrphanWanLinks = computed(() => {
  const q = searchQuery.value.trim().toLowerCase();
  if (!q) return inventory.value.orphanWanLinks;
  return inventory.value.orphanWanLinks.filter((link) =>
    matchesQuery(q, link.name, link.attach_iface_name, link.ppp_iface_name),
  );
});

const filteredOtherDevices = computed(() => {
  const q = searchQuery.value.trim().toLowerCase();
  const base = inventory.value.otherDevices.filter((dev) => !isHiddenDown(dev));
  if (!q) return base;
  return base.filter(
    (dev) =>
      matchingLanIfaces.value.has(dev.name) ||
      matchesQuery(q, dev.name, dev.mac),
  );
});

const selectedIface = computed(() =>
  ifaceNodeStore.net_devs.find(
    (dev) => !dev.virtual && dev.index === selectedIfaceId.value,
  ),
);

watch(
  () => [props.focusIfaceName, ifaceNodeStore.net_devs.length] as const,
  ([name]) => {
    if (!name) return;
    const match = ifaceNodeStore.net_devs.find(
      (dev) => !dev.virtual && dev.name === name,
    );
    if (match) {
      selectedIfaceId.value = match.index;
      emit("focus-consumed");
    }
  },
  { immediate: true },
);

watch(selectedIface, (val) => {
  if (!val && selectedIfaceId.value !== null) {
    selectedIfaceId.value = null;
  }
});

function selectDev(dev: NetDev) {
  if (dev.virtual) {
    if (dev.wan_link) {
      pppdEditLink.value = dev.wan_link;
    }
    return;
  }
  selectedIfaceId.value = dev.index;
}

function selectPppDependent(dep: PhysicalPppDependent) {
  if (dep.dev && !dep.dev.virtual) {
    selectedIfaceId.value = dep.dev.index;
  } else {
    pppdEditLink.value = dep.link;
  }
}

function showSwitch(dev: NetDev) {
  return new ServiceExhibitSwitch(dev);
}

function zoneTagType(zone: IfaceZoneType) {
  if (zone === IfaceZoneType.wan) return "warning";
  if (zone === IfaceZoneType.lan) return "info";
  return "default";
}

function statusTagType(dev: NetDev) {
  if (dev.virtual) {
    return dev.wan_link?.v4.enable ? "warning" : "default";
  }
  if (!dev.present) return "error";
  if (dev.dev_status.t === "up") return "success";
  if (dev.dev_status.t === "down") return "error";
  return "warning";
}

function statusText(dev: NetDev) {
  if (dev.virtual) {
    return dev.wan_link?.v4.enable
      ? t("pppoe.status_not_dialed")
      : t("pppoe.status_disabled");
  }
  return t(`topology.link_state.${dev.dev_status.t}`);
}

function pppStatusTagType(dep: PhysicalPppDependent) {
  if (!dep.dev || dep.dev.virtual) {
    return dep.link.v4.enable ? "warning" : "default";
  }
  return statusTagType(dep.dev);
}

function pppStatusText(dep: PhysicalPppDependent) {
  if (!dep.dev || dep.dev.virtual) {
    return dep.link.v4.enable
      ? t("pppoe.status_not_dialed")
      : t("pppoe.status_disabled");
  }
  return statusText(dep.dev);
}

function canDeletePppd(link: WanLink) {
  return link.kind.t === "pppd" && link.v4.enable !== true;
}

async function deletePppd(link: WanLink) {
  await stop_and_del_wan_link(link.id);
  await Promise.all([wanLinkStore.UPDATE_INFO(), ifaceNodeStore.UPDATE_INFO()]);
}

async function deleteOrphanWanLink(link: WanLink) {
  await stop_and_del_wan_link(link.id);
  await Promise.all([wanLinkStore.UPDATE_INFO(), ifaceNodeStore.UPDATE_INFO()]);
}

function canDeleteVlan(dev: NetDev) {
  return dev.managed && dev.zone_type === IfaceZoneType.undefined;
}

async function deleteVlan(vlanDev: NetDev) {
  await delete_vlan(vlanDev.name);
  if (selectedIfaceId.value === vlanDev.index) {
    selectedIfaceId.value = null;
  }
  await Promise.all([wanLinkStore.UPDATE_INFO(), ifaceNodeStore.UPDATE_INFO()]);
}

async function adoptIface(dev: NetDev) {
  try {
    managingIfaceName.value = dev.name;
    await manage_iface(dev.name);
    await Promise.all([
      wanLinkStore.UPDATE_INFO(),
      ifaceNodeStore.UPDATE_INFO(),
    ]);
  } finally {
    managingIfaceName.value = null;
  }
}

async function createMissingDev(dev: NetDev) {
  try {
    creatingDevName.value = dev.name;
    await create_dev(dev.name);
    await Promise.all([
      wanLinkStore.UPDATE_INFO(),
      ifaceNodeStore.UPDATE_INFO(),
    ]);
  } finally {
    creatingDevName.value = null;
  }
}

async function deleteOfflineIface(dev: NetDev) {
  await delete_iface(dev.name);
  if (selectedIfaceId.value === dev.index) {
    selectedIfaceId.value = null;
  }
  await Promise.all([wanLinkStore.UPDATE_INFO(), ifaceNodeStore.UPDATE_INFO()]);
}

function createMenuOptions(dev: NetDev, allowVlan: boolean) {
  const canPppd = showSwitch(dev).pppd;
  const options: Array<{ label: string; key: string; disabled?: boolean }> = [];
  if (allowVlan && dev.dev_type === "ethernet") {
    options.push({
      label: t("topology.physical.create_vlan_option"),
      key: "vlan",
    });
  }
  options.push({
    label: canPppd
      ? t("topology.physical.create_pppd_option")
      : t("topology.physical.create_pppd_need_wan"),
    key: "pppd",
    disabled: !canPppd,
  });
  return options;
}

function handleCreateSelect(key: string | number, dev: NetDev) {
  if (key === "vlan") {
    vlanCreateParentIface.value = dev.name;
  } else if (key === "pppd") {
    pppdCreateAttachIface.value = dev.name;
  }
}

function linkHealthById(id?: string) {
  if (!id) return undefined;
  const link = wanLinkStore.links.find((l) => l.id === id);
  return link?.health_check.enable
    ? (wanLinkStore.health.get(id) ?? "unknown")
    : undefined;
}

async function refreshAll() {
  await ifaceNodeStore.UPDATE_INFO();
}

const shellStyle = computed(() => ({
  "--pm-border": themeVars.value.borderColor,
  "--pm-card": themeVars.value.cardColor,
  "--pm-soft": changeColor(themeVars.value.bodyColor, { alpha: 0.72 }),
  "--pm-hover": themeVars.value.hoverColor,
  "--pm-text": themeVars.value.textColor1,
  "--pm-muted": themeVars.value.textColor3,
  "--pm-primary": themeVars.value.primaryColor,
  "--pm-primary-soft": changeColor(themeVars.value.primaryColor, {
    alpha: 0.1,
  }),
  "--pm-wan": themeVars.value.warningColor,
  "--pm-lan": themeVars.value.infoColor,
  "--pm-success": themeVars.value.successColor,
  "--pm-error": themeVars.value.errorColor,
}));
</script>

<template>
  <div ref="containerRef" class="physical-shell" :style="shellStyle">
    <div class="inventory">
      <LanSaveActions v-if="!isDrawerMode || !(selectedIface || active)" />
      <!-- Toolbar -->
      <div class="physical-toolbar">
        <n-input
          v-model:value="searchQuery"
          size="small"
          clearable
          class="physical-search"
          :placeholder="t('topology.physical.search_placeholder')"
        >
          <template #prefix><n-icon :component="SearchIcon" /></template>
        </n-input>

        <div class="physical-toolbar__actions">
          <n-button
            size="small"
            secondary
            @click="ifaceNodeStore.HIDE_DOWN(!ifaceNodeStore.hide_down_dev)"
          >
            <template #icon>
              <n-icon>
                <EyeIcon v-if="ifaceNodeStore.hide_down_dev" />
                <EyeOffIcon v-else />
              </n-icon>
            </template>
            {{
              ifaceNodeStore.hide_down_dev
                ? t("topology.physical.show_down")
                : t("topology.physical.hide_down")
            }}
          </n-button>
          <n-button
            size="small"
            type="primary"
            secondary
            :disabled="!base || !!busy"
            @click="
              searchQuery = '';
              add();
            "
          >
            <template #icon><n-icon :component="AddIcon" /></template>
            {{ t("lan.add") }}
          </n-button>
        </div>
      </div>

      <n-scrollbar class="physical-main-scroll">
        <div class="physical-main">
          <!-- Tree 1: Physical NICs & Dependent Children -->
          <section v-if="filteredPhysicalNics.length" class="tree-section">
            <header class="tree-section__header">
              <span class="tree-section__dot is-primary" />
              <h3>{{ t("topology.physical.group_physical_nics") }}</h3>
              <span class="tree-section__count">
                {{ filteredPhysicalNics.length }}
              </span>
            </header>

            <div class="tree-list">
              <div
                v-for="entry in filteredPhysicalNics"
                :key="entry.dev.index"
                class="tree-branch"
              >
                <!-- Parent Row: Physical NIC -->
                <div
                  class="tree-row"
                  :class="{
                    'is-selected': selectedIfaceId === entry.dev.index,
                    'is-unmanaged': !entry.dev.managed,
                    'is-missing': !entry.dev.present,
                  }"
                  @click="selectDev(entry.dev)"
                >
                  <div class="tree-row__left">
                    <button
                      v-if="nicHasChildren(entry)"
                      type="button"
                      class="tree-toggle"
                      @click.stop="toggleCollapse(`nic:${entry.dev.index}`)"
                    >
                      <n-icon
                        :component="
                          isExpanded(`nic:${entry.dev.index}`)
                            ? ChevronDownIcon
                            : ChevronRightIcon
                        "
                        size="14"
                      />
                    </button>
                    <span v-else class="tree-toggle-spacer" />

                    <span
                      class="tree-carrier"
                      :class="{ 'is-up': entry.dev.carrier }"
                    />
                    <span
                      class="tree-icon"
                      :class="{
                        'is-wan': entry.dev.zone_type === IfaceZoneType.wan,
                        'is-lan': entry.dev.zone_type === IfaceZoneType.lan,
                      }"
                    >
                      <n-icon
                        :component="
                          ifaceIcon({
                            wifi: Boolean(entry.dev.wifi_info),
                            wan: entry.dev.zone_type === IfaceZoneType.wan,
                          })
                        "
                      />
                    </span>

                    <div class="tree-identity">
                      <div class="tree-identity__main">
                        <span class="tree-name">{{ entry.dev.name }}</span>
                        <IfaceMemberships
                          :dev="entry.dev"
                          @select="selectDev(entry.dev)"
                        />
                        <n-tag
                          v-if="!entry.dev.managed"
                          size="tiny"
                          class="tree-unmanaged-tag"
                        >
                          {{ t("topology.physical.unmanaged") }}
                        </n-tag>
                        <n-tag
                          size="tiny"
                          :type="zoneTagType(entry.dev.zone_type)"
                        >
                          {{
                            entry.dev.zone_type === IfaceZoneType.undefined
                              ? t("interface.zone_undefined")
                              : entry.dev.zone_type.toUpperCase()
                          }}
                        </n-tag>
                        <button
                          v-if="entry.parentBridge"
                          type="button"
                          class="tree-bridge-pill"
                          @click.stop="selectDev(entry.parentBridge)"
                        >
                          <n-icon
                            :component="
                              ifaceIcon({
                                docker: entry.parentBridge?.name === 'docker0',
                                bridge: true,
                              })
                            "
                            size="12"
                          />
                          <span>{{ entry.parentBridge.name }}</span>
                        </button>
                        <n-tag
                          v-if="linkHealthById(entry.ethernetLink?.id)"
                          size="tiny"
                          :type="
                            linkHealthById(entry.ethernetLink?.id) === 'healthy'
                              ? 'success'
                              : linkHealthById(entry.ethernetLink?.id) ===
                                  'unhealthy'
                                ? 'error'
                                : 'default'
                          "
                        >
                          {{
                            t(
                              `route_status.health_${linkHealthById(entry.ethernetLink?.id)}`,
                            )
                          }}
                        </n-tag>
                      </div>
                      <div class="tree-identity__sub">
                        <span>
                          {{
                            entry.dev.wifi_info
                              ? entry.dev.wifi_info.wifi_type.t
                              : entry.dev.dev_type
                          }}
                        </span>
                        <span v-if="entry.ethernetLink?.name"
                          >· {{ entry.ethernetLink.name }}</span
                        >
                        <span v-if="statByIfindex.get(entry.dev.index)">
                          · ↑
                          {{
                            formatRate(
                              statByIfindex.get(entry.dev.index)!.stats
                                .egress_bps || 0,
                            )
                          }}
                          ↓
                          {{
                            formatRate(
                              statByIfindex.get(entry.dev.index)!.stats
                                .ingress_bps || 0,
                            )
                          }}
                        </span>
                      </div>
                    </div>
                  </div>

                  <div class="tree-row__right" @click.stop>
                    <div class="tree-services">
                      <InterfaceServices
                        :node="entry.dev"
                        @refresh="refreshAll"
                      />
                    </div>
                    <WifiModeChange
                      v-if="
                        showSwitch(entry.dev).wifi ||
                        showSwitch(entry.dev).station
                      "
                      :iface_name="entry.dev.name"
                      :wifi_info="entry.dev.wifi_mode"
                      :show_switch="showSwitch(entry.dev)"
                      @refresh="refreshAll"
                    />
                    <n-button
                      v-if="isAdoptableIface(entry.dev) && !entry.dev.managed"
                      size="tiny"
                      secondary
                      type="primary"
                      :loading="managingIfaceName === entry.dev.name"
                      @click="adoptIface(entry.dev)"
                    >
                      {{ t("topology.physical.manage_iface") }}
                    </n-button>
                    <n-dropdown
                      v-if="entry.dev.present"
                      trigger="click"
                      :options="createMenuOptions(entry.dev, true)"
                      @select="handleCreateSelect($event, entry.dev)"
                    >
                      <n-button
                        quaternary
                        circle
                        size="tiny"
                        :title="t('topology.physical.create_dependent')"
                      >
                        <template #icon
                          ><n-icon :component="AddIcon"
                        /></template>
                      </n-button>
                    </n-dropdown>
                    <n-popconfirm
                      v-if="entry.dev.can_delete_offline"
                      @positive-click="deleteOfflineIface(entry.dev)"
                    >
                      <template #trigger>
                        <n-button
                          quaternary
                          circle
                          size="tiny"
                          type="error"
                          :title="t('topology.physical.delete_offline')"
                        >
                          <template #icon>
                            <n-icon :component="TrashIcon" />
                          </template>
                        </n-button>
                      </template>
                      {{ t("topology.physical.delete_offline_confirm") }}
                    </n-popconfirm>
                    <n-tag size="small" :type="statusTagType(entry.dev)">
                      {{ statusText(entry.dev) }}
                    </n-tag>
                  </div>
                </div>

                <!-- Children under this Physical NIC (VLAN sub-interfaces & dependent PPPoE links) -->
                <div
                  v-if="
                    nicHasChildren(entry) &&
                    isExpanded(`nic:${entry.dev.index}`)
                  "
                  class="tree-children"
                >
                  <!-- Child: VLAN sub-interfaces -->
                  <template
                    v-for="vlan in entry.vlanDependents"
                    :key="vlan.dev.index"
                  >
                    <div
                      class="tree-row is-child"
                      :class="{
                        'is-selected': selectedIfaceId === vlan.dev.index,
                        'is-unmanaged': !vlan.dev.managed,
                        'is-missing': !vlan.dev.present,
                      }"
                      @click="selectDev(vlan.dev)"
                    >
                      <div class="tree-row__left">
                        <span
                          class="tree-icon is-small"
                          :class="{
                            'is-wan': vlan.dev.zone_type === IfaceZoneType.wan,
                            'is-lan': vlan.dev.zone_type === IfaceZoneType.lan,
                          }"
                        >
                          <n-icon :component="ifaceIcon({ vlan: true })" />
                        </span>
                        <div class="tree-identity">
                          <div class="tree-identity__main">
                            <n-tag size="tiny" type="info">
                              {{
                                vlan.vlanId !== undefined
                                  ? `VLAN ${vlan.vlanId}`
                                  : "VLAN"
                              }}
                            </n-tag>
                            <span class="tree-name">{{ vlan.dev.name }}</span>
                            <IfaceMemberships
                              :dev="vlan.dev"
                              @select="selectDev(vlan.dev)"
                            />
                            <n-tag
                              v-if="!vlan.dev.managed"
                              size="tiny"
                              class="tree-unmanaged-tag"
                            >
                              {{ t("topology.physical.unmanaged") }}
                            </n-tag>
                            <n-tag
                              size="tiny"
                              :type="zoneTagType(vlan.dev.zone_type)"
                            >
                              {{
                                vlan.dev.zone_type === IfaceZoneType.undefined
                                  ? t("interface.zone_undefined")
                                  : vlan.dev.zone_type.toUpperCase()
                              }}
                            </n-tag>
                            <button
                              v-if="vlan.parentBridge"
                              type="button"
                              class="tree-bridge-pill"
                              @click.stop="selectDev(vlan.parentBridge)"
                            >
                              <n-icon
                                :component="
                                  ifaceIcon({
                                    docker:
                                      vlan.parentBridge?.name === 'docker0',
                                    bridge: true,
                                  })
                                "
                                size="12"
                              />
                              <span>{{ vlan.parentBridge.name }}</span>
                            </button>
                            <span
                              v-if="vlan.ethernetLink?.name"
                              class="tree-child-label"
                              >{{ vlan.ethernetLink.name }}</span
                            >
                            <n-tag
                              v-if="linkHealthById(vlan.ethernetLink?.id)"
                              size="tiny"
                              :type="
                                linkHealthById(vlan.ethernetLink?.id) ===
                                'healthy'
                                  ? 'success'
                                  : linkHealthById(vlan.ethernetLink?.id) ===
                                      'unhealthy'
                                    ? 'error'
                                    : 'default'
                              "
                            >
                              {{
                                t(
                                  `route_status.health_${linkHealthById(vlan.ethernetLink?.id)}`,
                                )
                              }}
                            </n-tag>
                          </div>
                        </div>
                      </div>

                      <div class="tree-row__right" @click.stop>
                        <div class="tree-services">
                          <InterfaceServices
                            :node="vlan.dev"
                            @refresh="refreshAll"
                          />
                        </div>
                        <n-button
                          v-if="vlan.dev.can_create_dev"
                          size="tiny"
                          secondary
                          type="primary"
                          :loading="creatingDevName === vlan.dev.name"
                          @click="createMissingDev(vlan.dev)"
                        >
                          {{ t("topology.physical.create_dev") }}
                        </n-button>
                        <n-button
                          v-if="isAdoptableIface(vlan.dev) && !vlan.dev.managed"
                          size="tiny"
                          secondary
                          type="primary"
                          :loading="managingIfaceName === vlan.dev.name"
                          @click="adoptIface(vlan.dev)"
                        >
                          {{ t("topology.physical.manage_iface") }}
                        </n-button>
                        <n-dropdown
                          v-if="showSwitch(vlan.dev).pppd"
                          trigger="click"
                          :options="createMenuOptions(vlan.dev, false)"
                          @select="handleCreateSelect($event, vlan.dev)"
                        >
                          <n-button
                            quaternary
                            circle
                            size="tiny"
                            :title="t('topology.physical.create_dependent')"
                          >
                            <template #icon
                              ><n-icon :component="AddIcon"
                            /></template>
                          </n-button>
                        </n-dropdown>
                        <n-popconfirm
                          v-if="vlan.dev.can_delete_offline"
                          @positive-click="deleteOfflineIface(vlan.dev)"
                        >
                          <template #trigger>
                            <n-button
                              quaternary
                              circle
                              size="tiny"
                              type="error"
                              :title="t('topology.physical.delete_offline')"
                            >
                              <template #icon>
                                <n-icon :component="TrashIcon" />
                              </template>
                            </n-button>
                          </template>
                          {{ t("topology.physical.delete_offline_confirm") }}
                        </n-popconfirm>
                        <n-popconfirm
                          v-else-if="canDeleteVlan(vlan.dev)"
                          @positive-click="deleteVlan(vlan.dev)"
                        >
                          <template #trigger>
                            <n-button
                              quaternary
                              circle
                              size="tiny"
                              type="error"
                            >
                              <template #icon>
                                <n-icon :component="TrashIcon" />
                              </template>
                            </n-button>
                          </template>
                          {{ t("topology.panel.delete_vlan_confirm") }}
                        </n-popconfirm>
                        <n-tag size="tiny" :type="statusTagType(vlan.dev)">
                          {{ statusText(vlan.dev) }}
                        </n-tag>
                      </div>
                    </div>

                    <!-- Grandchild: PPPoE links attached to this VLAN -->
                    <div
                      v-for="dep in vlan.pppDependents"
                      :key="dep.link.id"
                      class="tree-row is-child is-grandchild"
                      :class="{
                        'is-selected':
                          dep.dev &&
                          !dep.dev.virtual &&
                          selectedIfaceId === dep.dev.index,
                      }"
                      @click="selectPppDependent(dep)"
                    >
                      <div class="tree-row__left">
                        <span class="tree-icon is-wan is-small">
                          <n-icon :component="ifaceIcon({ wan: true })" />
                        </span>
                        <div class="tree-identity">
                          <div class="tree-identity__main">
                            <n-tag size="tiny" type="warning">PPPoE</n-tag>
                            <span class="tree-name">{{
                              dep.pppIfaceName
                            }}</span>
                            <span v-if="dep.link.name" class="tree-child-label">
                              {{ dep.link.name }}
                            </span>
                          </div>
                        </div>
                      </div>

                      <div class="tree-row__right" @click.stop>
                        <div v-if="dep.dev" class="tree-services">
                          <InterfaceServices
                            :node="dep.dev"
                            @refresh="refreshAll"
                          />
                        </div>
                        <n-popconfirm
                          v-if="canDeletePppd(dep.link)"
                          @positive-click="deletePppd(dep.link)"
                        >
                          <template #trigger>
                            <n-button
                              quaternary
                              circle
                              size="tiny"
                              type="error"
                            >
                              <template #icon>
                                <n-icon :component="TrashIcon" />
                              </template>
                            </n-button>
                          </template>
                          {{ t("common.confirm_delete") }}
                        </n-popconfirm>
                        <n-button
                          quaternary
                          circle
                          size="tiny"
                          @click="pppdEditLink = dep.link"
                        >
                          <template #icon
                            ><n-icon :component="EditIcon"
                          /></template>
                        </n-button>
                        <n-tag size="tiny" :type="pppStatusTagType(dep)">
                          {{ pppStatusText(dep) }}
                        </n-tag>
                      </div>
                    </div>
                  </template>

                  <!-- Child: Attached PPPoE links -->
                  <div
                    v-for="dep in entry.pppDependents"
                    :key="dep.link.id"
                    class="tree-row is-child"
                    :class="{
                      'is-selected':
                        dep.dev &&
                        !dep.dev.virtual &&
                        selectedIfaceId === dep.dev.index,
                    }"
                    @click="selectPppDependent(dep)"
                  >
                    <div class="tree-row__left">
                      <span class="tree-icon is-wan is-small">
                        <n-icon :component="ifaceIcon({ wan: true })" />
                      </span>
                      <div class="tree-identity">
                        <div class="tree-identity__main">
                          <n-tag size="tiny" type="warning">PPPoE</n-tag>
                          <span class="tree-name">{{ dep.pppIfaceName }}</span>
                          <span v-if="dep.link.name" class="tree-child-label">
                            {{ dep.link.name }}
                          </span>
                        </div>
                      </div>
                    </div>

                    <div class="tree-row__right" @click.stop>
                      <div v-if="dep.dev" class="tree-services">
                        <InterfaceServices
                          :node="dep.dev"
                          @refresh="refreshAll"
                        />
                      </div>
                      <n-popconfirm
                        v-if="canDeletePppd(dep.link)"
                        @positive-click="deletePppd(dep.link)"
                      >
                        <template #trigger>
                          <n-button quaternary circle size="tiny" type="error">
                            <template #icon
                              ><n-icon :component="TrashIcon"
                            /></template>
                          </n-button>
                        </template>
                        {{ t("common.confirm_delete") }}
                      </n-popconfirm>
                      <n-button
                        quaternary
                        circle
                        size="tiny"
                        @click="pppdEditLink = dep.link"
                      >
                        <template #icon
                          ><n-icon :component="EditIcon"
                        /></template>
                      </n-button>
                      <n-tag size="tiny" :type="pppStatusTagType(dep)">
                        {{ pppStatusText(dep) }}
                      </n-tag>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </section>

          <!-- Tree 2: Virtual Bridges & Aggregated Physical Ports -->
          <section v-if="filteredBridges.length" class="tree-section">
            <header class="tree-section__header">
              <span class="tree-section__dot is-lan" />
              <h3>{{ t("topology.physical.group_bridges") }}</h3>
              <span class="tree-section__count">{{
                filteredBridges.length
              }}</span>
            </header>

            <div class="tree-list">
              <div
                v-for="bridge in filteredBridges"
                :key="bridge.dev.index"
                class="tree-branch"
              >
                <!-- Parent Row: Bridge -->
                <div
                  class="tree-row"
                  :class="{
                    'is-selected': selectedIfaceId === bridge.dev.index,
                    'is-unmanaged': !bridge.dev.managed,
                    'is-missing': !bridge.dev.present,
                  }"
                  @click="selectDev(bridge.dev)"
                >
                  <div class="tree-row__left">
                    <button
                      v-if="bridge.members.length > 0"
                      type="button"
                      class="tree-toggle"
                      @click.stop="toggleCollapse(`br:${bridge.dev.index}`)"
                    >
                      <n-icon
                        :component="
                          isExpanded(`br:${bridge.dev.index}`)
                            ? ChevronDownIcon
                            : ChevronRightIcon
                        "
                        size="14"
                      />
                    </button>
                    <span v-else class="tree-toggle-spacer" />

                    <span
                      class="tree-carrier"
                      :class="{ 'is-up': bridge.dev.carrier }"
                    />
                    <span class="tree-icon is-lan">
                      <n-icon
                        :component="
                          ifaceIcon({
                            docker: bridge.dev.name === 'docker0',
                            bridge: true,
                          })
                        "
                      />
                    </span>

                    <div class="tree-identity">
                      <div class="tree-identity__main">
                        <span class="tree-name">{{ bridge.dev.name }}</span>
                        <n-tag
                          v-if="bridge.dev.name === 'docker0'"
                          type="info"
                          size="tiny"
                          >{{ t("topology.physical.docker_managed") }}</n-tag
                        >
                        <n-tag
                          v-else-if="!bridge.dev.managed"
                          size="tiny"
                          class="tree-unmanaged-tag"
                        >
                          {{ t("topology.physical.unmanaged") }}
                        </n-tag>
                        <n-tag
                          size="tiny"
                          v-if="bridge.dev.name !== 'docker0'"
                          :type="zoneTagType(bridge.dev.zone_type)"
                        >
                          {{
                            bridge.dev.zone_type === IfaceZoneType.undefined
                              ? t("interface.zone_undefined")
                              : bridge.dev.zone_type.toUpperCase()
                          }}
                        </n-tag>
                        <IfaceMemberships
                          :dev="bridge.dev"
                          @select="selectDev(bridge.dev)"
                        />
                        <span
                          v-if="bridge.dev.name !== 'docker0'"
                          class="tree-child-label"
                        >
                          {{ t("topology.physical.bridge_depends_on") }} ({{
                            bridge.members.length
                          }})
                        </span>
                      </div>
                      <div class="tree-identity__sub">
                        <span>{{ t("topology.bridge") }}</span>
                      </div>
                    </div>
                  </div>

                  <div class="tree-row__right" @click.stop>
                    <div class="tree-services">
                      <InterfaceServices
                        :node="bridge.dev"
                        @refresh="refreshAll"
                      />
                    </div>
                    <n-button
                      v-if="
                        bridge.dev.name !== 'docker0' &&
                        bridge.dev.can_create_dev
                      "
                      size="tiny"
                      secondary
                      type="primary"
                      :loading="creatingDevName === bridge.dev.name"
                      @click="createMissingDev(bridge.dev)"
                    >
                      {{ t("topology.physical.create_dev") }}
                    </n-button>
                    <n-popconfirm
                      v-if="
                        bridge.dev.name !== 'docker0' &&
                        bridge.dev.can_delete_offline
                      "
                      @positive-click="deleteOfflineIface(bridge.dev)"
                    >
                      <template #trigger>
                        <n-button
                          quaternary
                          circle
                          size="tiny"
                          type="error"
                          :title="t('topology.physical.delete_offline')"
                        >
                          <template #icon>
                            <n-icon :component="TrashIcon" />
                          </template>
                        </n-button>
                      </template>
                      {{ t("topology.physical.delete_offline_confirm") }}
                    </n-popconfirm>
                    <n-button
                      v-if="
                        isAdoptableIface(bridge.dev) &&
                        !bridge.dev.managed &&
                        bridge.dev.name !== 'docker0'
                      "
                      size="tiny"
                      secondary
                      type="primary"
                      :loading="managingIfaceName === bridge.dev.name"
                      @click="adoptIface(bridge.dev)"
                    >
                      {{ t("topology.physical.manage_iface") }}
                    </n-button>
                    <n-tag size="small" :type="statusTagType(bridge.dev)">
                      {{ statusText(bridge.dev) }}
                    </n-tag>
                  </div>
                </div>

                <!-- Children: Physical Member Ports -->
                <div
                  v-if="
                    bridge.members.length > 0 &&
                    isExpanded(`br:${bridge.dev.index}`)
                  "
                  class="tree-children"
                >
                  <div
                    v-for="member in bridge.members"
                    :key="member.index"
                    class="tree-row is-child"
                    :class="{
                      'is-selected': selectedIfaceId === member.index,
                      'is-missing': !member.present,
                    }"
                    @click="selectDev(member)"
                  >
                    <div class="tree-row__left">
                      <span
                        class="tree-carrier"
                        :class="{ 'is-up': member.carrier }"
                      />
                      <span class="tree-icon is-small">
                        <n-icon
                          :component="
                            ifaceIcon({
                              wifi: Boolean(member.wifi_info),
                              vlan: isVlanDev(member),
                            })
                          "
                        />
                      </span>
                      <div class="tree-identity">
                        <div class="tree-identity__main">
                          <span class="tree-name">{{ member.name }}</span>
                          <span class="tree-child-label">
                            {{
                              member.wifi_info
                                ? member.wifi_info.wifi_type.t
                                : member.dev_type
                            }}
                          </span>
                        </div>
                      </div>
                    </div>
                    <div class="tree-row__right">
                      <n-tag size="tiny" :type="statusTagType(member)">
                        {{ statusText(member) }}
                      </n-tag>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </section>

          <!-- Tree 4: Other Virtual Devices (Fallback) -->
          <section v-if="filteredOtherDevices.length" class="tree-section">
            <header class="tree-section__header">
              <span class="tree-section__dot is-unassigned" />
              <h3>{{ t("topology.physical.group_other_virtual") }}</h3>
              <span class="tree-section__count">
                {{ filteredOtherDevices.length }}
              </span>
            </header>
            <div class="tree-list">
              <div
                v-for="dev in filteredOtherDevices"
                :key="dev.index"
                class="tree-branch"
              >
                <div
                  class="tree-row"
                  :class="{
                    'is-selected': selectedIfaceId === dev.index,
                    'is-unmanaged': !dev.managed,
                    'is-missing': !dev.present,
                  }"
                  @click="selectDev(dev)"
                >
                  <div class="tree-row__left">
                    <span class="tree-toggle-spacer" />
                    <span class="tree-icon">
                      <n-icon
                        :component="
                          ifaceIcon({
                            wifi: Boolean(dev.wifi_info),
                            vlan: isVlanDev(dev),
                            wan: dev.dev_type === 'ppp' || dev.virtual,
                          })
                        "
                      />
                    </span>
                    <div class="tree-identity">
                      <div class="tree-identity__main">
                        <span class="tree-name">{{ dev.name }}</span>
                        <IfaceMemberships :dev="dev" @select="selectDev(dev)" />
                        <n-tag
                          v-if="!dev.managed"
                          size="tiny"
                          class="tree-unmanaged-tag"
                        >
                          {{ t("topology.physical.unmanaged") }}
                        </n-tag>
                        <span class="tree-child-label">{{ dev.dev_type }}</span>
                      </div>
                    </div>
                  </div>
                  <div class="tree-row__right" @click.stop>
                    <div class="tree-services">
                      <InterfaceServices :node="dev" @refresh="refreshAll" />
                    </div>
                    <n-button
                      v-if="dev.can_create_dev"
                      size="tiny"
                      secondary
                      type="primary"
                      :loading="creatingDevName === dev.name"
                      @click="createMissingDev(dev)"
                    >
                      {{ t("topology.physical.create_dev") }}
                    </n-button>
                    <n-button
                      v-if="isAdoptableIface(dev) && !dev.managed"
                      size="tiny"
                      secondary
                      type="primary"
                      :loading="managingIfaceName === dev.name"
                      @click="adoptIface(dev)"
                    >
                      {{ t("topology.physical.manage_iface") }}
                    </n-button>
                    <n-popconfirm
                      v-if="dev.can_delete_offline"
                      @positive-click="deleteOfflineIface(dev)"
                    >
                      <template #trigger>
                        <n-button
                          quaternary
                          circle
                          size="tiny"
                          type="error"
                          :title="t('topology.physical.delete_offline')"
                        >
                          <template #icon>
                            <n-icon :component="TrashIcon" />
                          </template>
                        </n-button>
                      </template>
                      {{ t("topology.physical.delete_offline_confirm") }}
                    </n-popconfirm>
                    <n-popconfirm
                      v-else-if="
                        dev.create_dev_type?.t === 'vlan' && canDeleteVlan(dev)
                      "
                      @positive-click="deleteVlan(dev)"
                    >
                      <template #trigger>
                        <n-button quaternary circle size="tiny" type="error">
                          <template #icon>
                            <n-icon :component="TrashIcon" />
                          </template>
                        </n-button>
                      </template>
                      {{ t("topology.panel.delete_vlan_confirm") }}
                    </n-popconfirm>
                    <n-tag size="small" :type="statusTagType(dev)">
                      {{ statusText(dev) }}
                    </n-tag>
                  </div>
                </div>
              </div>
            </div>
          </section>

          <section
            v-if="
              filteredLans.length ||
              (base && !topology.networks.length && !searchQuery)
            "
            class="tree-section"
          >
            <header class="tree-section__header">
              <span class="tree-section__dot is-lan" />
              <h3>{{ t("lan.title") }}</h3>
              <span class="tree-section__count">{{ filteredLans.length }}</span>
            </header>
            <n-text v-if="!filteredLans.length" depth="3">{{
              t("lan.empty")
            }}</n-text>
            <div v-else class="tree-list">
              <button
                v-for="lan in filteredLans"
                :key="lan.id"
                type="button"
                class="tree-branch tree-row lan-row"
                :class="{ 'is-selected': lan.id === selectedLan }"
                :aria-pressed="lan.id === selectedLan"
                @click="selectedLan = lan.id"
              >
                <span class="tree-row__left">
                  <span class="tree-toggle-spacer" />
                  <span class="tree-icon is-lan"
                    ><n-icon :component="LanIcon"
                  /></span>
                  <span class="tree-identity">
                    <span class="tree-identity__main"
                      ><span class="tree-name">{{
                        lan.name || lanIface(lan)
                      }}</span>
                      <n-tag size="tiny" type="info">{{
                        lan.mode.t === "vlan_filtering"
                          ? "VID " + lan.mode.vid
                          : lan.name && lan.name !== lan.mode.iface_name
                            ? lan.mode.iface_name
                            : t(
                                lan.mode.create_bridge
                                  ? "lan.bridge"
                                  : "lan.direct",
                              )
                      }}</n-tag></span
                    >
                    <span
                      v-if="lan.members.length"
                      class="tree-identity__sub"
                      >{{ lan.members.join(" · ") }}</span
                    >
                  </span>
                </span>
                <span
                  v-if="
                    lan.mode.t === 'vlan_filtering' || lan.mode.create_bridge
                  "
                  class="tree-section__count"
                  >{{
                    t("topology.logical.member_count", {
                      count: lan.members.length,
                    })
                  }}</span
                >
              </button>
            </div>
          </section>

          <OrphanLanServices
            v-if="!dirty"
            @changed="emit('refresh')"
            :query="searchQuery"
            @count="filteredOrphanLanCount = $event"
          />

          <!-- Tree 3: Orphan WAN Links (Missing Physical NIC, delete-only) -->
          <section v-if="filteredOrphanWanLinks.length" class="tree-section">
            <header class="tree-section__header">
              <span class="tree-section__dot is-error" />
              <h3>{{ t("topology.physical.group_orphan_wan_links") }}</h3>
              <span class="tree-section__count">
                {{ filteredOrphanWanLinks.length }}
              </span>
            </header>

            <div class="tree-list">
              <div
                v-for="link in filteredOrphanWanLinks"
                :key="link.id"
                class="tree-branch"
              >
                <div class="tree-row is-readonly">
                  <div class="tree-row__left">
                    <span class="tree-toggle-spacer" />
                    <span class="tree-icon is-wan">
                      <n-icon :component="ifaceIcon({ wan: true })" />
                    </span>
                    <div class="tree-identity">
                      <div class="tree-identity__main">
                        <span class="tree-name">
                          {{
                            link.name ||
                            link.ppp_iface_name ||
                            link.attach_iface_name
                          }}
                        </span>
                        <n-tag size="tiny" type="warning">
                          {{ link.kind.t === "pppd" ? "PPPoE" : "Ethernet" }}
                        </n-tag>
                        <n-tag size="tiny" type="error">
                          {{
                            t("topology.physical.missing_iface", {
                              name: link.attach_iface_name,
                            })
                          }}
                        </n-tag>
                      </div>
                      <div class="tree-identity__sub">
                        <span v-if="link.ppp_iface_name">
                          {{ link.attach_iface_name }} →
                          {{ link.ppp_iface_name }}
                        </span>
                        <span v-else>{{ link.attach_iface_name }}</span>
                      </div>
                    </div>
                  </div>

                  <div class="tree-row__right">
                    <n-popconfirm @positive-click="deleteOrphanWanLink(link)">
                      <template #trigger>
                        <n-button size="tiny" type="error" secondary>
                          <template #icon
                            ><n-icon :component="TrashIcon"
                          /></template>
                          {{ t("topology.physical.delete_orphan_link") }}
                        </n-button>
                      </template>
                      {{ t("common.confirm_delete") }}
                    </n-popconfirm>
                  </div>
                </div>
              </div>
            </div>
          </section>

          <n-empty
            v-if="
              !filteredLans.length &&
              !!searchQuery &&
              !filteredPhysicalNics.length &&
              !filteredBridges.length &&
              !filteredOrphanWanLinks.length &&
              !filteredOrphanLanCount &&
              !filteredOtherDevices.length
            "
            :description="t('topology.empty_interfaces')"
            style="margin-top: 48px"
          />
        </div>
      </n-scrollbar>
    </div>
    <DefineDetail>
      <LanDetailPanel v-if="active" :key="active.id" @select="selectDev" />
      <TopologyDetailPanel
        v-else-if="selectedIface"
        :node="selectedIface"
        :in-drawer="isDrawerMode"
        @close="closeDetail"
      />
    </DefineDetail>
    <aside
      v-if="(selectedIface || active) && !isDrawerMode"
      class="physical-detail-aside"
    >
      <Detail />
    </aside>
    <n-drawer
      v-if="isDrawerMode"
      placement="bottom"
      height="85%"
      :show="!!selectedIface || !!active"
      @update:show="!$event && closeDetail()"
    >
      <div class="drawer-detail">
        <Detail />
        <LanSaveActions />
      </div>
    </n-drawer>
    <VlanCreateModal
      v-if="vlanCreateParentIface !== null"
      :show="true"
      :parent_iface_name="vlanCreateParentIface"
      @update:show="!$event && (vlanCreateParentIface = null)"
      @refresh="refreshAll"
    />
    <PPPDCreateConfigModal
      v-if="pppdCreateAttachIface !== null"
      :show="true"
      :attach_iface_name="pppdCreateAttachIface"
      :origin_value="undefined"
      @update:show="!$event && (pppdCreateAttachIface = null)"
      @refresh="refreshAll"
    />
    <PPPDCreateConfigModal
      v-if="pppdEditLink !== undefined"
      :show="true"
      :attach_iface_name="pppdEditLink.attach_iface_name"
      :origin_value="pppdEditLink"
      @update:show="!$event && (pppdEditLink = undefined)"
      @refresh="refreshAll"
    />
  </div>
</template>

<style scoped>
.physical-shell {
  display: flex;
  align-items: stretch;
  width: 100%;
  height: 100%;
  min-height: 0;
}

.inventory {
  gap: var(--page-gap);
}
.inventory > .lan-actions {
  padding: 0;
}
/* Keep the overlay scrollbar in the gap between the list and the detail panel. */
.inventory > .lan-actions,
.physical-toolbar,
.physical-main {
  padding-inline-end: var(--page-gap);
}
.inventory,
.drawer-detail {
  display: flex;
  flex-direction: column;
  min-height: 0;
  min-width: 0;
  height: 100%;
  flex: 1;
}
.drawer-detail :deep(.topology-detail-shell) {
  min-height: 0;
  flex: 1;
}
.lan-row {
  border: 0;
  background: transparent;
  color: inherit;
  font: inherit;
  text-align: left;
}
.physical-main-scroll {
  flex: 1;
  min-width: 0;
  height: 100%;
  min-height: 0;
}

.physical-main {
  display: flex;
  flex-direction: column;
  gap: var(--page-gap);
}

.physical-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.physical-search {
  flex: 1 1 180px;
  max-width: 310px;
}

.physical-toolbar__actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.tree-section {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.tree-section__header {
  display: flex;
  align-items: center;
  gap: 8px;
}

.tree-section__header h3 {
  margin: 0;
  font-size: 14px;
  font-weight: 650;
  color: var(--pm-text);
}

.tree-section__count {
  font-size: 11.5px;
  padding: 1px 7px;
  border-radius: 4px;
  background: var(--pm-soft);
  color: var(--pm-muted);
  font-variant-numeric: tabular-nums;
}

.tree-section__dot {
  width: 8px;
  height: 8px;
  border-radius: 999px;
}

.tree-section__dot.is-primary {
  background: var(--pm-primary);
}

.tree-section__dot.is-lan {
  background: var(--pm-lan);
}

.tree-section__dot.is-unassigned {
  background: var(--pm-muted);
}

.tree-section__dot.is-error {
  background: v-bind("themeVars.errorColor");
}

.tree-row.is-readonly {
  cursor: default;
}

.tree-row.is-readonly:hover {
  background: transparent;
}

.tree-list {
  display: flex;
  flex-direction: column;
  border: 1px solid var(--pm-border);
  border-radius: 6px;
  background: var(--pm-card);
  overflow: hidden;
}

.tree-branch + .tree-branch {
  border-top: 1px solid var(--pm-border);
}

.tree-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 12px;
  padding: 10px 14px;
  cursor: pointer;
  transition: background-color 0.14s ease;
}

.tree-row:hover {
  background: var(--pm-hover);
}

.tree-row.is-selected {
  background: var(--pm-primary-soft);
}

.tree-row__left {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.tree-row__right {
  margin-left: auto;
  min-width: 0;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: flex-end;
  gap: 6px;
}

.tree-toggle {
  display: inline-grid;
  place-items: center;
  width: 22px;
  height: 22px;
  border: none;
  border-radius: 6px;
  background: transparent;
  color: var(--pm-muted);
  cursor: pointer;
  flex-shrink: 0;
}

.tree-toggle:hover {
  background: var(--pm-soft);
  color: var(--pm-text);
}

.tree-toggle-spacer {
  width: 22px;
  flex-shrink: 0;
}

.tree-carrier {
  width: 7px;
  height: 7px;
  border-radius: 999px;
  flex-shrink: 0;
  background: var(--pm-border);
}

.tree-carrier.is-up {
  background: var(--pm-success);
}

.tree-icon {
  display: grid;
  place-items: center;
  width: 30px;
  height: 30px;
  border-radius: 6px;
  flex-shrink: 0;
  background: var(--pm-soft);
  color: var(--pm-muted);
  font-size: 20px;
  flex-shrink: 0;
}

.tree-icon.is-small {
  width: 24px;
  height: 24px;
  border-radius: 6px;
  font-size: 13px;
}

.tree-icon.is-wan {
  color: var(--pm-wan);
}

.tree-icon.is-lan {
  color: var(--pm-lan);
}

.tree-identity {
  overflow-wrap: anywhere;
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.tree-identity__main {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.tree-identity__sub {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 5px;
  font-size: 11.5px;
  color: var(--pm-muted);
  font-family: var(--font-mono, monospace);
  font-variant-numeric: tabular-nums;
}

.tree-name {
  font-size: 13.5px;
  font-weight: 650;
  color: var(--pm-text);
}

.tree-child-label {
  font-size: 12px;
  color: var(--pm-muted);
}

:deep(.tree-bridge-pill) {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 1px 7px;
  border-radius: 4px;
  max-width: 100%;
  overflow-wrap: anywhere;
  border: 1px solid color-mix(in srgb, var(--pm-lan) 45%, transparent);
  background: color-mix(in srgb, var(--pm-lan) 12%, transparent);
  color: var(--pm-lan);
  font: inherit;
  font-size: 11px;
  font-weight: 600;
  line-height: 1.5;
  cursor: pointer;
  transition: background-color 0.14s ease;
}

:deep(.tree-bridge-pill:hover) {
  background: color-mix(in srgb, var(--pm-lan) 22%, transparent);
}

.tree-services:empty {
  display: none;
}

/* Clean full-width tree children with subtle vertical guide line */
.tree-children {
  position: relative;
  background: color-mix(in srgb, var(--pm-soft) 35%, transparent);
}

.tree-row.is-child {
  position: relative;
  padding: 8px 14px 8px 50px;
  border-top: 1px solid color-mix(in srgb, var(--pm-border) 50%, transparent);
}

.tree-row.is-child::before {
  content: "";
  position: absolute;
  left: 25px;
  top: 0;
  bottom: 0;
  width: 1.5px;
  background: color-mix(in srgb, var(--pm-border) 85%, transparent);
}

.tree-row.is-child:last-child::before {
  bottom: 50%;
}

.tree-row.is-child::after {
  content: "";
  position: absolute;
  left: 25px;
  top: 50%;
  width: 16px;
  height: 1.5px;
  background: color-mix(in srgb, var(--pm-border) 85%, transparent);
}

.tree-row.is-grandchild {
  padding-left: 78px;
}

.tree-row.is-grandchild::before {
  left: 53px;
}

.tree-row.is-grandchild::after {
  left: 53px;
}

.tree-row.is-unmanaged .tree-name {
  opacity: 0.78;
}

.tree-row.is-unmanaged .tree-icon {
  opacity: 0.72;
}

.tree-row.is-missing {
  background-image: repeating-linear-gradient(
    -45deg,
    color-mix(in srgb, var(--pm-error) 8%, transparent) 0px,
    color-mix(in srgb, var(--pm-error) 8%, transparent) 8px,
    transparent 8px,
    transparent 16px
  );
}

.tree-row.is-missing:hover {
  background-color: var(--pm-hover);
}

.tree-row.is-missing.is-selected {
  background-color: var(--pm-primary-soft);
}

.tree-row.is-missing .tree-name,
.tree-row.is-missing .tree-icon {
  opacity: 0.72;
}

.tree-unmanaged-tag {
  border: 1px dashed color-mix(in srgb, var(--pm-muted) 65%, transparent) !important;
  background: transparent !important;
  color: var(--pm-muted) !important;
}

@media (max-width: 640px) {
  .physical-search {
    max-width: none;
  }
  .tree-row {
    padding: 10px;
  }
  .tree-toggle-spacer {
    display: none;
  }
  .tree-row__left {
    gap: 5px;
  }
  .tree-row__right {
    gap: 4px;
  }
  .tree-icon {
    width: 24px;
    height: 24px;
  }
  .tree-identity__main {
    gap: 4px;
  }
  .drawer-detail :deep(.editor) {
    border: 0;
    border-radius: 0;
  }
}

.physical-detail-aside {
  width: var(--topology-detail-width);
  flex-shrink: 0;
  height: 100%;
  min-height: 0;
  display: flex;
  flex-direction: column;
}

.physical-detail-aside :deep(.topology-detail-shell) {
  height: auto;
  max-height: 100%;
  min-height: 0;
}

.physical-detail-aside :deep(.topology-detail) {
  box-sizing: border-box;
  max-height: 100%;
}
</style>
