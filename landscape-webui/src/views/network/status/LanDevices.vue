<script lang="ts" setup>
import ResourceLink from "@/components/common/ResourceLink.vue";
import { useLanNetworkStore } from "@/stores/network/lan_network";
import type {
  LanDeviceView,
  EnrolledDevice,
} from "@landscape-router/types/api/schemas";

import type { LanClient } from "@/lib/network/lan";
import {
  addressRow,
  compareAddresses,
  formatDeviceName,
  ipFilter,
  type IpSort,
  type IpFamily,
} from "@/lib/network/lan_device";
import { useMobileLayout } from "@/composables/useMobileLayout";
import { useDeviceTagFilter } from "@/composables/useDeviceTagFilter";
import {
  AddCircleIcon,
  ChevronDownIcon,
  ChevronUpIcon,
  EditIcon,
  RefreshIcon,
  SearchIcon,
  SortIcon,
} from "@/icons";
import { computed, nextTick, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { useLanDeviceFocus } from "@/composables/useLanDeviceFocus";
import { useListFocus } from "@/composables/useRouteFocus";
import { useRoute } from "vue-router";
import { useThemeVars } from "naive-ui";
import type { CountdownInst, SelectOption } from "naive-ui";

import { useFrontEndStore } from "@/stores/app/front_end_config";
import { usePreferenceStore } from "@/stores/app/preference";
import { useEnrolledDeviceStore } from "@/stores/network/enrolled_device";
import { useLanDeviceStore } from "@/stores/network/lan_device";
import DeviceIcon from "@/components/network/device/DeviceIcon.vue";
import EnrolledDeviceEditModal from "@/components/network/device/EnrolledDeviceEditModal.vue";
import PresenceDots from "@/components/network/lan_device/PresenceDots.vue";

const networks = useLanNetworkStore();
const route = useRoute();
const theme = useThemeVars();
const { t } = useI18n();
const frontEndStore = useFrontEndStore();
const prefStore = usePreferenceStore();
const enrolledDeviceStore = useEnrolledDeviceStore();
const lanDeviceStore = useLanDeviceStore();
const { filterTag, loadTags, matchesTag } = useDeviceTagFilter();

const loading = ref(false);
const mobile = useMobileLayout();

void networks.load().catch(() => undefined);
void loadTags();

async function refresh(force = false) {
  loading.value = true;
  try {
    await Promise.all([
      networks.load(),
      lanDeviceStore.UPDATE_INFO(),
      enrolledDeviceStore.UPDATE_INFO(force),
      force && loadTags(),
    ]);
  } finally {
    loading.value = false;
  }
}

// ── Filters ──
const iface_filter = ref<string | null>("all");
const online_filter = ref("online");

const ipSearch = ref("");
const ipColumns = ["ipv4", "ipv6"] as const;
const sort = ref<IpSort>();

function toggleSort(family: IpFamily) {
  if (sort.value?.family !== family)
    sort.value = { family, order: "ascending" };
  else if (sort.value.order === "ascending")
    sort.value = { family, order: "descending" };
  else sort.value = undefined;
}

function resetFilters(iface = "all", status = "all") {
  ipSearch.value = "";
  iface_filter.value = iface;
  online_filter.value = status;
  filterTag.value = null;
}

const iface_options = computed<SelectOption[]>(() => {
  const names = new Set<string>();
  for (const device of lanDeviceStore.devicesWithInterfaces) {
    if (device.iface_name) names.add(device.iface_name);
  }
  return [
    { label: t("lan_device.filter_all"), value: "all" },
    ...Array.from(names)
      .sort()
      .map((name) => ({ label: name, value: name })),
  ];
});

const online_options = computed<SelectOption[]>(() => [
  { label: t("lan_device.filter_all"), value: "all" },
  { label: t("lan_device.online_yes"), value: "online" },
  { label: t("lan_device.online_no"), value: "offline" },
]);

const addressRows = computed(() =>
  lanDeviceStore.devicesWithInterfaces.map(addressRow),
);
const show_devices = computed(() => {
  const search = ipSearch.value.trim();
  const matchesIp = ipFilter(search);
  const rows = [];
  for (const row of addressRows.value) {
    const { device } = row;
    if (
      iface_filter.value &&
      iface_filter.value !== "all" &&
      device.iface_name !== iface_filter.value
    )
      continue;
    if (online_filter.value === "online" && !device.online) continue;
    if (online_filter.value === "offline" && device.online) continue;
    if (!matchesTag(device)) continue;
    const matchingV6 =
      !!search && device.ipv6_addrs.some(({ ip }) => matchesIp(ip));
    if (search && !matchingV6 && !(device.ipv4 && matchesIp(device.ipv4.ip)))
      continue;
    rows.push({ ...row, matchingV6 });
  }
  return sort.value ? rows.sort(compareAddresses(sort.value)) : rows;
});

const ready = ref(false);
const highlightedEntry = ref<string>();
const focus = useListFocus(
  computed(() => lanDeviceStore.devicesWithInterfaces),
  (device) => device.entry_id,
  "entry",
  {
    focus: useLanDeviceFocus(() => ready.value),
    ready: () => ready.value,
    reveal(id) {
      highlightedEntry.value = id;
      if (!show_devices.value.some(({ device }) => device.entry_id === id))
        resetFilters();
    },
  },
);
const expandedDevice = computed(() =>
  mobile.value ? focus.selected.value?.entry_id : undefined,
);

watch(
  () => route.query.iface,
  (iface) => {
    resetFilters(typeof iface === "string" && iface ? iface : "all", "online");
  },
  { immediate: true },
);
watch(
  [
    () => route.query.device_id,
    () => route.query.entry,
    () => route.query.iface,
  ],
  async ([deviceId, entry, iface], _, onCleanup) => {
    highlightedEntry.value = undefined;
    ready.value = false;
    if (!deviceId && !entry && !iface) return;
    let cancelled = false;
    onCleanup(() => {
      cancelled = true;
    });
    try {
      await Promise.all([
        !lanDeviceStore.devices.length && lanDeviceStore.UPDATE_INFO(),
        deviceId && enrolledDeviceStore.UPDATE_INFO(),
      ]);
      if (!cancelled) ready.value = true;
    } catch {
      // Keep the incoming target until the directory can be loaded.
    }
  },
  { immediate: true, flush: "sync" },
);

// ── Static-IP mismatch warning (same rule as the retired DHCPv4 table) ──
function bindingAppliesToIface(
  binding: EnrolledDevice | undefined,
  iface_name?: string,
): boolean {
  if (!binding) return false;
  return (
    !!binding.lan_network_id &&
    binding.lan_network_id === networks.idForIface(iface_name)
  );
}

function hasConfiguredIpv4Mismatch(
  observedIp: string,
  mac?: string,
  iface_name?: string,
): boolean {
  const binding = enrolledDeviceStore.GET_BINDING(mac);
  if (!bindingAppliesToIface(binding, iface_name)) return false;
  const configuredIpv4 = binding?.ipv4;
  return !!configuredIpv4 && configuredIpv4 !== observedIp;
}

function getConfiguredIpv4(mac?: string): string | undefined {
  return enrolledDeviceStore.GET_BINDING(mac)?.ipv4;
}

function device_name(device: LanClient): string {
  if (frontEndStore.presentation_mode) return formatDeviceName(device, true);
  return enrolledDeviceStore.GET_NAME_WITH_FALLBACK(
    device.mac,
    device.display_name || device.hostname || device.mac,
  );
}

// IPv6 'static' means the address is generated from the device's enrolled
// static suffix; label it distinctly from an IPv4 static address.
// 'link_local' is an API scope classification: fe80::/10 addresses are
// auto-generated on every interface and carry no assignment semantics.
function ipv6_source_label(source: string): string {
  if (source === "static") return t("lan_device.source_static_suffix");
  return t(`lan_device.source_${source}`);
}

// ── Lease countdown ──
const countdownRefs = ref<CountdownInst[]>([]);

watch(
  () => lanDeviceStore.devices,
  async () => {
    await nextTick();
    countdownRefs.value.forEach((c) => c?.reset());
  },
);

let refreshTimer: number | null = null;
function on_countdown_finish() {
  if (refreshTimer) clearTimeout(refreshTimer);
  refreshTimer = window.setTimeout(async () => {
    await refresh();
    refreshTimer = null;
  }, 3000);
}

// n-countdown's `duration` is milliseconds remaining from now, not a
// target timestamp; clamp at zero so an expired lease finishes (and
// triggers the debounced refresh) instead of counting up backwards.
function lease_remaining_ms(device: LanDeviceView): number {
  const lease = device.dhcp_lease;
  if (!lease) return 0;
  return Math.max(0, lease.expires - Date.now());
}

// ── Quick bind ──
const showQuickBind = ref(false);
const initialValues = ref<{
  mac?: string;
  ipv4?: string;
  name?: string;
  lan_network_id?: string;
}>({});
const bindRuleId = ref<string | null>(null);

function quickBind(device: LanDeviceView) {
  const targetMac = device.mac;
  if (!targetMac) return;
  bindRuleId.value = enrolledDeviceStore.GET_BINDING_ID(targetMac);
  initialValues.value = {
    mac: targetMac,
    ipv4: device.ipv4?.ip,
    name: device.display_name || device.hostname || "",
    lan_network_id: networks.idForIface(device.iface_name),
  };
  showQuickBind.value = true;
}
</script>

<template>
  <div class="page-stack" style="overflow: hidden">
    <div class="device-toolbar">
      <n-input
        v-model:value="ipSearch"
        :type="frontEndStore.presentation_mode ? 'password' : 'text'"
        :placeholder="t('lan_device.search_ip')"
        :input-props="{
          'aria-label': t('lan_device.search_ip'),
          autocomplete: 'off',
          spellcheck: false,
        }"
        size="small"
        clearable
      >
        <template #prefix><n-icon :component="SearchIcon" /></template>
      </n-input>
      <div class="device-filters">
        <label>
          <span>{{ t("lan_device.filter_iface") }}</span>
          <n-select
            v-model:value="iface_filter"
            :options="iface_options"
            size="small"
          />
        </label>
        <label>
          <span>{{ t("lan_device.filter_online") }}</span>
          <n-select
            v-model:value="online_filter"
            :options="online_options"
            size="small"
          />
        </label>
        <label>
          <span>{{ t("device.tag") }}</span>
          <n-select
            v-model:value="filterTag"
            :options="enrolledDeviceStore.tagOptions"
            :placeholder="t('lan_device.filter_all')"
            size="small"
            filterable
            clearable
          />
        </label>
      </div>
      <n-button
        :loading="loading"
        :size="mobile ? 'small' : 'medium'"
        :aria-label="t('common.refresh')"
        @click="refresh(true)"
      >
        <template v-if="mobile" #icon><RefreshIcon /></template>
        <span v-if="!mobile">{{ t("common.refresh") }}</span>
      </n-button>
    </div>

    <n-scrollbar v-if="show_devices.length > 0" class="table-scroll">
      <n-table class="device-table" :bordered="true" striped size="small">
        <thead>
          <tr>
            <th class="assign-head name-head">
              <span>{{ t("lan_device.name") }}</span>
            </th>
            <th class="assign-head">{{ t("lan_device.mac_addr") }}</th>
            <th
              v-for="family in ipColumns"
              :key="family"
              class="assign-head ip-head"
              :aria-sort="sort?.family === family ? sort.order : undefined"
            >
              <button type="button" @click="toggleSort(family)">
                {{ t(`lan_device.${family}`) }}
                <n-icon
                  aria-hidden="true"
                  :component="
                    sort?.family !== family
                      ? SortIcon
                      : sort.order === 'ascending'
                        ? ChevronUpIcon
                        : ChevronDownIcon
                  "
                />
              </button>
            </th>
            <th class="assign-head">{{ t("lan_device.iface") }}</th>
            <th class="assign-head">{{ t("lan_device.online") }}</th>
            <th class="assign-head">{{ t("lan_device.last_active") }}</th>
            <th class="assign-head" style="width: 168px">
              {{ t("lan_device.arp_presence") }}
            </th>
            <th class="assign-head">{{ t("lan_device.lease_left") }}</th>
            <th class="assign-head" style="width: 60px">
              {{ t("lan_device.actions") }}
            </th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="{ device, primary, rest, matchingV6 } in show_devices"
            :key="device.entry_id"
            v-bind="focus.props(device)"
            :class="{
              expanded: expandedDevice === device.entry_id,
              highlighted: highlightedEntry === device.entry_id,
            }"
            @animationend.self="highlightedEntry = undefined"
          >
            <td class="assign-item device-name">
              <div class="device-identity">
                <DeviceIcon
                  v-if="
                    device.device_id ||
                    enrolledDeviceStore.GET_BINDING_ID(device.mac)
                  "
                  :icon="device.icon"
                  :size="17"
                  :color="device.online ? theme.primaryColor : theme.textColor3"
                />
                <button
                  v-if="mobile"
                  type="button"
                  :aria-expanded="expandedDevice === device.entry_id"
                  @click="
                    expandedDevice === device.entry_id
                      ? focus.clear()
                      : focus.select(device)
                  "
                >
                  <span>{{ device_name(device) || t("common.unnamed") }}</span>
                  <n-icon
                    :component="
                      expandedDevice === device.entry_id
                        ? ChevronUpIcon
                        : ChevronDownIcon
                    "
                  />
                </button>
                <span v-else>{{
                  device_name(device) || t("common.unnamed")
                }}</span>
              </div>
            </td>
            <td class="assign-item" :data-label="t('lan_device.mac_addr')">
              <n-flex justify="center" align="center" size="small">
                <span>{{ frontEndStore.MASK_INFO(device.mac) }}</span>
                <n-tag
                  v-if="
                    device.device_id ||
                    enrolledDeviceStore.GET_BINDING_ID(device.mac)
                  "
                  size="tiny"
                  type="primary"
                  :bordered="false"
                >
                  <ResourceLink
                    resource="device"
                    :resource-id="
                      device.device_id ||
                      enrolledDeviceStore.GET_BINDING_ID(device.mac)
                    "
                    >{{ t("lan_device.enrolled") }}</ResourceLink
                  >
                </n-tag>
              </n-flex>
            </td>
            <td
              class="assign-item device-ipv4"
              :data-label="t('lan_device.ipv4')"
            >
              <n-flex
                v-if="device.ipv4"
                justify="center"
                align="center"
                size="small"
              >
                <span>{{ frontEndStore.MASK_INFO(device.ipv4.ip) }}</span>
                <n-tag
                  size="tiny"
                  :bordered="false"
                  :type="
                    device.ipv4.source === 'static'
                      ? 'info'
                      : device.ipv4.source === 'arp'
                        ? 'warning'
                        : 'default'
                  "
                >
                  {{ t(`lan_device.source_${device.ipv4.source}`) }}
                </n-tag>
                <n-tooltip
                  v-if="
                    hasConfiguredIpv4Mismatch(
                      device.ipv4.ip,
                      device.mac,
                      device.iface_name,
                    )
                  "
                  trigger="hover"
                >
                  <template #trigger>
                    <n-tag size="tiny" type="warning" :bordered="false"
                      >IP</n-tag
                    >
                  </template>
                  <div>{{ t("device.lease_ip_mismatch") }}</div>
                  <div>
                    {{ t("device.observed_ip") }}:
                    {{ frontEndStore.MASK_INFO(device.ipv4.ip) }}
                  </div>
                  <div>
                    {{ t("device.configured_ip") }}:
                    {{
                      frontEndStore.MASK_INFO(
                        getConfiguredIpv4(device.mac) || "",
                      )
                    }}
                  </div>
                </n-tooltip>
              </n-flex>
              <span v-else>—</span>
            </td>
            <td
              class="assign-item"
              :class="{
                'show-ipv6': matchingV6 || (primary && sort?.family === 'ipv6'),
              }"
              :data-label="t('lan_device.ipv6')"
            >
              <n-flex
                v-if="primary"
                justify="center"
                align="center"
                size="small"
              >
                <span>{{ frontEndStore.MASK_INFO(primary.ip) }}</span>
                <n-tag
                  size="tiny"
                  :bordered="false"
                  :type="
                    ['slaac', 'link_local'].includes(primary.source)
                      ? 'default'
                      : 'info'
                  "
                >
                  {{ ipv6_source_label(primary.source) }}
                </n-tag>
                <template v-if="mobile || matchingV6">
                  <span v-for="addr in rest" :key="addr.ip"
                    >{{ frontEndStore.MASK_INFO(addr.ip) }} ·
                    {{ ipv6_source_label(addr.source) }}</span
                  >
                </template>
                <n-tooltip v-else-if="rest.length > 0" trigger="hover">
                  <template #trigger>
                    <n-tag size="tiny" :bordered="false"
                      >+{{ rest.length }}</n-tag
                    >
                  </template>
                  <div v-for="addr in rest" :key="addr.ip">
                    {{ frontEndStore.MASK_INFO(addr.ip) }} ·
                    {{ ipv6_source_label(addr.source) }}
                  </div>
                </n-tooltip>
              </n-flex>
              <span v-else>—</span>
            </td>
            <td class="assign-item" :data-label="t('lan_device.iface')">
              {{ device.iface_name ?? t("lan_device.unknown") }}
            </td>
            <td
              class="assign-item device-online"
              :data-label="t('lan_device.online')"
            >
              <n-tag
                size="small"
                :type="device.online ? 'success' : 'default'"
                :bordered="false"
              >
                {{
                  device.online
                    ? t("lan_device.online_yes")
                    : t("lan_device.online_no")
                }}
              </n-tag>
            </td>
            <td class="assign-item" :data-label="t('lan_device.last_active')">
              <n-time
                v-if="device.last_active > 0"
                :time="device.last_active"
                :time-zone="prefStore.timezone"
              />
              <span v-else>—</span>
            </td>
            <td class="assign-item" :data-label="t('lan_device.arp_presence')">
              <PresenceDots
                :presence="device.arp_presence"
                :last-seen="device.arp_last_seen"
              />
            </td>
            <td class="assign-item" :data-label="t('lan_device.lease_left')">
              <n-tooltip v-if="device.dhcp_lease" trigger="hover">
                <template #trigger>
                  <n-countdown
                    ref="countdownRefs"
                    @finish="on_countdown_finish"
                    :duration="lease_remaining_ms(device)"
                    :active="true"
                  />
                </template>
                <div>
                  {{ t("lan_device.lease_ip") }}:
                  {{ frontEndStore.MASK_INFO(device.dhcp_lease.ip) }}
                </div>
                <div>
                  {{ t("lan_device.lease_last_request") }}:
                  <n-time
                    :time="device.dhcp_lease.last_request"
                    :time-zone="prefStore.timezone"
                  />
                </div>
              </n-tooltip>
              <span v-else>—</span>
            </td>
            <td class="assign-item" :data-label="t('lan_device.actions')">
              <n-button
                :size="mobile ? 'small' : 'tiny'"
                :quaternary="!mobile"
                :circle="!mobile"
                :disabled="!device.mac"
                :aria-label="
                  t(
                    enrolledDeviceStore.GET_BINDING_ID(device.mac)
                      ? 'device.edit_title'
                      : 'device.add_title',
                  )
                "
                @click="quickBind(device)"
              >
                <template #icon>
                  <n-icon>
                    <EditIcon
                      v-if="enrolledDeviceStore.GET_BINDING_ID(device.mac)"
                    />
                    <AddCircleIcon v-else />
                  </n-icon>
                </template>
                <template v-if="mobile">{{
                  t(
                    enrolledDeviceStore.GET_BINDING_ID(device.mac)
                      ? "device.edit_title"
                      : "device.add_title",
                  )
                }}</template>
              </n-button>
            </td>
          </tr>
        </tbody>
      </n-table>
    </n-scrollbar>
    <n-empty
      v-else
      style="flex: 1"
      :description="
        t(
          lanDeviceStore.devices.length
            ? 'lan_device.no_matches'
            : 'lan_device.empty',
        )
      "
    >
      <template v-if="lanDeviceStore.devices.length" #extra>
        <n-button size="small" @click="resetFilters()">{{
          t("common.clear_filters")
        }}</n-button>
      </template>
    </n-empty>
  </div>

  <EnrolledDeviceEditModal
    v-model:show="showQuickBind"
    :rule_id="bindRuleId"
    :initial-values="initialValues"
    @refresh="refresh"
  />
</template>

<style scoped>
.device-filters label {
  display: flex;
  align-items: center;
  gap: 8px;
}
.device-toolbar {
  display: grid;
  grid-template-columns: minmax(180px, 260px) minmax(0, 1fr) auto;
  gap: 12px;
  align-items: center;
}
.device-filters {
  display: grid;
  grid-template-columns: minmax(0, 220px) minmax(0, 180px) minmax(0, 220px);
  gap: 12px;
}
.device-filters label > span {
  flex-shrink: 0;
}
.device-filters .n-select {
  min-width: 0;
}
.ip-head button {
  display: inline-flex;
  gap: 4px;
  align-items: center;
  border: 0;
  padding: 0;
  background: transparent;
  color: inherit;
  font: inherit;
  cursor: pointer;
}
.ip-head[aria-sort] button,
.ip-head button:hover {
  color: v-bind("theme.primaryColor");
}
@media (max-width: 1000px) {
  .device-toolbar {
    grid-template-columns: minmax(0, 1fr) auto;
    gap: 8px;
  }
  .device-filters {
    grid-area: 2 / 1 / 3 / -1;
  }
}
@media (max-width: 768px) {
  .device-filters {
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 8px;
  }
  .device-filters label {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    gap: 4px;
  }
  .device-table {
    display: block;
    border: 0;
    background: transparent;
  }
  .device-table thead,
  .device-table thead tr {
    display: flex;
  }
  .device-table thead th:not(.ip-head) {
    display: none;
  }
  .device-table thead th.ip-head {
    padding: 0;
    background: transparent;
    border: 0;
  }
  .ip-head button {
    padding: 8px 12px;
  }
  .device-table tbody {
    display: grid;
    gap: 8px;
  }
  .device-table tbody tr {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    align-items: center;
    gap: 6px 8px;
    border: 1px solid var(--n-merged-border-color);
    border-radius: 6px;
    padding: 12px;
    background: var(--n-td-color);
  }
  .device-table tbody td.assign-item {
    padding: 0;
    text-align: start;
    background: transparent;
    border: 0;
    overflow-wrap: anywhere;
  }
  .device-name {
    grid-area: 1 / 1;
  }
  .device-name button {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    padding: 0;
    min-width: 0;
    overflow-wrap: anywhere;
    min-height: 32px;
    font: inherit;
    font-weight: 600;
    color: inherit;
    text-align: start;
    background: none;
    border: 0;
    cursor: pointer;
  }
  .device-online {
    grid-area: 1 / 2;
  }
  .device-ipv4 {
    grid-area: 2 / 1 / 3 / -1;
  }
  .device-ipv4 > div {
    justify-content: flex-start !important;
  }
  .device-table td:not(.device-name, .device-online, .device-ipv4) {
    display: none;
  }
  .device-table tr td.assign-item.show-ipv6,
  .device-table tr.expanded td:not(.device-name, .device-online, .device-ipv4) {
    display: flex;
    grid-column: 1 / -1;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding-block: 5px;
  }
  .show-ipv6::before,
  .expanded td:not(.device-name, .device-online, .device-ipv4)::before {
    content: attr(data-label);
    flex-shrink: 0;
    color: var(--n-th-text-color);
  }
}

@keyframes highlight-device {
  0%,
  78% {
    background-color: color-mix(
      in srgb,
      var(--highlight) 18%,
      var(--n-td-color)
    );
  }
}
.device-table tr.highlighted {
  --highlight: v-bind("theme.primaryColor");
  animation: highlight-device 3s;
}
@media (min-width: 769px) {
  .device-table tr.highlighted td {
    animation: highlight-device 3s;
  }
}

.table-scroll {
  flex: 1;
  min-height: 0;
}
.device-table {
  --icon-size: 17px;
  --name-gap: 8px;
}
.device-table .name-head {
  text-align: start;
}
.name-head span {
  margin-inline-start: calc(var(--icon-size) + var(--name-gap));
}
.device-identity {
  display: grid;
  grid-template-columns: var(--icon-size) minmax(0, 1fr);
  align-items: center;
  gap: var(--name-gap);
  text-align: start;
  overflow-wrap: anywhere;
}
.device-identity > :last-child {
  grid-column: 2;
}
@media (min-width: 769px) {
  .device-table .name-head,
  .device-table .device-name {
    padding-inline-start: 14px;
  }
  .device-identity {
    min-width: 96px;
    max-width: 240px;
  }
}
.assign-head {
  text-align: center;
  position: sticky;
  top: 0;
  z-index: 1;
}
.assign-item {
  text-align: center;
}
</style>
