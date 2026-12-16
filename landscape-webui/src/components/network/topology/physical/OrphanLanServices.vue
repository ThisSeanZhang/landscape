<script setup lang="ts">
import { computed, onMounted, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import {
  assignOrphanLanService,
  deleteOrphanLanService,
  listOrphanLanServices,
} from "@landscape-router/types/api/route-lan/route-lan";
import type { OrphanLanServiceInfo } from "@landscape-router/types/api/schemas";
import { useLanNetworkStore } from "@/stores/network/lan_network";
import { useDHCPv4ConfigStore } from "@/stores/network/status_dhcp_v4";
import { useLanIPv6Store } from "@/stores/network/status_lan_ipv6";

const props = defineProps<{ query: string }>();
const { t } = useI18n();
const networks = useLanNetworkStore();
const services = ref<OrphanLanServiceInfo[]>([]);
const selected = ref<Record<string, string>>({});
const busy = ref<string>();
const labels: Record<string, string> = {
  dhcp_v4: "DHCPv4",
  ipv6: "LAN IPv6",
};
const filtered = computed(() => {
  const query = props.query.trim().toLowerCase();
  return services.value.filter((row) =>
    [row.iface_name, labels[row.kind] ?? row.kind].some((text) =>
      text.toLowerCase().includes(query),
    ),
  );
});

const emit = defineEmits<{ count: [number]; changed: [] }>();
watch(filtered, (rows) => emit("count", rows.length), { immediate: true });

onMounted(async () => {
  services.value = await listOrphanLanServices();
  if (services.value.length) await networks.load(true);
});

async function resolve(row: OrphanLanServiceInfo, action: "assign" | "delete") {
  if (busy.value) return;
  const target = selected.value[row.id];
  if (action === "assign" && !target) return;
  busy.value = row.id;
  try {
    try {
      if (action === "assign") await assignOrphanLanService(row.id, target);
      else await deleteOrphanLanService(row.id);
    } catch (error) {
      const code = (error as { error_id?: string })?.error_id;
      // The assignment has already committed if only the kernel retry is pending.
      if (
        code !== "lan_network.apply_pending" &&
        code !== "lan_network.orphan_not_found"
      )
        return;
    }
    services.value = services.value.filter((service) => service.id !== row.id);
    delete selected.value[row.id];
    emit("changed");
    if (action === "assign") {
      if (row.kind === "dhcp_v4") await useDHCPv4ConfigStore().UPDATE_INFO();
      if (row.kind === "ipv6") await useLanIPv6Store().UPDATE_INFO();
    }
  } finally {
    busy.value = undefined;
  }
}
</script>

<template>
  <n-alert
    v-if="filtered.length"
    type="warning"
    :title="t('topology.physical.orphan_lan')"
  >
    {{ t("topology.physical.orphan_lan_hint") }}
    <n-flex
      v-for="row in filtered"
      :key="row.id"
      align="center"
      style="margin-top: 12px"
    >
      <strong>{{ row.iface_name || t("device.missing_lan") }}</strong>
      <n-tag size="small">{{ labels[row.kind] ?? row.kind }}</n-tag>
      <n-text depth="3">{{
        t(
          row.enable
            ? "topology.physical.orphan_enabled"
            : "topology.physical.orphan_disabled",
        )
      }}</n-text>
      <n-select
        v-model:value="selected[row.id]"
        :options="networks.options"
        style="flex: 1; min-width: 160px"
        filterable
        size="small"
        :disabled="!!busy"
        :placeholder="t('topology.physical.target_lan')"
      />
      <n-button
        size="small"
        type="primary"
        secondary
        :disabled="!!busy || !selected[row.id]"
        @click="resolve(row, 'assign')"
        >{{ t("topology.physical.assign_lan") }}</n-button
      >
      <n-popconfirm @positive-click="resolve(row, 'delete')">
        <template #trigger>
          <n-button size="small" type="error" secondary :disabled="!!busy">{{
            t("common.delete")
          }}</n-button>
        </template>
        {{ t("common.confirm_delete") }} {{ row.iface_name }} ·
        {{ labels[row.kind] ?? row.kind }}
      </n-popconfirm>
    </n-flex>
  </n-alert>
</template>
