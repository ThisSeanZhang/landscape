import { computed, ref, watch, type Ref } from "vue";
import {
  assignOrphanLanService,
  deleteOrphanLanService,
  listOrphanLanServices,
} from "@landscape-router/types/api/route-lan/route-lan";
import type { OrphanLanServiceInfo } from "@landscape-router/types/api/schemas";
import { useLanNetworkStore } from "@/stores/network/lan_network";
import { useDHCPv4ConfigStore } from "@/stores/network/status_dhcp_v4";
import { useLanIPv6Store } from "@/stores/network/status_lan_ipv6";

export function useOrphanLanServices(
  search: Ref<string>,
  dirty: Readonly<Ref<boolean>>,
  onChanged: () => void,
) {
  const networks = useLanNetworkStore();
  const services = ref<OrphanLanServiceInfo[]>([]);
  const selected = ref<Record<string, string>>({});
  const busy = ref<string>();
  const labels: Record<string, string> = {
    dhcp_v4: "DHCPv4",
    ipv6: "LAN IPv6",
  };
  const filtered = computed(() => {
    if (dirty.value) return [];
    const query = search.value.trim().toLowerCase();
    return services.value.filter((row) =>
      [row.iface_name, labels[row.kind] ?? row.kind].some((text) =>
        text.toLowerCase().includes(query),
      ),
    );
  });

  watch(
    dirty,
    async (editing, _, onCleanup) => {
      if (editing) return;
      let cancelled = false;
      onCleanup(() => {
        cancelled = true;
      });
      const rows = await listOrphanLanServices();
      if (cancelled) return;
      services.value = rows;
      selected.value = {};
      if (rows.length) await networks.load(true);
    },
    { immediate: true },
  );

  async function resolve(
    row: OrphanLanServiceInfo,
    action: "assign" | "delete",
  ) {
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
      services.value = services.value.filter(
        (service) => service.id !== row.id,
      );
      delete selected.value[row.id];
      onChanged();
      if (action === "assign") {
        if (row.kind === "dhcp_v4") await useDHCPv4ConfigStore().UPDATE_INFO();
        if (row.kind === "ipv6") await useLanIPv6Store().UPDATE_INFO();
      }
    } finally {
      busy.value = undefined;
    }
  }

  return { filtered, selected, busy, networks, resolve, labels };
}
