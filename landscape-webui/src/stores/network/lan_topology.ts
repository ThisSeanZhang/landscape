import { defineStore } from "pinia";
import { ref } from "vue";
import type {
  LanSwitchStatus,
  LanTopology,
} from "@landscape-router/types/api/schemas";
import {
  getLanTopology,
  lanSwitchStatus,
} from "@landscape-router/types/api/lan-network/lan-network";

export const useLanTopologyStore = defineStore("lan_topology", () => {
  const snapshot = ref<LanTopology>();
  const status = ref<LanSwitchStatus>();
  const failed = ref(false);
  let sequence = 0;
  let checking = false;
  async function refreshStatus() {
    if (checking) return;
    checking = true;
    try {
      status.value = await lanSwitchStatus({ silent: true });
    } catch {
      status.value = undefined;
    } finally {
      checking = false;
    }
  }
  async function refresh() {
    const id = ++sequence;
    try {
      const data = await getLanTopology();
      if (id === sequence) {
        snapshot.value = data;
        failed.value = false;
      }
    } catch {
      if (id === sequence) failed.value = true;
    }
  }
  return { snapshot, status, failed, refresh, refreshStatus };
});
