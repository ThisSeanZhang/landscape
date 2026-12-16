import { defineStore } from "pinia";
import { ref } from "vue";
import type {
  LanSwitchStatus,
  LanTopologySnapshot,
  ReplaceLanTopology,
} from "@landscape-router/types/api/schemas";
import {
  getLanTopology,
  lanSwitchStatus,
  replaceLanTopology,
} from "@landscape-router/types/api/lan-network/lan-network";

export const useLanTopologyStore = defineStore("lan_topology", () => {
  const snapshot = ref<LanTopologySnapshot>();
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
  async function save(request: ReplaceLanTopology) {
    const result = await replaceLanTopology(request);
    sequence++;
    snapshot.value = result;
    failed.value = false;
    return result;
  }
  return { snapshot, status, failed, refresh, refreshStatus, save };
});
