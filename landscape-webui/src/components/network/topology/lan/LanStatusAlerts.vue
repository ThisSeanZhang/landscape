<script setup lang="ts">
import { useI18n } from "vue-i18n";
import { useIfaceNodeStore } from "@/stores/network/iface_node";
import { useLanTopologyStore } from "@/stores/network/lan_topology";
import { useLanEditor } from "./useLanEditor";
const { t } = useI18n();
const store = useLanTopologyStore();
const ifaceStore = useIfaceNodeStore();
const { refresh } = useLanEditor();
</script>
<template>
  <section
    v-if="
      store.failed ||
      ifaceStore.loadState === 'failed' ||
      store.status?.pending ||
      store.status?.unsupported_ifaces?.length
    "
    class="lan-status"
  >
    <n-alert
      v-if="store.failed || ifaceStore.loadState === 'failed'"
      type="error"
      >{{ t("lan.load_failed") }}
      <n-button text @click="refresh()">{{
        t("common.retry")
      }}</n-button></n-alert
    >
    <n-alert v-if="store.status?.pending" type="warning">{{
      t("lan.pending")
    }}</n-alert>
    <n-alert
      v-for="iface in store.status?.unsupported_ifaces"
      :key="iface"
      type="warning"
      >{{ t("lan.unsupported_iface", { iface }) }}</n-alert
    >
  </section>
</template>
<style scoped>
.lan-status {
  display: grid;
  gap: 8px;
  flex-shrink: 0;
  max-height: 35vh;
  overflow: auto;
}
</style>
