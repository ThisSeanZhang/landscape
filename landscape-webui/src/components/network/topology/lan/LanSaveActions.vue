<script setup lang="ts">
import { Checkmark } from "@vicons/carbon";
import { useI18n } from "vue-i18n";
import { useIfaceNodeStore } from "@/stores/network/iface_node";
import { useLanTopologyStore } from "@/stores/network/lan_topology";
import { useLanEditor } from "./useLanEditor";
const { t } = useI18n();
const store = useLanTopologyStore();
const ifaceStore = useIfaceNodeStore();
const { base, dirty, busy, blocked, submit, discard, issues, stale, refresh } =
  useLanEditor();
</script>
<template>
  <section
    v-if="
      dirty ||
      store.failed ||
      ifaceStore.loadState === 'failed' ||
      store.status?.pending ||
      store.status?.missing_ifaces.length
    "
    class="lan-actions"
  >
    <n-flex v-if="dirty" align="center" size="small">
      <n-tag type="warning" :bordered="false">{{ t("lan.unsaved") }}</n-tag>
      <n-popconfirm @positive-click="discard">
        <template #trigger
          ><n-button :disabled="!!busy">{{
            t("lan.discard")
          }}</n-button></template
        >
        {{ t("lan.leave") }}
      </n-popconfirm>
      <n-button
        type="primary"
        :loading="busy"
        :disabled="blocked"
        @click="submit"
      >
        <template #icon><n-icon :component="Checkmark" /></template
        >{{ t("lan.save") }}</n-button
      >
    </n-flex>
    <n-alert
      v-if="store.failed || ifaceStore.loadState === 'failed'"
      type="error"
      >{{ t("lan.load_failed") }}
      <n-button text @click="refresh()">{{
        t("common.retry")
      }}</n-button></n-alert
    >
    <n-alert v-if="stale && base" type="warning">{{ t("lan.stale") }}</n-alert>
    <n-alert v-if="store.status?.pending" type="warning">{{
      t("lan.pending")
    }}</n-alert>
    <n-alert v-if="store.status?.missing_ifaces.length" type="warning">{{
      t("lan.missing", { names: store.status.missing_ifaces.join(", ") })
    }}</n-alert>
    <n-alert v-if="issues.length" type="error"
      ><div v-for="(issue, i) in issues" :key="i">
        {{ t("lan.issue." + issue.key, issue.args) }}
      </div></n-alert
    >
  </section>
</template>
<style scoped>
.lan-actions {
  display: grid;
  gap: 8px;
  padding: 10px 8px;
  max-height: 35vh;
  overflow: auto;
  flex-shrink: 0;
}
</style>
