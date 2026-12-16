<script setup lang="ts">
import { Checkmark } from "@vicons/carbon";
import { useI18n } from "vue-i18n";
import { useIfaceNodeStore } from "@/stores/iface_node";
import { useLanTopologyStore } from "@/stores/lan_topology";
import { useLanEditor } from "./useLanEditor";
const { t } = useI18n();
const store = useLanTopologyStore();
const ifaceStore = useIfaceNodeStore();
const {
  base,
  dirty,
  busy,
  blocked,
  submit,
  discard,
  removed,
  issues,
  stale,
  refresh,
} = useLanEditor();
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
    class="draft"
  >
    <n-flex v-if="dirty" align="center" size="small">
      <n-tag type="warning" :bordered="false">{{ t("lan.draft") }}</n-tag>
      <n-popconfirm @positive-click="discard">
        <template #trigger
          ><n-button :disabled="!!busy">{{
            t("lan.discard")
          }}</n-button></template
        >
        {{ t("lan.leave") }}
      </n-popconfirm>
      <n-button
        :loading="busy === 'check'"
        :disabled="blocked"
        @click="submit('check')"
        >{{ t("lan.check") }}</n-button
      >
      <n-popconfirm
        @positive-click="submit('save')"
        :positive-text="t('common.confirm')"
      >
        <template #trigger
          ><n-button
            type="primary"
            :loading="busy === 'save'"
            :disabled="blocked"
            ><template #icon><n-icon :component="Checkmark" /></template
            >{{ t("lan.apply") }}</n-button
          ></template
        >
        <div style="max-width: min(320px, 70vw)">
          {{ t("lan.confirm") }}
          <div v-if="removed.length">
            {{ t("lan.cascade", { names: removed.join(", ") }) }}
          </div>
        </div>
      </n-popconfirm>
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
    <n-alert v-if="removed.length" type="warning">{{
      t("lan.cascade", { names: removed.join(", ") })
    }}</n-alert>
  </section>
</template>
<style scoped>
.draft {
  display: grid;
  gap: 8px;
  padding: 10px 8px;
  max-height: 35vh;
  overflow: auto;
  flex-shrink: 0;
}
</style>
