<script setup lang="ts">
import { CheckIcon } from "@/icons";
import { useI18n } from "vue-i18n";
import { useLanEditor } from "./useLanEditor";
const { t } = useI18n();
const { base, editing, dirty, busy, blocked, submit, discard, issues, stale } =
  useLanEditor();
</script>
<template>
  <footer v-if="editing && base" class="lan-actions">
    <n-alert v-if="stale" type="warning">{{ t("lan.stale") }}</n-alert>
    <n-alert v-if="issues.length" type="error"
      ><div v-for="(issue, i) in issues" :key="i">
        {{ t("lan.issue." + issue.key, issue.args) }}
      </div></n-alert
    >
    <div class="buttons">
      <n-text v-if="dirty" type="warning">{{ t("lan.unsaved") }}</n-text>
      <n-popconfirm v-if="dirty" @positive-click="discard">
        <template #trigger
          ><n-button :disabled="!!busy">{{
            t("lan.discard")
          }}</n-button></template
        >
        {{ t("lan.leave") }}
      </n-popconfirm>
      <n-button v-else :disabled="busy" @click="discard">{{
        t("common.cancel")
      }}</n-button>
      <n-button
        type="primary"
        :loading="busy"
        :disabled="blocked"
        @click="submit"
      >
        <template #icon><n-icon :component="CheckIcon" /></template
        >{{ t("lan.save") }}</n-button
      >
    </div>
  </footer>
</template>
<style scoped>
.lan-actions {
  position: sticky;
  bottom: -16px;
  margin: auto -16px -16px;
  background: var(--paper);
  border-top: 1px solid var(--line);
  padding: 12px 16px;
  display: grid;
  gap: 10px;
}
.buttons {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  flex-wrap: wrap;
}
.buttons > .n-text {
  margin-right: auto;
  font-size: 13px;
}
</style>
