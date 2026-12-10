<script setup lang="ts">
import { onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import type { ApiFlowConfig as FlowConfig } from "@landscape-router/types/api/schemas";
import { getFlowRules } from "@landscape-router/types/api/flow-rules/flow-rules";
import FlowEditModal from "@/components/flow/FlowEditModal.vue";
import WanShaperPanel from "@/components/flow/wan/WanShaperPanel.vue";

const { t } = useI18n();

const flows = ref<FlowConfig[]>([]);
const active_tab = ref("rules");

const show_edit = ref(false);
onMounted(async () => {
  await refresh();
});

async function refresh() {
  flows.value = await getFlowRules();
}
</script>
<template>
  <n-layout :native-scrollbar="false" content-style="padding: 10px;">
    <n-tabs
      type="line"
      v-model:value="active_tab"
      display-directive="show:lazy"
    >
      <n-tab-pane name="rules" :tab="t('flow.tabs.rules')">
        <n-grid x-gap="12" y-gap="10" cols="1 600:1 900:2 1200:3 1600:4">
          <n-grid-item style="display: flex">
            <DefaultFlowConfigCard @create-flow="show_edit = true" />
          </n-grid-item>
          <n-grid-item
            v-for="flow in flows"
            :key="flow.flow_id"
            style="display: flex"
          >
            <FlowConfigCard @refresh="refresh" :config="flow"></FlowConfigCard>
          </n-grid-item>
        </n-grid>
      </n-tab-pane>
      <n-tab-pane name="shaper" :tab="t('flow.tabs.shaper')">
        <WanShaperPanel />
      </n-tab-pane>
    </n-tabs>
    <FlowEditModal @refresh="refresh" v-model:show="show_edit" />
  </n-layout>
</template>
