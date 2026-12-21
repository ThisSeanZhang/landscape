<script setup lang="ts">
import {
  useRouteFocus,
  useListFocus,
  useRouteAction,
} from "@/composables/useRouteFocus";
import { computed, onMounted, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import type { ApiFlowConfig as FlowConfig } from "@landscape-router/types/api/schemas";
import { getFlowRules } from "@landscape-router/types/api/flow-rules/flow-rules";
import FlowEditModal from "@/components/flow/FlowEditModal.vue";
import WanShaperPanel from "@/components/flow/wan/WanShaperPanel.vue";

const { t } = useI18n();

const flows = ref<FlowConfig[]>([]);
const active_tab = ref("rules");
const routeFocus = useRouteFocus(["flow_id", "shaper"]);
const loaded = ref(false);
const rules = computed(() => [{ flow_id: 0 }, ...flows.value]);
const focus = useListFocus(rules, (flow) => flow.flow_id, "flow_id", {
  focus: routeFocus,
  ready: () => loaded.value,
});
const show_edit = useRouteAction("create");
watch(
  [routeFocus.key, show_edit],
  ([key, creating]) => {
    if (creating) active_tab.value = "rules";
    else if (key) active_tab.value = key === "shaper" ? "shaper" : "rules";
  },
  { immediate: true },
);
function switchTab(tab: string) {
  active_tab.value = tab;
  routeFocus.clear();
}

onMounted(async () => {
  await refresh();
});

async function refresh() {
  flows.value = await getFlowRules();
  loaded.value = true;
}
</script>
<template>
  <div class="page-stack">
    <n-tabs
      type="line"
      :value="active_tab"
      @update:value="switchTab"
      display-directive="show:lazy"
    >
      <n-tab-pane name="rules" :tab="t('flow.tabs.rules')">
        <n-grid x-gap="12" y-gap="12" cols="1 600:1 900:2 1200:3 1600:4">
          <n-grid-item
            style="display: flex"
            v-bind="focus.props({ flow_id: 0 })"
          >
            <DefaultFlowConfigCard @create-flow="show_edit = true" />
          </n-grid-item>
          <n-grid-item
            v-for="flow in flows"
            :key="flow.flow_id"
            v-bind="focus.props(flow)"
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
  </div>
</template>
