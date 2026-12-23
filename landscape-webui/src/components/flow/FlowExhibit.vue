<script lang="ts" setup>
import ResourceLink from "@/components/common/ResourceLink.vue";
import { getFlowRuleByFlowId } from "@landscape-router/types/api/flow-rules/flow-rules";
import type { ApiFlowConfig as FlowConfig } from "@landscape-router/types/api/schemas";
import { onMounted, ref, watch } from "vue";
import FlowTargetTag from "./FlowTargetTag.vue";
import { get_all_wan_links } from "@/api/network/services/wan_link";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import { useI18n } from "vue-i18n";

const frontEndStore = useFrontEndStore();
const { t } = useI18n();
type Props = {
  flow_id: number;
};

const props = defineProps<Props>();

onMounted(async () => {
  await refresh();
});

watch(
  () => props.flow_id,
  async () => {
    await refresh();
  },
);

const config = ref<FlowConfig>();
const wan_links = ref<Awaited<ReturnType<typeof get_all_wan_links>>>([]);
async function refresh() {
  [config.value, wan_links.value] = await Promise.all([
    getFlowRuleByFlowId(props.flow_id),
    get_all_wan_links(),
  ]);
}
</script>
<template>
  <n-popover v-if="config" trigger="hover">
    <template #trigger>
      <n-flex align="center" :size="[8, 4]">
        <ResourceLink resource="flow" :resource-id="flow_id">{{
          config.remark
            ? frontEndStore.MASK_INFO(config.remark)
            : t("common.unnamed")
        }}</ResourceLink>
        <FlowTargetTag
          v-for="each in config.flow_targets"
          :item="each"
          :links="wan_links"
          :failover="config.balance_mode?.t === 'failover'"
          size="small"
        />
      </n-flex>
    </template>
    <FlowConfigCard :show_action="false" :config="config"></FlowConfigCard>
    <!-- <span>{{ config }}</span> -->
  </n-popover>
  <n-flex v-else> {{ t("flow.exhibit.flow_not_found", { flow_id }) }}</n-flex>
</template>
