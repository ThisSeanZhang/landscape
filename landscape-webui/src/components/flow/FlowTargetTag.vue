<script setup lang="ts">
import { computed } from "vue";
import type { ApiWeightedFlowTarget } from "@landscape-router/types/api/schemas";
import { DockerIcon, WiredIcon } from "@/icons";
import { link_label, type WanLink } from "@/lib/network/wan/wan_link";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import ResourceLink from "@/components/common/ResourceLink.vue";

const props = defineProps<{
  item: ApiWeightedFlowTarget;
  links: WanLink[];
  failover: boolean;
}>();
const frontEnd = useFrontEndStore();
const label = computed(() => {
  const target = props.item.target;
  return target.t === "netns"
    ? target.container_name
    : link_label(props.links, target.link_id);
});
</script>

<template>
  <n-tag :bordered="false">
    <ResourceLink
      v-if="label"
      resource="wan"
      :resource-id="
        item.target.t === 'interface' ? item.target.link_id : undefined
      "
    >
      {{ frontEnd.MASK_INFO(label) }}
    </ResourceLink>
    <template v-else>{{ $t("common.deleted_link") }}</template>
    <span v-if="failover">
      · {{ $t("flow.target_rule.priority") }} {{ item.weight ?? 1 }}</span
    >
    <span v-else-if="(item.weight ?? 1) !== 1"> ×{{ item.weight }}</span>
    <template #icon>
      <n-icon :component="item.target.t === 'netns' ? DockerIcon : WiredIcon" />
    </template>
  </n-tag>
</template>
