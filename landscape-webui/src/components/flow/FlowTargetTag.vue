<script setup lang="ts">
import { computed } from "vue";
import type {
  ApiWeightedFlowTarget,
  ContainerDetail,
} from "@landscape-router/types/api/schemas";
import { ContainerIcon, DockerIcon, WiredIcon } from "@/icons";
import { containerDisplayName } from "@/lib/container/actions";
import { link_label, type WanLink } from "@/lib/network/wan/wan_link";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import ResourceLink from "@/components/common/ResourceLink.vue";

const props = defineProps<{
  item: ApiWeightedFlowTarget;
  links: WanLink[];
  containers?: ContainerDetail[];
  failover: boolean;
}>();
const frontEnd = useFrontEndStore();
const label = computed(() => {
  const target = props.item.target;
  if (target.t === "netns") {
    return target.container_name;
  }
  if (target.t === "native_container") {
    const found = props.containers?.find(
      (c) => c.container.id === target.container_id,
    );
    return found
      ? containerDisplayName(found.container)
      : target.container_id.slice(0, 8);
  }
  return link_label(props.links, target.link_id);
});
const icon = computed(() => {
  const target = props.item.target;
  if (target.t === "netns") {
    return DockerIcon;
  }
  if (target.t === "native_container") {
    return ContainerIcon;
  }
  return WiredIcon;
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
      <n-icon :component="icon" />
    </template>
  </n-tag>
</template>
