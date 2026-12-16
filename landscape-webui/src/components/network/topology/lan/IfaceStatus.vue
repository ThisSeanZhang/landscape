<script setup lang="ts">
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import { useLanTopologyStore } from "@/stores/network/lan_topology";
const props = defineProps<{ name: string; vid: number }>();
const { t } = useI18n();
const store = useLanTopologyStore();
const iface = computed(() =>
  store.status?.ifaces.find((p) => p.iface_name === props.name),
);
const routed = computed(() =>
  props.vid === 0
    ? iface.value?.tc
    : iface.value?.routed_vids.includes(props.vid),
);
</script>
<template>
  <div class="runtime">
    <n-text v-if="!store.status" depth="3">{{ t("lan.unknown") }}</n-text>
    <n-text v-else-if="!iface" type="warning">{{ t("lan.absent") }}</n-text>
    <template v-else>
      <n-text v-if="!iface.up" type="warning">DOWN</n-text>
      <n-tag
        v-if="routed && iface.tc"
        :bordered="false"
        size="small"
        type="success"
        >TC</n-tag
      >
      <n-tag
        v-if="routed && iface.xdp"
        :bordered="false"
        size="small"
        type="success"
        >XDP</n-tag
      >
      <n-text v-if="!routed" depth="3">{{
        t("lan.fallback.route_inactive")
      }}</n-text>
      <n-text v-else-if="!iface.tc" type="warning">{{ t("lan.no_tc") }}</n-text>
      <n-text
        v-if="
          routed &&
          iface.xdp_fallback &&
          iface.xdp_fallback !== 'route_inactive'
        "
        depth="3"
        >{{ t("lan.fallback." + iface.xdp_fallback) }}</n-text
      >
    </template>
  </div>
</template>
<style scoped>
.runtime {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  font-size: 12px;
  max-width: 100%;
}
</style>
