<script setup lang="ts">
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import { WarningIcon } from "@/icons";
import { isBridge, isVlan } from "@/lib/network/physical_topology";
import { useIfaceNodeStore } from "@/stores/network/iface_node";
import { useLanTopologyStore } from "@/stores/network/lan_topology";
import LanFieldLabel from "./LanFieldLabel.vue";

const props = defineProps<{ name: string; vid?: number; bridge?: boolean }>();
const { t } = useI18n();
const store = useLanTopologyStore();
const devices = useIfaceNodeStore();
const iface = computed(() =>
  store.status?.ifaces.find((p) => p.iface_name === props.name),
);
// A shared TC hook may only serve other VIDs on the same port.
const routed = computed(() => {
  const vids = iface.value?.routed_vids;
  return props.vid === undefined ? !vids?.length : vids?.includes(props.vid);
});
const tcOnly = computed(() => {
  const dev = devices.net_devs.find((d) => d.name === props.name);
  return (
    props.bridge ||
    iface.value?.xdp_fallback === "vlan_device" ||
    (dev && (isBridge(dev) || isVlan(dev)))
  );
});
</script>

<template>
  <span class="runtime">
    <n-text v-if="!store.status" depth="3">{{ t("lan.unknown") }}</n-text>
    <n-text v-else-if="!iface && vid !== undefined" type="warning">{{
      t("lan.absent")
    }}</n-text>
    <n-text v-else-if="!iface" depth="3">{{ t("lan.unknown") }}</n-text>
    <template v-else>
      <n-text v-if="!iface.up" type="warning">DOWN</n-text>
      <n-text v-if="!routed || !iface.tc" type="warning" class="not-attached">
        <n-icon :component="WarningIcon" :size="16" />
        {{
          t(vid !== undefined && !routed ? "lan.vid_inactive" : "lan.no_tc", {
            vid,
          })
        }}
      </n-text>
      <template v-else>
        <n-tag :bordered="false" size="small" type="success">TC</n-tag>
        <template v-if="!tcOnly">
          <n-tag v-if="iface.xdp" :bordered="false" size="small" type="success"
            >XDP</n-tag
          >
          <LanFieldLabel
            v-else-if="
              iface.xdp_fallback && iface.xdp_fallback !== 'route_inactive'
            "
            icon-only
            label="XDP"
            :hint="t('lan.fallback.' + iface.xdp_fallback)"
          />
        </template>
      </template>
    </template>
  </span>
</template>

<style scoped>
.runtime,
.not-attached {
  display: inline-flex;
  align-items: center;
  justify-content: flex-end;
  gap: 4px;
  flex-wrap: wrap;
  vertical-align: middle;
}
</style>
