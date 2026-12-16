<script setup lang="ts">
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import type { NetDev } from "@/lib/network/dev";
import { nativeOnly, lanIface, lanVid } from "@/lib/network/lan";
import { useLanEditor } from "./useLanEditor";
import MembershipMode from "./MembershipMode.vue";
import IfaceStatus from "./IfaceStatus.vue";

const props = defineProps<{ dev: NetDev }>();
const { t } = useI18n();
const { base, topology, dirty, selected } = useLanEditor();
const rows = computed(() =>
  topology.value.networks
    .filter(
      (n) =>
        n.mode.t === "vlan_filtering" ||
        n.mode.create_bridge ||
        n.mode.iface_name === props.dev.name,
    )
    .map((n) => {
      const member = topology.value.members.find(
        (m) => m.lan_network_id === n.id && m.iface_name === props.dev.name,
      );
      return {
        id: n.id,
        vid: lanVid(n),
        direct: n.mode.t === "interface" && !n.mode.create_bridge,
        label: n.name || lanIface(n),
        mode: member ? (member.tagged ? "tagged" : "native") : "off",
      };
    }),
);
</script>
<template>
  <n-card v-if="base" size="small" embedded :title="t('lan.title')">
    <n-text v-if="!rows.length" depth="3">{{ t("lan.empty") }}</n-text>
    <n-text v-else-if="nativeOnly(dev)" depth="3">{{
      t("lan.native_only")
    }}</n-text>
    <n-flex
      v-for="row in rows"
      :key="row.id"
      vertical
      size="small"
      class="membership"
    >
      <n-flex align="center" justify="space-between" size="small">
        <n-flex align="center" justify="space-between" style="width: 100%">
          <n-button text type="primary" @click="selected = row.id"
            >{{ row.label }}{{ row.vid ? " · VID " + row.vid : "" }}</n-button
          >
          <IfaceStatus
            v-if="!dirty && row.vid && row.mode !== 'off'"
            :name="dev.name"
            :vid="row.vid"
          />
        </n-flex>
        <MembershipMode
          v-if="row.id && !row.direct"
          :id="row.id"
          :label="row.label"
          :name="dev.name"
          :mode="row.mode"
          :only-native="!row.vid || nativeOnly(dev)"
          available
        />
      </n-flex>
    </n-flex>
  </n-card>
</template>
<style scoped>
.membership {
  padding-block: 9px;
}
.membership + .membership {
  border-top: 1px solid var(--n-border-color);
}
.membership :deep(.n-button__content) {
  white-space: normal;
  overflow-wrap: anywhere;
}
</style>
