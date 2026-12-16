<script setup lang="ts">
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import type { NetDev } from "@/lib/network/dev";
import { nativeOnly, svi } from "@/lib/network/lan";
import { useLanEditor } from "./useLanEditor";
import MembershipMode from "./MembershipMode.vue";
import IfaceStatus from "./IfaceStatus.vue";

const props = defineProps<{ dev: NetDev }>();
const { t } = useI18n();
const { base, draft, dirty, selected } = useLanEditor();
const rows = computed(() =>
  draft.value.networks.map((n) => {
    const member = draft.value.members.find(
      (m) => m.lan_network_id === n.id && m.iface_name === props.dev.name,
    );
    return {
      id: n.id,
      vid: n.vid,
      label: n.name || svi(n.vid),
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
            >{{ row.label }} · VID {{ row.vid }}</n-button
          >
          <IfaceStatus
            v-if="!dirty && row.mode !== 'off'"
            :name="dev.name"
            :vid="row.vid"
          />
        </n-flex>
        <MembershipMode
          v-if="row.id"
          :id="row.id"
          :label="row.label"
          :name="dev.name"
          :mode="row.mode"
          :only-native="nativeOnly(dev)"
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
