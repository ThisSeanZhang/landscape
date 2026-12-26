<script setup lang="ts">
import { CloseIcon } from "@/icons";
import { useI18n } from "vue-i18n";
import { useThemeVars } from "naive-ui";
import { lanIface } from "@/lib/network/lan";
import { useLanEditor } from "./useLanEditor";
import LanRoutingState from "./LanRoutingState.vue";
import LanServices from "./LanServices.vue";
import IfaceStatus from "./IfaceStatus.vue";
import type { NetDev } from "@/lib/network/dev";
import type { VirtualBridgeEntry } from "@/lib/network/physical_topology";
import { useFrontEndStore } from "@/stores/app/front_end_config";

defineProps<{
  bridge?: VirtualBridgeEntry;
  missing?: boolean;
}>();
const emit = defineEmits<{ select: [dev: NetDev] }>();
const frontEnd = useFrontEndStore();
const { t } = useI18n();
const theme = useThemeVars();
const { active, selected, liveSvi, refresh } = useLanEditor();
</script>
<template>
  <div
    v-if="active?.id"
    class="editor"
    :key="active.id"
    :style="{
      '--line': theme.borderColor,
      '--paper': theme.cardColor,
      '--hint': theme.textColor3,
    }"
  >
    <n-flex align="center" justify="space-between" :wrap="false">
      <n-flex align="center" size="small" style="min-width: 0">
        <strong>{{ active.name || lanIface(active) || t("lan.title") }}</strong>
        <small v-if="active.name && active.name !== lanIface(active)">{{
          lanIface(active)
        }}</small>
        <n-tag size="small" type="info">{{ t("lan.source_container") }}</n-tag>
        <n-tag v-if="missing" size="small" type="error">{{
          t("topology.link_state.notpresent")
        }}</n-tag>
      </n-flex>
      <n-button
        quaternary
        circle
        size="small"
        style="flex: none"
        :aria-label="t('common.close')"
        @click="selected = undefined"
      >
        <template #icon><n-icon :component="CloseIcon" /></template>
      </n-button>
    </n-flex>

    <n-alert type="info" :show-icon="false" class="container-hint">
      {{ t("lan.container_managed_hint") }}
    </n-alert>

    <dl class="lan-summary">
      <dt>{{ t("lan.mode") }}</dt>
      <dd>{{ t("lan.container_bridge") }}</dd>
      <dt>{{ t("lan.bridge_name") }}</dt>
      <dd>{{ lanIface(active) }}</dd>
      <dt>{{ t("lan.routing_state") }}</dt>
      <dd><LanRoutingState :enabled="active.enable_routing" /></dd>
      <template v-if="active.enable_routing && !missing">
        <dt>{{ t("lan.forwarding_status") }}</dt>
        <dd>
          <IfaceStatus :name="lanIface(active)" :bridge="true" />
        </dd>
      </template>
    </dl>

    <h3>{{ t("lan.services") }}</h3>
    <LanServices
      :key="active.id"
      :network-id="active.id"
      :iface="lanIface(active)"
      :mac="liveSvi?.mac"
      :hide-dhcpv4="true"
      @refresh="refresh()"
    />

    <template v-if="bridge">
      <h3 class="bridge-heading">
        <span>{{ t("lan.bridge_info") }}</span>
        <n-button
          text
          type="primary"
          size="small"
          @click="emit('select', bridge.dev)"
        >
          {{ t("lan.view_iface") }}
        </n-button>
      </h3>
      <n-flex align="center" justify="space-between">
        <span>
          {{ bridge.dev.name }}
          <n-text v-if="bridge.dev.present" depth="3"
            >#{{ bridge.dev.index }}</n-text
          >
        </span>
        <n-tag
          size="small"
          v-if="!missing"
          :type="bridge.dev.dev_status.t === 'up' ? 'success' : 'default'"
        >
          {{ t("topology.link_state." + bridge.dev.dev_status.t) }}
        </n-tag>
      </n-flex>
      <n-flex v-if="bridge.dev.mac" align="center" justify="space-between">
        <n-text depth="3">MAC</n-text>
        <span class="mono">{{ frontEnd.MASK_INFO(bridge.dev.mac) }}</span>
      </n-flex>
    </template>
  </div>
</template>
<style scoped>
.container-hint {
  flex-shrink: 0;
  overflow-wrap: anywhere;
  font-size: 12px;
}
.editor {
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-height: 0;
  overflow: auto;
  padding: 16px;
  box-sizing: border-box;
  height: 100%;
  border-radius: 6px;
  border: 1px solid var(--line);
  background: var(--paper);
  overflow-wrap: anywhere;
}
.editor > * {
  flex-shrink: 0;
}
.editor strong {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
small {
  display: block;
  color: var(--hint);
  font-size: 12px;
}
.lan-summary {
  display: grid;
  align-items: center;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1.3fr);
  gap: 8px 12px;
  margin: 4px 0 0;
  padding-top: 14px;
  border-top: 1px solid var(--line);
  font-size: 13px;
}
.lan-summary dt {
  color: v-bind("theme.textColor2");
}
.lan-summary dd {
  margin: 0;
  text-align: right;
  font-variant-numeric: tabular-nums;
}
h3 {
  font-size: 14px;
  border-top: 1px solid var(--line);
  margin: 8px 0 0;
  padding-top: 16px;
}
.bridge-heading {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.mono {
  font-family: ui-monospace, monospace;
  font-size: 12px;
}
</style>
