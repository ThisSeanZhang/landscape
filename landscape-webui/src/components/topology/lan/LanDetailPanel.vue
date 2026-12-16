<script setup lang="ts">
import { Close, TrashCan } from "@vicons/carbon";
import { useI18n } from "vue-i18n";
import { useThemeVars } from "naive-ui";
import { svi } from "@/lib/network/lan";
import { useLanTopologyStore } from "@/stores/lan_topology";
import { useLanEditor } from "./useLanEditor";
import LanServices from "./LanServices.vue";
import IfaceStatus from "./IfaceStatus.vue";
import MembershipMode from "./MembershipMode.vue";
const { t } = useI18n();
const theme = useThemeVars();
const store = useLanTopologyStore();
const {
  active,
  selected,
  busy,
  dirty,
  stale,
  ifaces,
  liveSvi,
  remove,
  refresh,
} = useLanEditor();
</script>
<template>
  <div
    v-if="active?.id"
    class="editor"
    :key="active.id"
    :inert="!!busy"
    :style="{
      '--line': theme.borderColor,
      '--paper': theme.cardColor,
      '--hint': theme.textColor3,
    }"
  >
    <n-flex align="center" justify="space-between">
      <n-flex align="center" size="small" style="min-width: 0"
        ><strong>{{ active.name || t("lan.title") }}</strong
        ><small>{{ svi(active.vid) }}</small>
        <n-tag
          size="small"
          :bordered="false"
          v-if="!dirty && store.status"
          :type="liveSvi?.up ? 'success' : 'default'"
          >{{ liveSvi?.up ? "UP" : "DOWN" }}</n-tag
        >
      </n-flex>
      <n-flex align="center" size="small"
        ><n-popconfirm @positive-click="remove">
          <template #trigger
            ><n-button size="small" quaternary type="error"
              ><template #icon><n-icon :component="TrashCan" /></template
              >{{ t("lan.remove") }}</n-button
            ></template
          >
          {{ t("lan.stage_delete") }}
        </n-popconfirm>
        <n-button
          quaternary
          circle
          size="small"
          :aria-label="t('common.close')"
          @click="selected = undefined"
          ><template #icon><n-icon :component="Close" /></template></n-button
      ></n-flex>
    </n-flex>
    <div class="fields">
      <label
        >{{ t("lan.name")
        }}<n-input
          :input-props="{ 'aria-label': t('lan.name') }"
          :value="active.name"
          @update:value="active.name = $event"
          :placeholder="svi(active.vid)"
      /></label>
      <label
        >VID<n-input-number
          :input-props="{ 'aria-label': 'VID' }"
          :value="active.vid"
          :show-button="false"
          :precision="0"
          @update:value="active.vid = $event ?? 0"
      /></label>
      <label
        >PCP<n-input-number
          :value="active.pcp ?? 0"
          :min="0"
          :max="7"
          :precision="0"
          @update:value="active.pcp = $event ?? 0"
      /></label>
      <label
        >{{ t("lan.mac")
        }}<n-input
          :value="active.mac ?? ''"
          :placeholder="t('lan.inherit')"
          clearable
          @update:value="active.mac = $event.trim() || null"
      /></label>
    </div>
    <h3>{{ t("lan.services") }}</h3>
    <LanServices
      v-if="!dirty && !stale && active.id"
      :key="active.id"
      :network-id="active.id"
      :iface="svi(active.vid)"
      :mac="liveSvi?.mac"
      @refresh="refresh()"
    />
    <n-text v-else depth="3">{{ t("lan.save_first") }}</n-text>
    <h3>{{ t("lan.ifaces") }}</h3>
    <n-text depth="3">{{ t("lan.hint") }}</n-text>
    <n-empty v-if="!ifaces.length" :description="t('lan.no_ifaces')" />
    <div v-for="iface in ifaces" :key="iface.name" class="iface">
      <div>
        <strong>{{ iface.name }}</strong
        ><small v-if="iface.others.length">{{ iface.others.join(" · ") }}</small
        ><small v-if="iface.onlyNative">{{ t("lan.native_only") }}</small>
      </div>
      <IfaceStatus
        v-if="!dirty && iface.mode !== 'off'"
        :name="iface.name"
        :vid="active.vid"
      />

      <MembershipMode
        :id="active.id"
        :name="iface.name"
        :label="iface.name"
        :mode="iface.mode"
        :available="iface.available"
        :only-native="iface.onlyNative"
      />
    </div>
  </div>
</template>
<style scoped>
.editor {
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-height: 0;
  overflow: auto;
  padding: 16px;
  border-radius: 12px;
  border: 1px solid var(--line);
  background: var(--paper);
  overflow-wrap: anywhere;
}
.editor > * {
  flex-shrink: 0;
}
small {
  display: block;
  color: var(--hint);
  font-size: 12px;
}
.fields {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}
label {
  display: grid;
  gap: 5px;
  min-width: 0;
  font-size: 13px;
}
h3 {
  font-size: 14px;
  border-top: 1px solid var(--line);
  margin: 8px 0 0;
  padding-top: 16px;
}
.iface {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 12px 0;
  border-top: 1px solid var(--line);
}
.iface > div:first-child {
  min-width: 100px;
  overflow-wrap: anywhere;
  flex: 1;
}
.iface .runtime {
  order: 3;
  flex-basis: 100%;
}

.fields label:first-child,
.fields label:last-child {
  grid-column: span 2;
}
.iface :deep(.n-radio-group) {
  margin-left: auto;
}
</style>
