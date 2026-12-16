<script setup lang="ts">
import { CloseIcon, TrashIcon } from "@/icons";
import { useI18n } from "vue-i18n";
import { useThemeVars } from "naive-ui";
import { lanIface } from "@/lib/network/lan";
import { useLanTopologyStore } from "@/stores/network/lan_topology";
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
  original,
  nextVid,
  busy,
  dirty,
  stale,
  ifaces,
  liveSvi,
  remove,
  refresh,
} = useLanEditor();
function setType(type: string) {
  const lan = active.value;
  if (!lan || original.value) return;
  lan.mode =
    type === "vlan_filtering"
      ? { t: "vlan_filtering", vid: nextVid.value ?? 1, pcp: 0 }
      : {
          t: "interface",
          iface_name: lan.mode.t === "interface" ? lan.mode.iface_name : "",
          create_bridge: type === "bridge",
        };
  if (type === "direct") lan.mac = null;
}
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
        ><small>{{ lanIface(active) }}</small>
        <n-tag
          size="small"
          :bordered="false"
          v-if="!dirty && store.status && active.mode.t === 'vlan_filtering'"
          :type="liveSvi?.up ? 'success' : 'default'"
          >{{ liveSvi?.up ? "UP" : "DOWN" }}</n-tag
        >
      </n-flex>
      <n-flex align="center" size="small"
        ><n-popconfirm v-if="original" @positive-click="remove">
          <template #trigger
            ><n-button size="small" quaternary type="error"
              ><template #icon><n-icon :component="TrashIcon" /></template
              >{{ t("lan.remove") }}</n-button
            ></template
          >
          {{ t("lan.cascade", { names: original.name || lanIface(original) }) }}
        </n-popconfirm>
        <n-button
          quaternary
          circle
          size="small"
          :aria-label="t('common.close')"
          @click="selected = undefined"
          ><template #icon
            ><n-icon :component="CloseIcon" /></template></n-button
      ></n-flex>
    </n-flex>
    <div class="fields">
      <label
        >{{ t("lan.name")
        }}<n-input
          :input-props="{ 'aria-label': t('lan.name') }"
          :value="active.name"
          @update:value="active.name = $event"
          :placeholder="lanIface(active)"
      /></label>
      <label class="wide"
        >{{ t("lan.mode") }}
        <n-select
          :disabled="!!original"
          :value="
            active.mode.t === 'interface'
              ? active.mode.create_bridge
                ? 'bridge'
                : 'direct'
              : 'vlan_filtering'
          "
          :options="[
            { value: 'vlan_filtering', label: 'VLAN Filtering' },
            { value: 'bridge', label: t('lan.bridge') },
            { value: 'direct', label: t('lan.direct') },
          ]"
          @update:value="setType"
        />
      </label>
      <label v-if="active.mode.t === 'interface'" class="wide"
        >{{ t("lan.interface") }}
        <n-input
          v-model:value="active.mode.iface_name"
          :disabled="!!original"
          :placeholder="active.mode.create_bridge ? 'br_lan' : 'eth0 / docker0'"
          :input-props="{ 'aria-label': t('lan.interface') }"
        />
      </label>
      <template v-else>
        <label
          >VID<n-input-number
            :input-props="{ 'aria-label': 'VID' }"
            :value="active.mode.vid"
            :show-button="false"
            :precision="0"
            @update:value="active.mode.vid = $event ?? 0"
        /></label>
        <label
          >PCP<n-input-number
            :value="active.mode.pcp ?? 0"
            :min="0"
            :max="7"
            :precision="0"
            @update:value="active.mode.pcp = $event ?? 0"
        /></label>
      </template>
      <label class="wide"
        ><n-checkbox v-model:checked="active.enable_routing">{{
          t("lan.routing")
        }}</n-checkbox></label
      >
      <label
        v-if="active.mode.t === 'vlan_filtering' || active.mode.create_bridge"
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
      :iface="lanIface(active)"
      :mac="liveSvi?.mac"
      @refresh="refresh()"
    />
    <n-text v-else depth="3">{{ t("lan.save_first") }}</n-text>
    <IfaceStatus
      v-if="active.mode.t === 'interface' && !dirty"
      :name="active.mode.iface_name"
      :vid="0"
    />
    <template
      v-if="active.mode.t === 'vlan_filtering' || active.mode.create_bridge"
    >
      <h3>{{ t("lan.ifaces") }}</h3>
      <n-text depth="3">{{
        dirty ? t("lan.save_first") : t("lan.hint")
      }}</n-text>
      <n-empty v-if="!ifaces.length" :description="t('lan.no_ifaces')" />
      <div v-for="iface in ifaces" :key="iface.name" class="iface">
        <div>
          <strong>{{ iface.name }}</strong
          ><small v-if="iface.others.length">{{
            iface.others.join(" · ")
          }}</small
          ><small v-if="iface.onlyNative">{{ t("lan.native_only") }}</small>
        </div>
        <IfaceStatus
          v-if="
            !dirty && active.mode.t === 'vlan_filtering' && iface.mode !== 'off'
          "
          :name="iface.name"
          :vid="active.mode.vid"
        />

        <MembershipMode
          :id="active.id"
          :name="iface.name"
          :label="iface.name"
          :mode="iface.mode"
          :available="iface.available"
          :only-native="iface.onlyNative || active.mode.t === 'interface'"
        />
      </div>
    </template>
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

.wide,
.fields label:first-child,
.fields label:last-child {
  grid-column: span 2;
}
.iface :deep(.n-radio-group) {
  margin-left: auto;
}
</style>
