<script setup lang="ts">
import { ref } from "vue";
import { CloseIcon, EditIcon, TrashIcon } from "@/icons";
import { useI18n } from "vue-i18n";
import { useThemeVars } from "naive-ui";
import { lanIface } from "@/lib/network/lan";
import { useLanTopologyStore } from "@/stores/network/lan_topology";
import { useLanEditor } from "./useLanEditor";
import LanSaveActions from "./LanSaveActions.vue";
import LanFieldLabel from "./LanFieldLabel.vue";
import LanRoutingState from "./LanRoutingState.vue";
import LanServices from "./LanServices.vue";
import IfaceManagement from "../../iface/IfaceManagement.vue";
import IfaceStatus from "./IfaceStatus.vue";
import { isContainerBridge, type NetDev } from "@/lib/network/dev";
import type { VirtualBridgeEntry } from "@/lib/network/physical_topology";
import { useFrontEndStore } from "@/stores/app/front_end_config";

defineProps<{
  bridge?: VirtualBridgeEntry;
  missing?: boolean;
  external: string[];
}>();
const frontEnd = useFrontEndStore();
const emit = defineEmits<{ select: [dev: NetDev] }>();
const manualIface = ref(false);
const { t } = useI18n();
const theme = useThemeVars();
const store = useLanTopologyStore();
const {
  active,
  selected,
  editing,
  original,
  nextVid,
  directIfaces,
  busy,
  dirty,
  stale,
  liveSvi,
  remove,
  refresh,
} = useLanEditor();
function setType(type: string) {
  const lan = active.value;
  if (!lan || original.value) return;
  manualIface.value = false;
  lan.mode =
    type === "vlan_filtering"
      ? { t: "vlan_filtering", vid: nextVid.value ?? 1, pcp: 0 }
      : {
          t: "interface",
          iface_name: "",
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
    <n-flex align="center" justify="space-between" :wrap="false">
      <n-flex align="center" size="small" style="min-width: 0"
        ><strong>{{ active.name || lanIface(active) || t("lan.title") }}</strong
        ><small v-if="active.name && active.name !== lanIface(active)">{{
          lanIface(active)
        }}</small>
        <n-tag v-if="missing" size="small" type="error">{{
          t("topology.link_state.notpresent")
        }}</n-tag>
        <n-tag
          size="small"
          :bordered="false"
          v-if="!dirty && store.status && active.mode.t === 'vlan_filtering'"
          :type="liveSvi?.up ? 'success' : 'default'"
          >{{ liveSvi?.up ? "UP" : "DOWN" }}</n-tag
        >
      </n-flex>
      <n-flex align="center" size="small" :wrap="false" style="flex: none">
        <n-button
          v-if="!editing"
          size="small"
          secondary
          type="primary"
          :disabled="store.failed"
          @click="editing = true"
        >
          <template #icon><n-icon :component="EditIcon" /></template>
          {{ t("lan.edit") }}
        </n-button>
        <n-popconfirm v-else-if="original" @positive-click="remove">
          <template #trigger
            ><n-button
              :disabled="!!external.length || dirty || stale || store.failed"
              size="small"
              quaternary
              type="error"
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
    <n-alert
      v-if="external.length"
      type="warning"
      :show-icon="false"
      class="external-ports"
    >
      {{
        t("interface.external_ports", {
          members: external.join(", "),
        })
      }}
    </n-alert>
    <dl v-if="!editing" class="lan-summary">
      <dt>{{ t("lan.mode") }}</dt>
      <dd>
        {{
          t(
            active.mode.t === "vlan_filtering"
              ? "lan.vlan"
              : active.mode.create_bridge
                ? "lan.bridge"
                : "lan.direct",
          )
        }}
      </dd>
      <template v-if="active.mode.t === 'vlan_filtering'">
        <dt>VID</dt>
        <dd>{{ active.mode.vid }}</dd>
        <dt>{{ t("lan.pcp") }}</dt>
        <dd>{{ active.mode.pcp ?? 0 }}</dd>
      </template>
      <template v-else>
        <dt>
          {{
            t(
              active.mode.create_bridge
                ? "lan.bridge_name"
                : "lan.linked_iface",
            )
          }}
        </dt>
        <dd>{{ active.mode.iface_name }}</dd>
      </template>
      <dt>
        <LanFieldLabel
          v-if="active.mode.t === 'vlan_filtering'"
          :label="t('lan.routing_state')"
          :hint="t('lan.vlan_routing_hint')"
        />
        <template v-else>{{ t("lan.routing_state") }}</template>
      </dt>
      <dd><LanRoutingState :enabled="active.enable_routing" /></dd>
      <template
        v-if="
          active.enable_routing && active.mode.t === 'interface' && !missing
        "
      >
        <dt>{{ t("lan.forwarding_status") }}</dt>
        <dd>
          <IfaceStatus
            :name="active.mode.iface_name"
            :bridge="active.mode.create_bridge || !!bridge"
          />
        </dd>
      </template>
      <template
        v-if="active.mode.t === 'vlan_filtering' || active.mode.create_bridge"
      >
        <dt>{{ t("lan.mac") }}</dt>
        <dd>
          {{ active.mac ? frontEnd.MASK_INFO(active.mac) : t("lan.inherit") }}
        </dd>
      </template>
    </dl>
    <div v-else class="fields">
      <label
        >{{ t("lan.name")
        }}<n-input
          :input-props="{ 'aria-label': t('lan.name') }"
          :value="active.name"
          @update:value="active.name = $event"
          :placeholder="t('lan.name_placeholder')"
      /></label>
      <div class="field wide">
        <LanFieldLabel
          :label="t('lan.mode')"
          :hint="
            t(
              active.mode.t === 'vlan_filtering'
                ? 'lan.vlan_hint'
                : active.mode.create_bridge
                  ? 'lan.bridge_hint'
                  : 'lan.direct_hint',
            )
          "
        />
        <n-select
          :input-props="{ 'aria-label': t('lan.mode') }"
          :disabled="!!original"
          :value="
            active.mode.t === 'interface'
              ? active.mode.create_bridge
                ? 'bridge'
                : 'direct'
              : 'vlan_filtering'
          "
          :options="[
            {
              value: 'vlan_filtering',
              label: t(original ? 'lan.vlan' : 'lan.create_vlan'),
            },
            {
              value: 'bridge',
              label: t(original ? 'lan.bridge' : 'lan.create_bridge'),
            },
            { value: 'direct', label: t('lan.direct') },
          ]"
          @update:value="setType"
        />
      </div>
      <label
        v-if="active.mode.t === 'interface' && active.mode.create_bridge"
        class="wide"
        >{{ t("lan.bridge_name") }}
        <n-input
          v-model:value="active.mode.iface_name"
          :disabled="!!original"
          placeholder="br_lan"
          :input-props="{ 'aria-label': t('lan.bridge_name') }"
        />
      </label>
      <div v-else-if="active.mode.t === 'interface'" class="wide linked-iface">
        <n-flex align="center" justify="space-between">
          <span>{{ t("lan.linked_iface") }}</span>
          <n-button
            v-if="!original"
            text
            type="primary"
            size="small"
            @click="manualIface = !manualIface"
          >
            {{ t(manualIface ? "lan.from_list" : "lan.enter_manually") }}
          </n-button>
        </n-flex>
        <n-input
          v-if="manualIface || original"
          v-model:value="active.mode.iface_name"
          :disabled="!!original"
          placeholder="eth0 / docker0 / br-ld0"
          :input-props="{ 'aria-label': t('lan.linked_iface') }"
        />
        <n-select
          v-else
          filterable
          clearable
          :value="active.mode.iface_name || null"
          :options="directIfaces"
          :placeholder="t('lan.choose_iface')"
          :input-props="{ 'aria-label': t('lan.linked_iface') }"
          @update:value="active.mode.iface_name = $event ?? ''"
        />
        <n-text
          v-if="!original && active.mode.iface_name === 'docker0'"
          depth="3"
        >
          {{ t("lan.docker_hint") }}
        </n-text>
        <n-text
          v-else-if="!original && isContainerBridge(active.mode.iface_name)"
          depth="3"
        >
          {{ t("lan.container_bridge_hint") }}
        </n-text>
      </div>
      <template v-else>
        <div class="field">
          <LanFieldLabel label="VID" :hint="t('lan.vid_hint')" />
          <n-input-number
            :input-props="{ 'aria-label': 'VID' }"
            :value="active.mode.vid"
            :show-button="false"
            :precision="0"
            @update:value="active.mode.vid = $event ?? 0"
          />
        </div>
        <div class="field">
          <LanFieldLabel :label="t('lan.pcp')" :hint="t('lan.pcp_hint')" />
          <n-input-number
            :input-props="{ 'aria-label': t('lan.pcp') }"
            :value="active.mode.pcp ?? 0"
            :min="0"
            :max="7"
            :precision="0"
            @update:value="active.mode.pcp = $event ?? 0"
          />
        </div>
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
    <template v-if="bridge">
      <h3 class="bridge-heading">
        <span>{{ t("lan.bridge_info") }}</span>
        <n-flex align="center" size="small">
          <IfaceManagement
            v-if="!dirty && !stale"
            :dev="bridge.dev"
            @refresh="refresh()"
          />
          <n-button
            text
            type="primary"
            size="small"
            @click="emit('select', bridge.dev)"
          >
            {{ t("lan.view_iface") }}
          </n-button>
        </n-flex>
      </h3>
      <n-flex align="center" justify="space-between">
        <span
          >{{ bridge.dev.name }}
          <n-text v-if="bridge.dev.present" depth="3"
            >#{{ bridge.dev.index }}</n-text
          ></span
        >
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
        <code>{{ frontEnd.MASK_INFO(bridge.dev.mac) }}</code>
      </n-flex>
      <n-text
        v-if="
          active.mode.t === 'interface' &&
          !active.mode.create_bridge &&
          !bridge.dev.managed
        "
        depth="3"
      >
        {{
          t(
            bridge.dev.name === "docker0"
              ? "topology.physical.docker_managed"
              : isContainerBridge(bridge.dev.name)
                ? "topology.physical.container_managed"
                : "topology.physical.external_bridge",
          )
        }}
      </n-text>
    </template>
    <LanSaveActions />
  </div>
</template>
<style scoped>
.external-ports {
  flex-shrink: 0;
  overflow-wrap: anywhere;
}
.editor {
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-height: 0;
  overflow: auto;
  scroll-padding-bottom: 80px;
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
.fields {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}
label,
.field,
.linked-iface {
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
.bridge-heading {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.wide,
.fields label:first-child,
.fields label:last-child {
  grid-column: span 2;
}
</style>
