<script setup lang="ts">
import { computed, ref } from "vue";
import { AddIcon, CloseIcon, TrashIcon } from "@/icons";
import { useI18n } from "vue-i18n";
import { useThemeVars } from "naive-ui";
import { lanIface, membershipOptions, nativeOnly } from "@/lib/network/lan";
import { useLanTopologyStore } from "@/stores/network/lan_topology";
import { useLanEditor } from "./useLanEditor";
import LanSaveActions from "./LanSaveActions.vue";
import LanFieldLabel from "./LanFieldLabel.vue";
import LanServices from "./LanServices.vue";
import IfaceManagement from "../../iface/IfaceManagement.vue";
import IfaceStatus from "./IfaceStatus.vue";
import LanMemberDialog from "./LanMemberDialog.vue";
import type { NetDev } from "@/lib/network/dev";
import {
  externalBridgePorts,
  type VirtualBridgeEntry,
} from "@/lib/network/physical_topology";
import { useFrontEndStore } from "@/stores/app/front_end_config";

const props = defineProps<{ bridge?: VirtualBridgeEntry; missing?: boolean }>();
const frontEnd = useFrontEndStore();
const emit = defineEmits<{ select: [dev: NetDev] }>();
const dialog = ref<{ action: "add" | "edit" | "remove"; name?: string }>();
const manualIface = ref(false);
const { t } = useI18n();
const theme = useThemeVars();
const store = useLanTopologyStore();
const {
  active,
  selected,
  original,
  nextVid,
  directIfaces,
  busy,
  dirty,
  stale,
  members,
  topology,
  liveSvi,
  remove,
  refresh,
} = useLanEditor();
const external = computed(() => {
  const mode = original.value?.mode;
  if (!props.bridge || mode?.t !== "interface" || !mode.create_bridge)
    return [];
  return externalBridgePorts(
    props.bridge,
    members.value.map((m) => m.iface_name),
  );
});
function memberMenu(name: string, dev?: NetDev) {
  const modes = membershipOptions(topology.value, active.value!.id!, name);
  return [
    { key: "view", label: t("lan.view_iface"), disabled: !dev },
    {
      key: "edit",
      label: t("lan.edit_member"),
      disabled: !dev || nativeOnly(dev) || !modes.native || !modes.tagged,
    },
    { key: "remove", label: t("lan.remove_member") },
  ];
}
function memberAction(key: string, name: string, dev?: NetDev) {
  if (key === "view" && dev) emit("select", dev);
  else if (key === "edit" || key === "remove")
    dialog.value = { action: key, name };
}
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
    <n-flex align="center" justify="space-between">
      <n-flex align="center" size="small" style="min-width: 0"
        ><strong>{{ active.name || t("lan.title") }}</strong
        ><small v-if="active.name !== lanIface(active)">{{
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
      <n-flex align="center" size="small"
        ><n-popconfirm v-if="original" @positive-click="remove">
          <template #trigger
            ><n-button
              :disabled="!!external.length"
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
          members: external.map((d) => d.name).join(", "),
        })
      }}
    </n-alert>
    <div class="fields">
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
          placeholder="eth0 / docker0"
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
      <h3 class="members-heading">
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
              : "topology.physical.external_bridge",
          )
        }}
      </n-text>
    </template>
    <IfaceStatus
      v-if="
        active.mode.t === 'interface' &&
        !missing &&
        !dirty &&
        (!bridge ||
          store.status?.ifaces.some((i) => i.iface_name === bridge?.dev.name))
      "
      :name="active.mode.iface_name"
      :vid="0"
    />
    <template
      v-if="active.mode.t === 'vlan_filtering' || active.mode.create_bridge"
    >
      <h3 class="members-heading">
        <span
          >{{ t(external.length ? "lan.managed_ifaces" : "lan.ifaces") }} ({{
            members.length
          }})</span
        >
        <n-button
          size="small"
          type="primary"
          secondary
          :disabled="dirty || stale || store.failed"
          @click="dialog = { action: 'add' }"
        >
          <template #icon><n-icon :component="AddIcon" /></template
          >{{ t("lan.add_member") }}
        </n-button>
      </h3>
      <n-text v-if="!members.length && !external.length && !dirty" depth="3">{{
        t("lan.no_members")
      }}</n-text>
      <div v-for="m in members" :key="m.iface_name" class="iface">
        <n-button
          text
          :disabled="!m.dev"
          @click="m.dev && emit('select', m.dev)"
          >{{ m.iface_name }}</n-button
        >
        <n-tag size="small">{{ m.tagged ? "Tagged" : "Native" }}</n-tag>
        <n-text :type="m.dev?.dev_status.t === 'up' ? 'success' : 'default'">{{
          t("topology.link_state." + (m.dev?.dev_status.t ?? "notpresent"))
        }}</n-text>
        <n-dropdown
          trigger="click"
          :options="memberMenu(m.iface_name, m.dev)"
          @select="memberAction($event, m.iface_name, m.dev)"
        >
          <n-button
            size="small"
            quaternary
            :disabled="dirty || stale || store.failed"
            :aria-label="t('common.actions') + ' · ' + m.iface_name"
          >
            <svg
              width="18"
              height="18"
              viewBox="0 0 18 18"
              fill="currentColor"
              aria-hidden="true"
            >
              <circle v-for="x in [3, 9, 15]" :key="x" :cx="x" cy="9" r="1.6" />
            </svg>
          </n-button>
        </n-dropdown>
        <IfaceStatus
          v-if="!dirty && active.mode.t === 'vlan_filtering'"
          :name="m.iface_name"
          :vid="active.mode.vid"
        />
      </div>
      <LanMemberDialog
        v-if="dialog"
        :network="active"
        v-bind="dialog"
        @close="dialog = undefined"
      />
    </template>
    <template v-else-if="bridge">
      <h3>{{ t("lan.ifaces") }} ({{ bridge.members.length }})</h3>
      <n-text v-if="!bridge.members.length" depth="3">{{
        t("topology.panel.no_children")
      }}</n-text>
      <div v-for="dev in bridge.members" :key="dev.name" class="iface">
        <n-button text @click="emit('select', dev)">{{ dev.name }}</n-button>
        <n-text :type="dev.dev_status.t === 'up' ? 'success' : 'default'">{{
          t("topology.link_state." + dev.dev_status.t)
        }}</n-text>
      </div>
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
.members-heading,
.iface {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.iface {
  padding: 10px 0;
  border-top: 1px solid var(--line);
  font-size: 13px;
}
.iface > :first-child {
  margin-right: auto;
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
</style>
