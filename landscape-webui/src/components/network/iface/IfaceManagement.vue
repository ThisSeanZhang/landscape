<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import type {
  IfaceLifecycle,
  IfaceZoneType,
} from "@landscape-router/types/api/schemas";
import { manage_iface, unmanage_iface } from "@/api/network";
import { LogoutIcon } from "@/icons";
import LanFieldLabel from "../topology/lan/LanFieldLabel.vue";
import { isContainerBridge, type NetDev } from "@/lib/network/dev";
import {
  isAdoptableIface,
  isBridge,
  isVlan,
} from "@/lib/network/physical_topology";
import { useLanEditor } from "../topology/lan/useLanEditor";
import { useIfaceNodeStore } from "@/stores/network/iface_node";

const props = defineProps<{ dev: NetDev }>();
const emit = defineEmits<{ refresh: [] }>();
const { t } = useI18n();
const { directByIface, isLanBridge, hasVlanChildren, base } = useLanEditor();
const ifaces = useIfaceNodeStore();
const open = ref(false);
const busy = ref(false);
const zone = ref<IfaceZoneType>("undefined");
const lifecycle = ref<IfaceLifecycle>("external");
const direct = computed(() => directByIface.value.has(props.dev.name));
const configurable = computed(
  () => !props.dev.docker_bridge && (isBridge(props.dev) || isVlan(props.dev)),
);
const parent = computed(() =>
  ifaces.net_devs.find((d) => d.index === props.dev.peer_link_id),
);
const blockWan = computed(
  () =>
    hasVlanChildren(props.dev) ||
    props.dev.controller_id !== undefined ||
    props.dev.docker_bridge,
);
const releaseBlocked = computed(
  () => props.dev.managed && !!props.dev.controller_name,
);
function show() {
  zone.value = direct.value ? "lan" : "undefined";
  lifecycle.value = "external";
  open.value = true;
}
async function submit() {
  if (busy.value || releaseBlocked.value) return;
  busy.value = true;
  try {
    if (props.dev.managed) {
      await unmanage_iface(props.dev.name);
    } else {
      await manage_iface(props.dev.name, {
        zone: direct.value ? "lan" : zone.value,
        lifecycle: configurable.value ? lifecycle.value : "external",
      });
    }
    open.value = false;
    emit("refresh");
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <template
    v-if="
      !isLanBridge(dev.name) &&
      !isContainerBridge(dev.name) &&
      !dev.virtual &&
      dev.dev_type !== 'ppp'
    "
  >
    <n-button
      v-if="dev.managed"
      size="tiny"
      quaternary
      circle
      :aria-label="t('interface.release')"
      :title="t('interface.release')"
      @click.stop="show"
    >
      <template #icon><n-icon :component="LogoutIcon" /></template>
    </n-button>
    <n-button
      v-else-if="isAdoptableIface(dev)"
      size="tiny"
      secondary
      type="primary"
      :disabled="!base"
      @click.stop="show"
      >{{ t("topology.physical.manage_iface") }}</n-button
    >
    <n-modal
      v-if="open"
      v-model:show="open"
      preset="card"
      size="small"
      :mask-closable="!busy"
      :closable="!busy"
      :close-on-esc="!busy"
      style="width: min(440px, 94vw)"
      :title="
        t(dev.managed ? 'interface.release' : 'interface.adopt') +
        ' · ' +
        dev.name
      "
    >
      <n-flex vertical :size="16">
        <n-alert v-if="releaseBlocked" type="warning">
          {{ t("interface.release_attachment", { name: dev.controller_name }) }}
        </n-alert>
        <n-text v-else-if="dev.managed">{{
          t("interface.release_hint")
        }}</n-text>
        <template v-else>
          <n-text v-if="isVlan(dev)" depth="2"
            >VLAN {{ dev.vlan_id }} · {{ parent?.name }}</n-text
          >
          <n-flex vertical>
            <n-text strong>{{ t("interface.adopt_zone") }}</n-text>
            <n-radio-group v-model:value="zone" :disabled="direct || busy">
              <n-radio-button value="undefined">{{
                t("interface.zone_undefined")
              }}</n-radio-button>
              <n-radio-button value="lan">LAN</n-radio-button>
              <n-radio-button value="wan" :disabled="blockWan"
                >WAN</n-radio-button
              >
            </n-radio-group>
            <n-text v-if="direct" depth="3">{{
              t("interface.bound_lan")
            }}</n-text>
          </n-flex>
          <n-radio-group
            v-if="configurable"
            v-model:value="lifecycle"
            :disabled="busy"
          >
            <n-flex vertical :size="12">
              <n-text strong
                ><LanFieldLabel
                  :label="t('interface.lifecycle')"
                  :hint="t('interface.lifecycle_help')"
              /></n-text>
              <n-radio
                v-for="kind in ['external', 'landscape'] as const"
                :key="kind"
                :value="kind"
              >
                <n-text>{{ t("interface." + kind) }}</n-text>
                <div>
                  <n-text depth="3">{{
                    t("interface." + kind + "_hint")
                  }}</n-text>
                </div>
              </n-radio>
            </n-flex>
          </n-radio-group>
          <n-text v-else depth="3">{{
            t(
              dev.docker_bridge
                ? "interface.docker_hint"
                : "interface.external_hint",
            )
          }}</n-text>
        </template>
      </n-flex>
      <template #footer>
        <n-flex justify="end">
          <n-button size="small" :disabled="busy" @click="open = false">{{
            t("common.cancel")
          }}</n-button>
          <n-button
            size="small"
            :type="dev.managed ? 'warning' : 'primary'"
            :loading="busy"
            :disabled="releaseBlocked"
            @click="submit"
          >
            {{
              t(dev.managed ? "interface.release" : "interface.confirm_adopt")
            }}
          </n-button>
        </n-flex>
      </template>
    </n-modal>
  </template>
</template>
