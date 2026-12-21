<script setup lang="ts">
import { useWanLinkDraft } from "@/composables/useWanLinkDraft";
import {
  create_wan_link,
  update_wan_link,
} from "@/api/network/services/wan_link";
import {
  apply_ip_form,
  WanLink,
  ipFormError,
  pdConfigError,
  vlanIds,
  wanCarrierConflict,
  IpConfigForm,
  ip_form_from_link,
  WanIpMode,
} from "@/lib/network/wan/wan_link";
import LanFieldLabel from "../topology/lan/LanFieldLabel.vue";
import WanIpSections from "./WanIpSections.vue";
import WanVlanFields from "./WanVlanFields.vue";
import { computed, ref } from "vue";
import ConfigModal from "@/components/common/ConfigModal.vue";
import IpEdit from "@/components/common/IpEdit.vue";
import { IfaceZoneType } from "@landscape-router/types/api/schemas";
import { useWanLinkStore } from "@/stores/network/wan_link";
import { useIfaceNodeStore } from "@/stores/network/iface_node";
import { isVlan } from "@/lib/network/physical_topology";
import { useI18n } from "vue-i18n";

const show_model = defineModel<boolean>("show", { required: true });
const emit = defineEmits(["refresh"]);
const { t } = useI18n();
const wanLinkStore = useWanLinkStore();
const devices = useIfaceNodeStore();

const iface_info = defineProps<{
  iface_name: string;
  linkId?: string;
  create?: boolean;
  zone: IfaceZoneType;
}>();

const iface_data = ref<IpConfigForm>(
  new IpConfigForm({ iface_name: iface_info.iface_name }),
);

const ip_config_options = computed(() => {
  const result = [
    {
      label: t("interface.mode_static"),
      value: WanIpMode.Static,
    },
  ];
  if (iface_info.zone == IfaceZoneType.wan) {
    result.push({
      label: t("interface.mode_pppoe_native"),
      value: WanIpMode.PPPoE,
    });
    result.push({
      label: t("interface.mode_dhcp_client"),
      value: WanIpMode.DHCPClient,
    });
  }
  return result;
});

const { link: draft, ready } = useWanLinkDraft(
  iface_info,
  show_model,
  (link) => {
    iface_data.value = link.is_new()
      ? new IpConfigForm({ iface_name: iface_info.iface_name })
      : ip_form_from_link(link);
    if (link.is_new() || iface_data.value.ip_model.t === WanIpMode.Nothing) {
      const hasNative = wanLinkStore.links.some(
        (other) =>
          other.attach_iface_name === iface_info.iface_name &&
          other.session.kind.t === "pppoe_native",
      );
      select_ip_model(hasNative ? WanIpMode.PPPoE : WanIpMode.DHCPClient);
      if (!link.is_new()) iface_data.value.enable = false;
    }
  },
);
const saving = ref(false);
const vlanCarrier = computed(() =>
  devices.net_devs.some(
    (dev) => dev.name === iface_info.iface_name && isVlan(dev),
  ),
);
const nestedVlan = computed(
  () => vlanCarrier.value && vlanIds(draft.value.vlan).length > 0,
);

const error = computed(() => {
  if (!ready.value) return;
  if (iface_info.linkId && !wanLinkStore.byId.has(iface_info.linkId))
    return "interface.link_missing";
  if (nestedVlan.value) return "interface.nested_vlan";
  const pdError = pdConfigError(draft.value.session.pd);
  if (pdError) return pdError;
  const ipError = ipFormError(iface_data.value);
  if (ipError) return ipError;
  const vlan = draft.value.vlan;
  const pcp =
    vlan?.t === "single"
      ? [vlan.pcp]
      : vlan?.t === "qinq"
        ? [vlan.s_pcp, vlan.c_pcp]
        : [];
  if (
    vlanIds(vlan).some((id) => !Number.isInteger(id) || id < 1 || id > 4094) ||
    pcp.some((p) => p !== undefined && (!Number.isInteger(p) || p < 0 || p > 7))
  )
    return "interface.invalid_vlan";
  return wanCarrierConflict(
    wanLinkStore.links,
    draft.value,
    iface_data.value.ip_model.t === WanIpMode.PPPoE,
  );
});

async function update_mode() {
  if (!ready.value || saving.value || error.value) return;
  saving.value = true;
  try {
    const link = new WanLink(draft.value);
    apply_ip_form(link, iface_data.value);
    const saved = link.is_new()
      ? await create_wan_link(link)
      : await update_wan_link(link);
    await wanLinkStore.UPDATE_INFO();
    emit("refresh", saved.id);
    show_model.value = false;
  } finally {
    saving.value = false;
  }
}

function select_ip_model(value: WanIpMode) {
  if (value === WanIpMode.Nothing) {
    iface_data.value.ip_model = { t: WanIpMode.Nothing };
  } else if (value === WanIpMode.Static) {
    iface_data.value.ip_model = {
      t: WanIpMode.Static,
      default_router_ip: "",
      default_router: false,
      ipv4: "",
      ipv4_mask: 24,
      ipv6: null,
    };
  } else if (value === WanIpMode.PPPoE) {
    if (iface_data.value.ip_model.t !== WanIpMode.PPPoE)
      iface_data.value.enable = true;
    iface_data.value.ip_model = {
      t: WanIpMode.PPPoE,
      default_router: false,
      username: "",
      password: "",
      mtu: 1492,
      ac_name: null,
    };
  } else if (value === WanIpMode.DHCPClient) {
    iface_data.value.ip_model = {
      t: WanIpMode.DHCPClient,
      default_router: false,
      hostname: null,
      custome_opts: [],
    };
  }
}
</script>

<template>
  <ConfigModal
    hide-switch
    v-model:show="show_model"
    :title="
      t(iface_info.create ? 'interface.create_wan' : 'interface.edit_wan') +
      ' · ' +
      iface_info.iface_name
    "
    width="600px"
  >
    <n-spin v-if="!ready" />
    <n-flex v-else vertical :size="14" class="link-form">
      <div class="link-fields">
        <label
          >{{ t("interface.link_name") }}
          <n-input
            v-model:value="draft.name"
            :placeholder="iface_info.iface_name"
            :input-props="{ 'aria-label': t('interface.link_name') }"
          />
        </label>
        <div>
          {{ t("interface.access") }}
          <n-select
            data-testid="wan-access"
            :value="iface_data.ip_model.t"
            @update:value="select_ip_model"
            :options="ip_config_options"
          />
        </div>
      </div>
      <WanVlanFields v-if="!vlanCarrier" v-model="draft.vlan" />
      <n-alert v-if="error" type="error">
        {{ t(error) }}
        <n-button
          v-if="nestedVlan"
          size="small"
          @click="draft.vlan = { t: 'none' }"
        >
          {{ t("interface.remove_tags") }}
        </n-button>
      </n-alert>
      <template
        v-if="
          iface_data.ip_model.t === WanIpMode.Static &&
          (iface_data.enable || ipFormError(iface_data))
        "
      >
        <div class="link-fields">
          <div>
            {{ t("interface.static_ip") }}
            <IpEdit
              :ip_version="4"
              :mask_max="32"
              v-model:ip="iface_data.ip_model.ipv4"
              v-model:mask="iface_data.ip_model.ipv4_mask"
            />
          </div>
          <div v-if="iface_info.zone === IfaceZoneType.wan">
            {{ t("interface.route_ip") }}
            <IpEdit
              :ip_version="4"
              v-model:ip="iface_data.ip_model.default_router_ip"
            />
          </div>
        </div>
      </template>
      <template v-else-if="iface_data.ip_model.t === WanIpMode.PPPoE">
        <n-alert type="warning">
          {{ t("interface.pppoe_native_warn_1") }}
          {{ t("interface.pppoe_native_warn_2") }}
        </n-alert>
        <div class="link-fields">
          <label
            >{{ t("interface.username") }}
            <n-input
              v-model:value="iface_data.ip_model.username"
              placeholder=""
              :input-props="{ 'aria-label': t('interface.username') }"
            />
          </label>
          <label
            >{{ t("interface.password") }}
            <n-input
              v-model:value="iface_data.ip_model.password"
              type="password"
              show-password-on="click"
              placeholder=""
              :input-props="{ 'aria-label': t('interface.password') }"
            />
          </label>
          <div>
            <LanFieldLabel label="MTU" :hint="t('interface.mtu')" />
            <n-input-number
              v-model:value="iface_data.ip_model.mtu"
              :min="576"
              :precision="0"
              :max="1492"
              :input-props="{ 'aria-label': 'MTU' }"
            />
          </div>
          <div>
            <LanFieldLabel
              :label="t('interface.ac_name')"
              :hint="t('interface.ac_name_tip')"
            />
            <n-input
              v-model:value="iface_data.ip_model.ac_name"
              placeholder=""
              :input-props="{ 'aria-label': t('interface.ac_name') }"
            />
          </div>
        </div>
      </template>
      <template
        v-else-if="
          iface_data.enable && iface_data.ip_model.t === WanIpMode.DHCPClient
        "
      >
        <n-alert type="warning">{{ t("interface.dhcp_warn") }}</n-alert>
        <label
          >{{ t("interface.dhcp_hostname") }}
          <n-input v-model:value="iface_data.ip_model.hostname" />
        </label>
      </template>
      <WanIpSections
        v-if="iface_data.ip_model.t !== WanIpMode.Nothing"
        v-model:ipv4="iface_data.enable"
        v-model:default4="iface_data.ip_model.default_router"
        v-model:pd="draft.session.pd"
        :ppp="iface_data.ip_model.t === WanIpMode.PPPoE"
        :mac="
          iface_data.ip_model.t === WanIpMode.PPPoE
            ? null
            : devices.net_devs.find((dev) => dev.name === iface_info.iface_name)
                ?.mac
        "
      />
    </n-flex>

    <template #footer>
      <n-flex justify="end">
        <n-button
          round
          type="primary"
          :loading="saving"
          :disabled="!ready || !!error"
          @click="update_mode"
        >
          {{ t(iface_info.create ? "common.create" : "interface.update") }}
        </n-button>
      </n-flex>
    </template>
  </ConfigModal>
</template>

<style scoped>
.link-form {
  max-height: calc(100dvh - 200px);
  overflow-y: auto;
  padding-inline: 2px 10px;
}
.link-fields {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(200px, 100%), 1fr));
  gap: 12px;
}
.link-fields > * {
  display: grid;
  gap: 5px;
  min-width: 0;
}
</style>
