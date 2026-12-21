<script setup lang="ts">
import { onMounted, useTemplateRef } from "vue";
import LanFieldLabel from "../topology/lan/LanFieldLabel.vue";
import { useI18n } from "vue-i18n";
import { formatMacAddress, generateValidMAC } from "@/lib/util";
import { pdConfigError, type WanLink } from "@/lib/network/wan/wan_link";

const { t } = useI18n();
const ipv4 = defineModel<boolean>("ipv4", { required: true });
const default4 = defineModel<boolean>("default4", { required: true });
const pd = defineModel<WanLink["session"]["pd"]>("pd", { required: true });
const props = defineProps<{
  focusPd?: boolean;
  ppp: boolean;
  mac?: string | null;
}>();

const pdSwitch = useTemplateRef("pdSwitch");
onMounted(() => {
  if (!props.focusPd) return;
  const el = pdSwitch.value?.$el as HTMLElement | undefined;
  el?.focus({ preventScroll: true });
  el?.scrollIntoView({ block: "center" });
});

function togglePd(enable: boolean) {
  const current = pd.value;
  const initialize =
    enable && (!current.mac || current.mac === "00:00:00:00:00:00");
  pd.value = {
    ...current,
    enable,
    mac: initialize ? props.mac || generateValidMAC() : current.mac,
  };
}
</script>

<template>
  <n-flex vertical :size="12">
    <n-flex v-if="ppp" align="center">
      <n-switch v-model:value="ipv4" :aria-label="t('interface.enable_ppp')" />
      <strong>{{ t("interface.enable_ppp") }}</strong>
    </n-flex>
    <n-flex align="center" justify="space-between">
      <n-flex align="center">
        <n-switch v-if="!ppp" v-model:value="ipv4" aria-label="IPv4" />
        <strong>IPv4</strong>
        <LanFieldLabel
          v-if="ppp"
          label="IPCP"
          :hint="t('interface.ppp_ipcp_hint')"
        />
      </n-flex>
      <n-checkbox v-model:checked="default4" :disabled="!ipv4">
        {{ t("interface.set_default_route") }}
      </n-checkbox>
    </n-flex>
    <n-divider style="margin: 0" />
    <n-flex align="center" justify="space-between">
      <n-flex align="center">
        <n-switch
          ref="pdSwitch"
          :value="pd.enable"
          aria-label="IPv6"
          @update:value="togglePd"
        />
        <strong>IPv6</strong>
        <n-text depth="3">DHCPv6-PD</n-text>
      </n-flex>
      <n-checkbox v-model:checked="pd.default_router" :disabled="!pd.enable">
        {{ t("interface.set_default_route") }}
      </n-checkbox>
    </n-flex>
    <n-grid v-if="pd.enable || pdConfigError(pd)" :cols="2" :x-gap="12">
      <n-gi>
        <label
          >{{ t("lan_ipv6.mac_hint") }}
          <n-input
            :value="pd.mac"
            :input-props="{ 'aria-label': 'DHCPv6-PD MAC' }"
            @update:value="pd.mac = formatMacAddress($event)"
          />
        </label>
      </n-gi>
      <n-gi>
        <label
          >{{ t("lan_ipv6.expected_pd_len") }}
          <n-input-number
            v-model:value="pd.expected_pd_len"
            :min="56"
            :max="64"
            :precision="0"
          />
        </label>
      </n-gi>
    </n-grid>
  </n-flex>
</template>
