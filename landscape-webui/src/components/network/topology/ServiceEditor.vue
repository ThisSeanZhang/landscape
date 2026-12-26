<script setup lang="ts">
import { onMounted, ref } from "vue";
import { IfaceZoneType } from "@landscape-router/types/api/schemas";
import type { ServiceEditorKey } from "@/lib/network/services";
import type { WanLink } from "@/lib/network/wan/wan_link";
import FirewallServiceEditModal from "@/components/firewall/FirewallServiceEditModal.vue";
import PortalEditModal from "@/components/network/portal/PortalEditModal.vue";
import HealthCheckEditModal from "@/components/network/health_check/HealthCheckEditModal.vue";
import IpConfigModal from "@/components/network/ipconfig/IpConfigModal.vue";
import PppdConfigModal from "@/components/network/pppd/CreatePPPDConfigModal.vue";
import MSSClampServiceEditModal from "@/components/network/mss_clamp/MSSClampServiceEditModal.vue";
import NATEditModal from "@/components/nat/NATEditModal.vue";
import RouteWanServiceEditModal from "@/components/network/route/wan/RouteWanServiceEditModal.vue";
import WifiServiceEditModal from "@/components/network/wifi/WifiServiceEditModal.vue";

const {
  service,
  link,
  ifaceName,
  zone = IfaceZoneType.wan,
} = defineProps<{
  service: ServiceEditorKey;
  link?: WanLink;
  ifaceName: string;
  zone?: IfaceZoneType;
}>();
const emit = defineEmits<{ close: []; refresh: [] }>();
// Interface editors load their configuration on the modal's enter transition.
const show = ref(false);
onMounted(() => {
  show.value = true;
});

const editors = {
  route_wan: RouteWanServiceEditModal,
  wifi: WifiServiceEditModal,
  portal: PortalEditModal,
  health_check: HealthCheckEditModal,
  mss_clamp: MSSClampServiceEditModal,
  nat: NATEditModal,
  firewall: FirewallServiceEditModal,
};
const isIp = service === "ip_config" || service === "ipv6pd";
const isPppd = isIp && link?.session.kind.t === "pppd";
const editor = isIp
  ? isPppd
    ? PppdConfigModal
    : IpConfigModal
  : editors[service];
const target = () => {
  if (service === "route_wan" || service === "wifi")
    return { iface_name: ifaceName, zone };
  if (!link) return;
  const focusPd = service === "ipv6pd";
  if (isPppd)
    return {
      attach_iface_name: link.attach_iface_name,
      origin_value: link,
      focusPd,
    };
  const name = { iface_name: link.section_iface_name(), linkId: link.id };
  if (isIp) return { ...name, zone, focusPd };
  return service === "portal" ||
    service === "health_check" ||
    service === "mss_clamp"
    ? name
    : { ...name, zone };
};
const props = target();
</script>
<template>
  <component
    v-if="props"
    :is="editor"
    v-bind="props"
    :show="show"
    @update:show="
      (open: boolean) => {
        if (!open) emit('close');
      }
    "
    @refresh="emit('refresh')"
  />
</template>
