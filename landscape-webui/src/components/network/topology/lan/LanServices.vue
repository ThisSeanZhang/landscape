<script setup lang="ts">
import { ref, computed } from "vue";
import { useI18n } from "vue-i18n";
import {
  get_service_status_label,
  get_service_status_tag_type,
} from "@/lib/network/services";
import { useDHCPv4ConfigStore } from "@/stores/network/status_dhcp_v4";
import { useLanIPv6Store } from "@/stores/network/status_lan_ipv6";
import Dhcp from "@/components/network/dhcp_v4/DHCPv4ServiceEditModal.vue";
import Ipv6 from "@/components/network/lan_ipv6/LanIPv6EditModal.vue";

const props = defineProps<{
  networkId: string;
  iface: string;
  mac?: string;
  ipv6Only?: boolean;
}>();
const emit = defineEmits<{ refresh: [] }>();
const { t } = useI18n();
const dhcp = useDHCPv4ConfigStore(),
  ipv6 = useLanIPv6Store();
const editing = ref<string>();
const items = computed(() => {
  const lanIpv6 = {
    label: "LAN IPv6",
    component: Ipv6,
    status: ipv6.GET_STATUS_BY_IFACE_NAME(props.iface).value,
  };
  if (props.ipv6Only) return [lanIpv6];
  return [
    {
      label: "DHCPv4",
      component: Dhcp,
      status: dhcp.GET_STATUS_BY_IFACE_NAME(props.iface).value,
    },
    lanIpv6,
  ];
});
</script>
<template>
  <n-flex>
    <template v-for="item in items" :key="item.label">
      <n-button secondary size="small" @click="editing = item.label"
        >{{ item.label
        }}<n-tag
          size="tiny"
          :type="get_service_status_tag_type(item.status)"
          style="margin-left: 8px"
          >{{ get_service_status_label(item.status, t) }}</n-tag
        ></n-button
      >
      <component
        :is="item.component"
        :show="editing === item.label"
        :iface_name="iface"
        :lan_network_id="networkId"
        zone="lan"
        :mac="mac"
        @update:show="editing = undefined"
        @refresh="emit('refresh')"
      />
    </template>
  </n-flex>
</template>
