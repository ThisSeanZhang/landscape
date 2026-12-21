<script lang="ts" setup>
import { useListFocus } from "@/composables/useRouteFocus";
import { get_all_ipv6pd_prefix_status } from "@/api/network/services/ipv6pd";
import type { IPV6PDPrefixStatus } from "@landscape-router/types/api/schemas";
import { link_label } from "@/lib/network/wan/wan_link";
import { useWanLinkStore } from "@/stores/network/wan_link";
import { onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";
const { t } = useI18n();
const wanLinkStore = useWanLinkStore();

onMounted(async () => {
  await get_info();
});

const loading = ref(false);
const infos = ref<{ id: string; label: string; value: IPV6PDPrefixStatus }[]>(
  [],
);
async function get_info() {
  try {
    loading.value = true;
    // The backend keys prefix statuses by the wan link uuid; resolve the
    // user-visible link label for display, falling back to the raw id.
    await wanLinkStore.UPDATE_INFO();
    let req_data = await get_all_ipv6pd_prefix_status();
    const result = [];
    for (const [key, value] of req_data) {
      result.push({
        id: key,
        label: link_label(wanLinkStore.links, key) || key,
        value,
      });
    }
    result.sort((a, b) => a.label.localeCompare(b.label));
    infos.value = result;
  } finally {
    loading.value = false;
  }
}

const focus = useListFocus(infos, (row) => row.id, "link");
</script>

<template>
  <div class="page-stack">
    <n-flex>
      <n-button :loading="loading" @click="get_info">{{
        t("common.refresh")
      }}</n-button>
    </n-flex>
    <n-flex v-if="infos.length > 0">
      <n-grid x-gap="12" y-gap="12" cols="1 600:2 1200:3 1600:3">
        <n-grid-item
          v-for="data in infos"
          :key="data.id"
          v-bind="focus.props(data)"
        >
          <IAPrefixInfoCard
            :prefix_status="data.value"
            :iface_name="data.label"
            :link-id="data.id"
          />
        </n-grid-item>
      </n-grid>
    </n-flex>
    <n-empty style="flex: 1" v-else></n-empty>
  </div>

  <!-- {{ infos }} -->
</template>
