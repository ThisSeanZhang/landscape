<script lang="ts" setup>
import { useLanNetworkStore } from "@/stores/network/lan_network";
import { ref, onMounted, onUnmounted } from "vue";
import { useI18n } from "vue-i18n";
import EnrolledDeviceCard from "@/components/network/device/EnrolledDeviceCard.vue";
import EnrolledDeviceEditModal from "@/components/network/device/EnrolledDeviceEditModal.vue";
import { AddIcon, RefreshIcon } from "@/icons";
import { useEnrolledDeviceStore } from "@/stores/network/enrolled_device";
import { useFetchIntervalStore } from "@/stores/app/fetch_interval";

const networks = useLanNetworkStore();
const { t } = useI18n();
const enrolledDeviceStore = useEnrolledDeviceStore();
const fetchIntervalStore = useFetchIntervalStore();

onMounted(async () => {
  fetchIntervalStore.enable_interval = false;
  await Promise.all([networks.load(true), enrolledDeviceStore.UPDATE_INFO()]);
});

onUnmounted(() => {
  fetchIntervalStore.enable_interval = true;
});

const show_edit_modal = ref(false);
const refresh_loading = ref(false);

async function manualRefresh() {
  refresh_loading.value = true;
  try {
    await Promise.all([networks.load(true), enrolledDeviceStore.UPDATE_INFO()]);
  } finally {
    refresh_loading.value = false;
  }
}
</script>

<template>
  <n-flex vertical style="flex: 1; padding: 24px">
    <n-flex align="center">
      <n-button type="primary" @click="show_edit_modal = true">
        <template #icon>
          <n-icon><AddIcon /></n-icon>
        </template>
        {{ t("device.add_btn") }}
      </n-button>
      <n-button :loading="refresh_loading" secondary @click="manualRefresh">
        <template #icon>
          <n-icon><RefreshIcon /></n-icon>
        </template>
        {{ t("common.refresh") }}
      </n-button>
    </n-flex>

    <n-divider />

    <n-spin :show="enrolledDeviceStore.loading">
      <n-grid x-gap="12" y-gap="12" cols="1 600:2 1000:3 1400:4">
        <n-grid-item
          v-for="item in enrolledDeviceStore.bindings"
          :key="item.id"
        >
          <EnrolledDeviceCard :rule="item" />
        </n-grid-item>
      </n-grid>

      <n-empty
        v-if="
          enrolledDeviceStore.bindings?.length === 0 &&
          !enrolledDeviceStore.loading
        "
        :description="t('device.empty_desc')"
        style="margin-top: 100px"
      >
        <template #extra>
          <n-button @click="show_edit_modal = true">{{
            t("device.add_now")
          }}</n-button>
        </template>
      </n-empty>
    </n-spin>

    <EnrolledDeviceEditModal :rule_id="null" v-model:show="show_edit_modal" />
  </n-flex>
</template>

<style scoped>
.n-h2 {
  font-weight: 600;
}
</style>
