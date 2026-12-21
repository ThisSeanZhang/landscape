<script lang="ts" setup>
import { useListFocus } from "@/composables/useRouteFocus";
import { useLanNetworkStore } from "@/stores/network/lan_network";
import DeviceTagManager from "@/components/network/device/DeviceTagManager.vue";
import { useDeviceTagFilter } from "@/composables/useDeviceTagFilter";
import { computed, ref, onMounted, onUnmounted } from "vue";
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
  await refresh();
});

onUnmounted(() => {
  fetchIntervalStore.enable_interval = true;
});

const manageTags = ref(false);
const { filterTag, loadTags, matchesTag } = useDeviceTagFilter();
const devices = computed(() => enrolledDeviceStore.bindings.filter(matchesTag));

const show_edit_modal = ref(false);
const devicesLoaded = ref(false);
const refresh_loading = ref(false);

async function refresh(force = false) {
  refresh_loading.value = true;
  try {
    await Promise.all([
      networks.load(true),
      enrolledDeviceStore.UPDATE_INFO(force).then(() => {
        devicesLoaded.value = true;
      }),
      loadTags(),
    ]);
  } finally {
    refresh_loading.value = false;
  }
}

const focus = useListFocus(
  computed(() => enrolledDeviceStore.bindings),
  (row) => row.id,
  "id",
  {
    reveal: (id) => {
      if (!devices.value.some((device) => device.id === id))
        filterTag.value = null;
    },
    ready: () => devicesLoaded.value,
  },
);
</script>

<template>
  <div class="page-stack">
    <n-flex align="center">
      <n-button type="primary" @click="show_edit_modal = true">
        <template #icon>
          <n-icon><AddIcon /></n-icon>
        </template>
        {{ t("device.add_btn") }}
      </n-button>
      <n-button secondary @click="manageTags = true">{{
        t("device.manage_tags")
      }}</n-button>
      <n-button :loading="refresh_loading" secondary @click="refresh(true)">
        <template #icon>
          <n-icon><RefreshIcon /></n-icon>
        </template>
        {{ t("common.refresh") }}
      </n-button>
      <n-select
        class="tag-filter"
        v-model:value="filterTag"
        :options="enrolledDeviceStore.tagOptions"
        :placeholder="t('device.filter_tag')"
        filterable
        clearable
      />
    </n-flex>

    <n-divider style="margin: 0" />

    <n-spin :show="enrolledDeviceStore.loading">
      <n-grid x-gap="12" y-gap="12" cols="1 600:2 1000:3 1400:4">
        <n-grid-item
          v-for="item in devices"
          :key="item.id"
          v-bind="focus.props(item)"
        >
          <EnrolledDeviceCard :rule="item" />
        </n-grid-item>
      </n-grid>

      <n-empty
        v-if="devices.length === 0 && !enrolledDeviceStore.loading"
        :description="
          filterTag ? t('lan_device.no_matches') : t('device.empty_desc')
        "
        style="padding-block: 40px"
      >
        <template #extra>
          <n-button v-if="filterTag" @click="filterTag = null">{{
            t("common.clear_filters")
          }}</n-button>
          <n-button v-else @click="show_edit_modal = true">{{
            t("device.add_now")
          }}</n-button>
        </template>
      </n-empty>
    </n-spin>

    <DeviceTagManager v-model:show="manageTags" />
    <EnrolledDeviceEditModal :rule_id="null" v-model:show="show_edit_modal" />
  </div>
</template>

<style scoped>
.tag-filter {
  width: min(100%, 220px);
  margin-inline-start: auto;
}
@media (max-width: 600px) {
  .tag-filter {
    width: 100%;
  }
}
</style>
