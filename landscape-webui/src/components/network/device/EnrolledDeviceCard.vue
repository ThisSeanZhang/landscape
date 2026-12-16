<script setup lang="ts">
import { useLanNetworkStore } from "@/stores/network/lan_network";
import { ref, watch } from "vue";
import type { EnrolledDevice } from "@landscape-router/types/api/schemas";
import {
  delete_enrolled_device,
  validate_enrolled_device_ip,
} from "@/api/network/enrolled_device";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import { useI18n } from "vue-i18n";
import { SettingsIcon, TrashIcon } from "@/icons";
import EnrolledDeviceEditModal from "./EnrolledDeviceEditModal.vue";
import { computed } from "vue";
import { useEnrolledDeviceStore } from "@/stores/network/enrolled_device";

const enrolledDeviceStore = useEnrolledDeviceStore();

const networks = useLanNetworkStore();
const { t } = useI18n();
const frontEndStore = useFrontEndStore();
const isValid = ref<boolean | null>(null);

const displayName = computed(() => {
  if (frontEndStore.presentation_mode && props.rule.fake_name) {
    return props.rule.fake_name;
  }
  return props.rule.name;
});

type Props = {
  rule: EnrolledDevice;
  show_action?: boolean;
};

const props = withDefaults(defineProps<Props>(), {
  show_action: true,
});

const show_edit_modal = ref(false);

async function validate() {
  if (props.rule.lan_network_id && props.rule.ipv4) {
    try {
      isValid.value = await validate_enrolled_device_ip(
        props.rule.lan_network_id,
        props.rule.ipv4,
      );
    } catch (e) {
      console.error("Async validation failed", e);
    }
  } else {
    isValid.value = true;
  }
}

watch(
  () => [props.rule.lan_network_id, props.rule.ipv4],
  () => {
    void validate();
  },
  { immediate: true },
);

async function del() {
  if (props.rule.id) {
    await delete_enrolled_device(props.rule.id);
    await enrolledDeviceStore.UPDATE_INFO();
  }
}
</script>

<template>
  <n-card size="small" hoverable>
    <template #header>
      <n-space align="center">
        <n-avatar round size="small" color="#18a058">
          {{ displayName.charAt(0).toUpperCase() }}
        </n-avatar>
        <n-ellipsis style="max-width: 150px">
          {{ displayName }}
        </n-ellipsis>
        <n-tag
          v-if="frontEndStore.presentation_mode && rule.fake_name"
          size="small"
          type="info"
          round
        >
          {{ t("common.private_mode") }}
        </n-tag>
        <n-tooltip v-if="isValid === false" trigger="hover">
          <template #trigger>
            <n-tag size="small" type="error" round>
              {{ t("device.invalid_status") }}
            </n-tag>
          </template>
          {{
            t("device.ipv4_out_of_range", {
              iface: networks.label(rule.lan_network_id),
            })
          }}
        </n-tooltip>
      </n-space>
    </template>

    <n-descriptions
      label-style="width: 100px"
      bordered
      label-placement="left"
      :column="1"
      size="small"
    >
      <n-descriptions-item :label="t('device.mac')">
        <code>{{ frontEndStore.MASK_INFO(rule.mac) }}</code>
      </n-descriptions-item>

      <n-descriptions-item :label="t('device.iface')">
        <n-tag
          v-if="rule.lan_network_id"
          size="small"
          type="primary"
          :bordered="false"
        >
          {{ networks.label(rule.lan_network_id) ?? rule.lan_network_id }}
        </n-tag>
        <n-tag v-else size="small" type="warning">{{
          t("device.missing_lan")
        }}</n-tag>
      </n-descriptions-item>

      <n-descriptions-item v-if="rule.ipv4" :label="t('device.ipv4')">
        {{ frontEndStore.MASK_INFO(rule.ipv4) }}
      </n-descriptions-item>

      <n-descriptions-item v-if="rule.ipv6" :label="t('device.ipv6')">
        <n-ellipsis style="max-width: 200px">
          {{ frontEndStore.MASK_INFO(rule.ipv6) }}
        </n-ellipsis>
      </n-descriptions-item>

      <n-descriptions-item
        v-if="rule.tag && rule.tag.length > 0"
        :label="t('device.tag')"
      >
        <n-space size="small">
          <n-tag
            v-for="tag in rule.tag"
            :key="tag"
            size="tiny"
            :bordered="false"
            type="success"
            round
          >
            {{ tag }}
          </n-tag>
        </n-space>
      </n-descriptions-item>

      <n-descriptions-item v-if="rule.remark" :label="t('device.remark')">
        <n-ellipsis :line-clamp="1">
          {{ rule.remark }}
        </n-ellipsis>
      </n-descriptions-item>
    </n-descriptions>

    <template v-if="show_action" #header-extra>
      <n-flex>
        <n-button
          size="small"
          quaternary
          circle
          type="info"
          @click="show_edit_modal = true"
        >
          <template #icon>
            <SettingsIcon />
          </template>
        </n-button>

        <n-popconfirm @positive-click="del()">
          <template #trigger>
            <n-button size="small" quaternary circle type="error">
              <template #icon>
                <TrashIcon />
              </template>
            </n-button>
          </template>
          {{ t("device.delete_confirm") }}
        </n-popconfirm>
      </n-flex>
    </template>
  </n-card>

  <EnrolledDeviceEditModal
    :rule_id="rule.id ?? null"
    v-model:show="show_edit_modal"
  />
</template>

<style scoped>
code {
  font-family: var(--font-mono);
  background: rgba(0, 0, 0, 0.05);
  padding: 2px 4px;
  border-radius: 4px;
}
</style>
