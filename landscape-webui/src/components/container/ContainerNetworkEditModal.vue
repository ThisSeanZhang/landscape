<script setup lang="ts">
import {
  create_container_network,
  update_container_network,
} from "@/api/container/native";
import type { ContainerNetwork } from "@landscape-router/types/api/schemas";
import { useMessage } from "naive-ui";
import { computed, ref, watch } from "vue";
import { useI18n } from "vue-i18n";

const BRIDGE_PREFIX = "br-ld";

const props = defineProps<{
  network?: ContainerNetwork | null;
}>();

const emit = defineEmits<{
  (e: "saved"): void;
}>();

const show = defineModel<boolean>("show", { required: true });

const { t } = useI18n();
const message = useMessage();

const saving = ref(false);
const id = ref<string | undefined>(undefined);
const name = ref("");
const bridgeSuffix = ref("");
const gateway = ref("10.199.0.1");
const prefix = ref<number>(24);
const enable = ref(true);
const remark = ref("");
const updateAt = ref<number | undefined>(undefined);

const isEdit = computed(() => Boolean(props.network?.id));

watch(
  [show, () => props.network],
  ([visible, net]) => {
    if (!visible) return;
    if (net) {
      id.value = net.id;
      name.value = net.name;
      bridgeSuffix.value = net.bridge_name.startsWith(BRIDGE_PREFIX)
        ? net.bridge_name.slice(BRIDGE_PREFIX.length)
        : net.bridge_name;
      gateway.value = net.gateway;
      prefix.value = net.prefix;
      enable.value = net.enable ?? true;
      remark.value = net.remark ?? "";
      updateAt.value = net.update_at;
    } else {
      id.value = undefined;
      name.value = "";
      bridgeSuffix.value = "";
      gateway.value = "10.199.0.1";
      prefix.value = 24;
      enable.value = true;
      remark.value = "";
      updateAt.value = undefined;
    }
  },
  { immediate: true },
);

async function handleSave() {
  const trimmedName = name.value.trim();
  const trimmedSuffix = bridgeSuffix.value.trim();
  const trimmedGateway = gateway.value.trim();

  if (!trimmedName) {
    message.warning(t("container.network.validation_name_required"));
    return;
  }
  if (!trimmedSuffix || trimmedSuffix.length > 10) {
    message.warning(t("container.network.validation_bridge_required"));
    return;
  }
  if (!trimmedGateway) {
    message.warning(t("container.network.validation_gateway_required"));
    return;
  }

  saving.value = true;
  try {
    const payload: ContainerNetwork = {
      id: id.value,
      name: trimmedName,
      bridge_name: `${BRIDGE_PREFIX}${trimmedSuffix}`,
      gateway: trimmedGateway,
      prefix: prefix.value,
      enable: enable.value,
      remark: remark.value.trim(),
      update_at: updateAt.value,
    };
    if (props.network?.id) {
      await update_container_network(props.network.id, payload);
    } else {
      await create_container_network(payload);
    }
    message.success(t("container.network.save_success"));
    show.value = false;
    emit("saved");
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <n-modal
    v-model:show="show"
    preset="card"
    style="width: 560px; max-width: 95vw"
    :title="
      isEdit
        ? t('container.actions.edit_network')
        : t('container.actions.create_network')
    "
    :bordered="false"
  >
    <n-form label-placement="top" size="small">
      <n-form-item :label="t('container.network.name')" required>
        <n-input
          v-model:value="name"
          :placeholder="t('container.network.name_placeholder')"
        />
      </n-form-item>

      <n-form-item :label="t('container.network.bridge_name')" required>
        <n-flex vertical style="width: 100%" :size="4">
          <n-input-group>
            <n-input-group-label>{{ BRIDGE_PREFIX }}</n-input-group-label>
            <n-input
              v-model:value="bridgeSuffix"
              :maxlength="10"
              :placeholder="t('container.network.bridge_suffix_placeholder')"
            />
          </n-input-group>
          <n-text depth="3" style="font-size: 12px">
            {{ t("container.network.bridge_hint") }}
          </n-text>
        </n-flex>
      </n-form-item>

      <n-grid :cols="2" :x-gap="12">
        <n-form-item-gi :label="t('container.network.gateway')" required>
          <n-input
            v-model:value="gateway"
            :placeholder="t('container.network.gateway_placeholder')"
          />
        </n-form-item-gi>
        <n-form-item-gi :label="t('container.network.prefix')" required>
          <n-input-number
            v-model:value="prefix"
            :min="8"
            :max="30"
            style="width: 100%"
          />
        </n-form-item-gi>
      </n-grid>

      <n-form-item :label="t('container.network.enable')">
        <n-switch v-model:value="enable" />
      </n-form-item>

      <n-form-item :label="t('container.network.remark')">
        <n-input
          v-model:value="remark"
          :placeholder="t('container.network.remark_placeholder')"
        />
      </n-form-item>

      <n-text depth="3" style="font-size: 12px; display: block">
        {{ t("container.network.ipv6_lan_hint") }}
      </n-text>
    </n-form>

    <template #footer>
      <n-flex justify="end">
        <n-button @click="show = false">{{ t("common.cancel") }}</n-button>
        <n-button type="primary" :loading="saving" @click="handleSave">
          {{ t("common.save") }}
        </n-button>
      </n-flex>
    </template>
  </n-modal>
</template>
