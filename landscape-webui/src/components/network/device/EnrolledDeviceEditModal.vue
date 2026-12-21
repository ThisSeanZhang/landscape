<script setup lang="ts">
import DeviceTagPicker from "./DeviceTagPicker.vue";
import DeviceIconPicker from "./DeviceIconPicker.vue";
import { useLanNetworkStore } from "@/stores/network/lan_network";
import { useMessage } from "naive-ui";
import { isIP, isIPv4 } from "is-ip";
import { computed, ref, watch } from "vue";
import type { EnrolledDevice } from "@landscape-router/types/api/schemas";
import {
  get_enrolled_device_by_id,
  normalizeEnrolledDevice,
  create_enrolled_device,
  update_enrolled_device,
  validate_enrolled_device_ip,
} from "@/api/network/enrolled_device";
import { useI18n } from "vue-i18n";
import { useEnrolledDeviceStore } from "@/stores/network/enrolled_device";
import CustomDhcpOptionEditor from "@/components/network/dhcp_v4/options/CustomDhcpOptionEditor.vue";
import DHCPFilterOptionsEditor from "@/components/network/dhcp_v4/options/DHCPFilterOptionsEditor.vue";
import { expand_ipv6, ipv6_iid_has_wan_marker } from "@/lib/common";

const enrolledDeviceStore = useEnrolledDeviceStore();

type Props = {
  rule_id: string | null;
  initialValues?: {
    mac?: string;
    ipv4?: string;
    name?: string;
    lan_network_id?: string;
  };
};

const props = defineProps<Props>();
const message = useMessage();
const networks = useLanNetworkStore();
const { t } = useI18n();
const emit = defineEmits(["refresh"]);

const show = defineModel<boolean>("show", { required: true });

const origin_rule_json = ref<string>("");
const rule = ref<EnrolledDevice>({
  name: "",
  mac: "",
  tag_ids: [],
  dhcp_custom_options: [],
  dhcp_filter_options: [],
  hostname: undefined,
});

const commit_spin = ref(false);
const tagPicker = ref<InstanceType<typeof DeviceTagPicker>>();
const optionEditorRef = ref<InstanceType<typeof CustomDhcpOptionEditor>>();

const ipv4RangeStatus = ref<"success" | "error" | undefined>(undefined);
const ipv4RangeFeedback = ref("");
const ipv4ValidationToken = ref(0);
const enterToken = ref(0);
const originalIpv6 = ref<string | undefined>(undefined);

function isValidMac(value: string) {
  return /^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$/.test(value);
}

function isIpv6HostSuffix(value?: string) {
  if (!value) return true;
  const trimmed = value.trim();
  if (!trimmed.startsWith("::") || trimmed.includes("%")) return false;
  const expanded = expand_ipv6(trimmed);
  if (!expanded) return false;
  const parts = expanded.split(":");
  return (
    parts.slice(0, 4).every((part) => part === "0000") &&
    parts.slice(4).some((part) => part !== "0000")
  );
}

function isValidIpv6Suffix(value?: string) {
  return !value || (isIpv6HostSuffix(value) && !ipv6_iid_has_wan_marker(value));
}

function isOriginalIpv6(value?: string) {
  if (!value || !originalIpv6.value) return false;
  return expand_ipv6(value) === expand_ipv6(originalIpv6.value);
}

function generateRandomIpv6Suffix() {
  let suffix = "::";
  for (let g = 0; g < 4; g++) {
    if (g > 0) suffix += ":";
    for (let i = 0; i < 4; i++) {
      const radixLimit = g === 0 && i === 0 ? 8 : 16;
      suffix += Math.floor(Math.random() * radixLimit).toString(16);
    }
  }
  rule.value.ipv6 = suffix;
}

function hostnameToAscii(hostname: string): string | null {
  try {
    return new URL("http://" + hostname).hostname;
  } catch {
    return null;
  }
}

const hasBasicValidity = computed(() => {
  return (
    !!rule.value.name &&
    !!rule.value.mac &&
    isValidMac(rule.value.mac) &&
    (!rule.value.ipv4 || isIP(rule.value.ipv4)) &&
    (isValidIpv6Suffix(rule.value.ipv6) || isOriginalIpv6(rule.value.ipv6))
  );
});

const hasValidIpv4Range = computed(() => {
  return ipv4RangeStatus.value !== "error";
});

const isModified = computed(() => {
  return (
    JSON.stringify(normalizeEnrolledDevice(rule.value)) !==
    origin_rule_json.value
  );
});

const canSave = computed(() => {
  return (
    !tagPicker.value?.creating &&
    hasBasicValidity.value &&
    hasValidIpv4Range.value &&
    (props.rule_id ? isModified.value : true)
  );
});

function resetIpv4RangeValidation() {
  ipv4RangeStatus.value = undefined;
  ipv4RangeFeedback.value = "";
}

async function syncIpv4RangeValidation() {
  const ipv4 = rule.value.ipv4;
  const lanNetworkId = rule.value.lan_network_id;

  if (!show.value || !ipv4 || !lanNetworkId || !isIPv4(ipv4)) {
    resetIpv4RangeValidation();
    return;
  }

  const token = ++ipv4ValidationToken.value;

  try {
    const isValid = await validate_enrolled_device_ip(lanNetworkId, ipv4);
    if (token !== ipv4ValidationToken.value) return;

    if (isValid) {
      resetIpv4RangeValidation();
      return;
    }

    ipv4RangeStatus.value = "error";
    ipv4RangeFeedback.value = t("device.ipv4_out_of_range", {
      iface: networks.label(lanNetworkId),
    });
  } catch (e) {
    if (token !== ipv4ValidationToken.value) return;
    resetIpv4RangeValidation();
    console.error("IP validation failed", e);
  }
}

function exit() {
  enterToken.value += 1;
  ipv4ValidationToken.value += 1;
  commit_spin.value = false;
  origin_rule_json.value = "";
  originalIpv6.value = undefined;

  rule.value = {
    name: "",
    mac: "",
    tag_ids: [],
    dhcp_custom_options: [],
    dhcp_filter_options: [],
    hostname: undefined,
  };
  resetIpv4RangeValidation();
  formRef.value?.restoreValidation?.();
}

async function enter() {
  const token = ++enterToken.value;

  try {
    const [, fetched] = await Promise.all([
      networks.load(true),
      props.rule_id
        ? get_enrolled_device_by_id(props.rule_id)
        : Promise.resolve(null),
      enrolledDeviceStore.loadTags(),
    ]);

    if (token !== enterToken.value || !show.value) return;

    if (fetched) {
      rule.value = fetched;
      originalIpv6.value = fetched.ipv6;
    } else {
      if (props.rule_id) {
        message.error(t("device.load_failed"));
        show.value = false;
        return;
      }

      rule.value = {
        name: props.initialValues?.name ?? "",
        mac: props.initialValues?.mac ?? "",
        tag_ids: [],
        dhcp_custom_options: [],
        dhcp_filter_options: [],
        remark: "",
        fake_name: "",
        show_in_topology: false,
        hostname: undefined,
        ipv4: props.initialValues?.ipv4 ?? undefined,
        ipv6: undefined,
        lan_network_id: props.initialValues?.lan_network_id ?? undefined,
      };
      originalIpv6.value = undefined;
    }
  } catch (e) {
    if (token !== enterToken.value || !show.value) return;

    console.error("Failed to load enrolled device modal data", e);
    message.error(
      (e as { response?: { data?: string }; message?: string })?.response
        ?.data ||
        (e as { message?: string })?.message ||
        t("device.load_failed"),
    );
    show.value = false;
    return;
  }

  if (token !== enterToken.value || !show.value) return;

  origin_rule_json.value = JSON.stringify(normalizeEnrolledDevice(rule.value));
  void syncIpv4RangeValidation();
}

const formRef = ref();

const macRule = {
  trigger: ["input", "blur"],
  validator(_: unknown, value: string) {
    if (!value) return new Error(t("device.mac_required"));
    if (!isValidMac(value)) return new Error(t("device.mac_invalid"));
    return true;
  },
};

watch(
  () => [show.value, rule.value.lan_network_id, rule.value.ipv4],
  () => {
    void syncIpv4RangeValidation();
  },
);

const ipRule = {
  trigger: ["input", "blur"],
  async validator(_: unknown, value: string) {
    if (value && !isIP(value)) return new Error(t("device.ipv4_invalid"));

    if (value && rule.value.lan_network_id && isIPv4(value)) {
      try {
        const isValid = await validate_enrolled_device_ip(
          rule.value.lan_network_id,
          value,
        );
        if (!isValid) {
          return new Error(
            t("device.ipv4_out_of_range", {
              iface: networks.label(rule.value.lan_network_id),
            }),
          );
        }
      } catch (e) {
        console.error("IP validation failed", e);
      }
    }
    return true;
  },
};

const rules = {
  name: {
    required: true,
    message: t("device.name_required"),
    trigger: "blur",
  },
  mac: macRule,
  hostname: {
    trigger: ["input", "blur"],
    validator(_: unknown, value: string) {
      if (!value) return true;
      const trimmed = value.trim();
      if (!trimmed) return new Error(t("device.hostname_invalid"));
      const ascii = hostnameToAscii(trimmed);
      if (!ascii) return new Error(t("device.hostname_invalid"));
      if (ascii.length > 253) return new Error(t("device.hostname_invalid"));
      const labels = ascii.split(".");
      for (const label of labels) {
        if (!label || label.length > 63)
          return new Error(t("device.hostname_invalid"));
        if (label.startsWith("-") || label.endsWith("-"))
          return new Error(t("device.hostname_invalid"));
      }
      return true;
    },
  },
  ipv4: ipRule,
  ipv6: {
    trigger: ["input", "blur"],
    validator(_: unknown, value: string) {
      if (!value) return true;
      if (!isIpv6HostSuffix(value)) return new Error(t("device.ipv6_invalid"));
      if (ipv6_iid_has_wan_marker(value) && !isOriginalIpv6(value))
        return new Error(t("device.ipv6_wan_iid_reserved"));
      return true;
    },
  },
};

async function saveRule() {
  if (!canSave.value || commit_spin.value) return;
  if (optionEditorRef.value?.hasDuplicate) {
    message.error(t("dhcp_v4.duplicate_option_check"));
    return;
  }
  if (optionEditorRef.value?.hasInvalid) {
    message.error(t("dhcp_v4.invalid_option_check"));
    return;
  }
  const token = enterToken.value;
  commit_spin.value = true;
  try {
    try {
      await formRef.value.validate();
    } catch {
      // Naive UI displays validation errors on the corresponding fields.
      return;
    }
    if (!show.value || token !== enterToken.value || !canSave.value) return;

    if (props.rule_id) {
      await update_enrolled_device(props.rule_id, rule.value);
    } else {
      await create_enrolled_device(rule.value);
    }
    message.success(t("device.save_success"));
    show.value = false;
    await enrolledDeviceStore.UPDATE_INFO(true);
    emit("refresh");
  } catch (e) {
    console.error(e);
    message.error(
      (e as { response?: { data?: string }; message?: string })?.response
        ?.data ||
        (e as { message?: string })?.message ||
        t("device.save_failed"),
    );
  } finally {
    if (token === enterToken.value) commit_spin.value = false;
  }
}
</script>

<template>
  <n-modal
    :auto-focus="false"
    :mask-closable="!commit_spin"
    :close-on-esc="!commit_spin"
    :closable="!commit_spin"
    v-model:show="show"
    style="width: 600px"
    preset="card"
    :title="props.rule_id ? t('device.edit_title') : t('device.add_title')"
    @after-enter="enter"
    @after-leave="exit"
  >
    <n-form
      v-if="rule"
      :rules="rules"
      ref="formRef"
      :model="rule"
      :disabled="commit_spin"
      :inert="commit_spin"
      label-placement="left"
      label-width="100"
    >
      <n-grid :cols="2" x-gap="12">
        <n-form-item-gi :span="2" :label="t('device.name')" path="name">
          <n-flex vertical :size="8" style="width: 100%">
            <n-flex :wrap="false" :size="8">
              <DeviceIconPicker v-model="rule.icon" />
              <n-input
                v-model:value="rule.name"
                :placeholder="t('device.name_placeholder')"
              />
            </n-flex>
            <n-checkbox v-model:checked="rule.show_in_topology">
              {{ t("device.show_in_topology") }}
            </n-checkbox>
          </n-flex>
        </n-form-item-gi>

        <n-form-item-gi :span="2" :label="t('device.hostname')" path="hostname">
          <n-input
            v-model:value="rule.hostname"
            :placeholder="t('device.hostname_placeholder')"
          />
        </n-form-item-gi>

        <n-form-item-gi :span="2" :label="t('device.mac')" path="mac">
          <n-input
            v-model:value="rule.mac"
            :placeholder="t('device.mac_placeholder')"
          />
        </n-form-item-gi>

        <n-form-item-gi
          :span="2"
          :label="t('device.iface')"
          path="lan_network_id"
          :feedback="rule.lan_network_id ? undefined : t('device.unbound_hint')"
        >
          <n-select
            v-model:value="rule.lan_network_id"
            :options="networks.options"
            :placeholder="t('device.iface_placeholder')"
            clearable
          />
        </n-form-item-gi>

        <n-form-item-gi
          :span="2"
          :label="t('device.fake_name')"
          path="fake_name"
        >
          <n-input
            v-model:value="rule.fake_name"
            :placeholder="t('device.fake_name_placeholder')"
          />
        </n-form-item-gi>

        <n-form-item-gi
          :span="2"
          :label="t('device.ipv4')"
          path="ipv4"
          :validation-status="ipv4RangeStatus"
          :feedback="ipv4RangeFeedback"
        >
          <n-input
            v-model:value="rule.ipv4"
            :placeholder="t('device.ipv4_placeholder')"
          />
        </n-form-item-gi>

        <n-form-item-gi :span="2" :label="t('device.ipv6')" path="ipv6">
          <n-space align="center" :wrap="false" :size="4">
            <n-input
              v-model:value="rule.ipv6"
              :placeholder="t('device.ipv6_placeholder')"
              style="flex: 1"
            />
            <n-button size="small" secondary @click="generateRandomIpv6Suffix">
              {{ t("device.ipv6_random") }}
            </n-button>
          </n-space>
        </n-form-item-gi>

        <n-form-item-gi :span="2" :label="t('device.tag')" path="tag_ids">
          <DeviceTagPicker
            ref="tagPicker"
            v-model:ids="rule.tag_ids"
            :disabled="commit_spin"
          />
        </n-form-item-gi>

        <n-form-item-gi :span="2" :label="t('device.remark')" path="remark">
          <n-input
            v-model:value="rule.remark"
            type="textarea"
            :placeholder="t('device.remark_placeholder')"
          />
        </n-form-item-gi>

        <n-form-item-gi :span="2" :show-label="false">
          <n-collapse>
            <n-collapse-item
              :title="t('device.advanced_settings')"
              name="advanced-settings"
            >
              <n-form-item :label="t('device.dhcp_custom_options')">
                <CustomDhcpOptionEditor
                  ref="optionEditorRef"
                  v-model="rule.dhcp_custom_options!"
                />
              </n-form-item>

              <n-form-item :label="t('device.dhcp_filter_options')">
                <DHCPFilterOptionsEditor v-model="rule.dhcp_filter_options!" />
              </n-form-item>
            </n-collapse-item>
          </n-collapse>
        </n-form-item-gi>
      </n-grid>
    </n-form>

    <template #footer>
      <n-flex justify="end">
        <n-space>
          <n-button :disabled="commit_spin" @click="show = false">{{
            t("device.cancel")
          }}</n-button>
          <n-button
            type="primary"
            :loading="commit_spin"
            @click="saveRule"
            :disabled="commit_spin || !canSave"
          >
            {{ t("device.save") }}
          </n-button>
        </n-space>
      </n-flex>
    </template>
  </n-modal>
</template>
