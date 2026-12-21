<script setup lang="ts">
import { useLanNetworkStore } from "@/stores/network/lan_network";
import { computed, ref, watch } from "vue";
import { useThemeVars } from "naive-ui";
import DeviceIcon from "./DeviceIcon.vue";
import type { EnrolledDevice } from "@landscape-router/types/api/schemas";
import {
  delete_enrolled_device,
  validate_enrolled_device_ip,
} from "@/api/network/enrolled_device";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import { useI18n } from "vue-i18n";
import {
  SettingsIcon,
  TopologyIcon,
  TrashIcon,
  WarningIcon,
  EyeOffIcon,
} from "@/icons";
import EnrolledDeviceEditModal from "./EnrolledDeviceEditModal.vue";
import { useEnrolledDeviceStore } from "@/stores/network/enrolled_device";

const enrolledDeviceStore = useEnrolledDeviceStore();

const theme = useThemeVars();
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

const tags = computed(() =>
  props.rule.tag_ids
    .map((id) => enrolledDeviceStore.tagsById.get(id))
    .filter((tag) => !!tag),
);
const visibleCount = 4;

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
    await enrolledDeviceStore.UPDATE_INFO(true);
  }
}
</script>

<template>
  <n-card
    class="binding-card"
    size="small"
    hoverable
    content-style="min-width: 0; padding: 12px 16px"
  >
    <div class="binding-header">
      <DeviceIcon
        class="binding-icon"
        :icon="rule.icon"
        :size="22"
        :title="
          rule.icon?.t === 'uploaded'
            ? t('device.uploaded_icon')
            : t(`device.icons.${rule.icon?.name ?? 'generic'}`)
        "
      />
      <div class="identity">
        <div class="name">
          <n-ellipsis>{{ displayName }}</n-ellipsis>
          <n-icon
            v-if="rule.show_in_topology"
            :component="TopologyIcon"
            :size="16"
            role="img"
            :aria-label="t('device.show_in_topology')"
            :title="t('device.show_in_topology')"
            :color="theme.primaryColor"
          />
          <n-icon
            v-if="frontEndStore.presentation_mode && rule.fake_name"
            :component="EyeOffIcon"
            :size="16"
            :title="t('common.private_mode')"
          />
        </div>
        <code :title="t('device.mac')">{{
          frontEndStore.MASK_INFO(rule.mac)
        }}</code>
      </div>
      <div v-if="show_action" class="actions">
        <n-button
          size="small"
          quaternary
          circle
          type="info"
          :aria-label="t('device.edit_title')"
          @click="show_edit_modal = true"
        >
          <template #icon><SettingsIcon /></template>
        </n-button>
        <n-popconfirm @positive-click="del()">
          <template #trigger>
            <n-button
              size="small"
              quaternary
              circle
              type="error"
              :aria-label="t('device.delete_title')"
            >
              <template #icon><TrashIcon /></template>
            </n-button>
          </template>
          {{ t("device.delete_confirm") }}
        </n-popconfirm>
      </div>
    </div>
    <dl class="details">
      <dt>{{ t("device.iface") }}</dt>
      <dd>
        <n-ellipsis v-if="rule.lan_network_id">{{
          networks.label(rule.lan_network_id) ?? rule.lan_network_id
        }}</n-ellipsis>
        <n-ellipsis v-else class="missing">{{
          t("device.missing_lan")
        }}</n-ellipsis>
      </dd>
      <dt>{{ t("device.ipv4") }}</dt>
      <dd>
        <n-tooltip v-if="isValid === false">
          <template #trigger
            ><n-icon
              :component="WarningIcon"
              :color="theme.errorColor"
              :title="t('device.invalid_status')"
          /></template>
          {{
            t("device.ipv4_out_of_range", {
              iface: networks.label(rule.lan_network_id),
            })
          }}
        </n-tooltip>
        <n-ellipsis>{{
          rule.ipv4 ? frontEndStore.MASK_INFO(rule.ipv4) : "—"
        }}</n-ellipsis>
      </dd>
      <dt>{{ t("device.ipv6") }}</dt>
      <dd>
        <n-ellipsis>{{
          rule.ipv6 ? frontEndStore.MASK_INFO(rule.ipv6) : "—"
        }}</n-ellipsis>
      </dd>
      <dt>{{ t("device.remark") }}</dt>
      <dd class="remark">
        <n-ellipsis>{{ rule.remark || "—" }}</n-ellipsis>
      </dd>
    </dl>
    <div
      v-if="tags.length"
      class="tags"
      role="group"
      :aria-label="t('device.tag')"
    >
      <span
        v-for="tag in tags.slice(0, visibleCount)"
        :key="tag.id"
        class="device-tag"
        :style="{ '--tag-color': tag.color }"
      >
        <n-ellipsis>{{ tag.name }}</n-ellipsis>
      </span>
      <n-popover v-if="tags.length > visibleCount" trigger="click">
        <template #trigger>
          <button class="more-tags" type="button">
            +{{ tags.length - visibleCount }}
          </button>
        </template>
        <div class="extra-tags">
          <span
            v-for="tag in tags.slice(visibleCount)"
            :key="tag.id"
            class="device-tag"
            :style="{ '--tag-color': tag.color }"
            >{{ tag.name }}</span
          >
        </div>
      </n-popover>
    </div>
  </n-card>
  <EnrolledDeviceEditModal
    :rule_id="rule.id ?? null"
    v-model:show="show_edit_modal"
  />
</template>

<style scoped>
.binding-card {
  height: 184px;
  box-sizing: border-box;
}
.binding-header,
.name,
.actions,
dd {
  display: flex;
  align-items: center;
  min-width: 0;
  gap: 6px;
}
.binding-header {
  gap: 10px;
  height: 40px;
}
.binding-icon {
  display: grid;
  place-items: center;
  width: 38px;
  height: 38px;
  flex: none;
  color: v-bind("theme.primaryColor");
  background: color-mix(in srgb, currentColor 10%, transparent);
  border-radius: 8px;
}
.identity {
  flex: 1;
  min-width: 0;
}
.name {
  font-size: 15px;
  line-height: 22px;
  font-weight: 600;
  color: v-bind("theme.textColor1");
}
.name .n-icon,
.actions,
dd .n-icon {
  flex-shrink: 0;
}
.actions {
  gap: 2px;
}
code,
dt {
  color: v-bind("theme.textColor2");
  font-size: 12px;
}
code {
  display: block;
  font-family: var(--font-mono);
  line-height: 18px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.details {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr);
  grid-auto-rows: 22px;
  align-items: center;
  column-gap: 12px;
  font-size: 13px;
  margin: 6px 0 4px;
}
dd {
  margin: 0;
}
dd :deep(.missing) {
  color: v-bind("theme.warningColor");
}
.tags,
.extra-tags,
.device-tag {
  display: flex;
  align-items: center;
  gap: 5px;
  min-width: 0;
}
.tags,
.extra-tags {
  font-size: 12px;
  gap: 6px;
}
.tags {
  height: 20px;
}
.extra-tags {
  flex-wrap: wrap;
  max-width: min(320px, 70vw);
  max-height: 40vh;
  overflow: auto;
  overflow-wrap: anywhere;
}
.device-tag {
  padding: 0 6px;
  line-height: 20px;
  border-radius: 4px;
  background: color-mix(in srgb, var(--tag-color) 12%, transparent);
  color: v-bind("theme.textColor1");
}
.device-tag::before {
  content: "";
  flex: none;
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--tag-color);
}
.more-tags {
  flex: none;
  border: 0;
  border-radius: 4px;
  padding: 0 6px;
  font: inherit;
  line-height: 20px;
  color: v-bind("theme.textColor2");
  background: v-bind("theme.actionColor");
  cursor: pointer;
}
.more-tags:hover,
.more-tags:focus-visible {
  color: v-bind("theme.primaryColor");
}
.binding-card :deep(.n-ellipsis) {
  min-width: 0;
  max-width: 100%;
}
</style>
