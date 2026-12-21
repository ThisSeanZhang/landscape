<script setup lang="ts">
import type { EnrolledDeviceIcon } from "@landscape-router/types/api/schemas";
import { computed, ref, shallowRef, watch } from "vue";
import { useEventListener } from "@vueuse/core";
import { useI18n } from "vue-i18n";
import { ChevronDownIcon, EditIcon } from "@/icons";
import DeviceIcon from "./DeviceIcon.vue";
import DeviceIconCropper from "./DeviceIconCropper.vue";
import DeviceIconPainter from "./DeviceIconPainter.vue";
import { loadIconImage } from "./iconUpload";
import { presetIcon, deviceIconOptions } from "./deviceIcons";

const { t } = useI18n();
const icon = defineModel<EnrolledDeviceIcon>();
const open = ref(false);
const tab = ref<EnrolledDeviceIcon["t"]>("preset");
const preset = computed(() =>
  icon.value?.t === "uploaded" ? undefined : (icon.value?.name ?? "generic"),
);
const input = ref<HTMLInputElement>();
const base64 = ref("");
const image = shallowRef<HTMLImageElement>();
const painting = ref(false);
const busy = ref(false);
const failed = ref(false);
let request = 0;

watch(open, (visible) => {
  if (visible) tab.value = icon.value?.t ?? "preset";
  request++;
  base64.value = "";
  failed.value = busy.value = false;
});

function select(next: EnrolledDeviceIcon) {
  image.value = undefined;
  painting.value = false;
  icon.value = next;
  open.value = false;
}

function startPainting() {
  open.value = false;
  painting.value = true;
}

async function upload(source: File | string) {
  const token = ++request;
  busy.value = true;
  failed.value = false;
  try {
    const loaded = await loadIconImage(source);
    if (token !== request || !open.value) return;
    open.value = false;
    image.value = loaded;
  } catch {
    if (token === request) failed.value = true;
  } finally {
    if (token === request) busy.value = false;
  }
}

useEventListener(
  () => (open.value && tab.value === "uploaded" ? document : null),
  "paste",
  (event: ClipboardEvent) => {
    const file = Array.from(event.clipboardData?.files ?? []).find((item) =>
      item.type.startsWith("image/"),
    );
    if (!file || busy.value) return;
    event.preventDefault();
    void upload(file);
  },
);

function chooseFile() {
  const file = input.value?.files?.[0];
  if (!file || !input.value) return;
  input.value.value = "";
  void upload(file);
}
</script>

<template>
  <n-popover
    v-model:show="open"
    trigger="click"
    placement="bottom"
    :show-arrow="false"
  >
    <template #trigger>
      <n-button
        :aria-label="t('device.choose_icon')"
        :aria-expanded="open"
        :title="t('device.choose_icon')"
        class="icon-trigger"
      >
        <DeviceIcon :icon="icon" :size="20" editing />
        <n-icon :component="ChevronDownIcon" :size="12" />
      </n-button>
    </template>
    <n-tabs class="icon-picker" type="segment" size="small" v-model:value="tab">
      <template #suffix>
        <n-button size="small" secondary type="primary" @click="startPainting">
          <template #icon><EditIcon /></template>
          {{ t("device.draw_icon") }}
        </n-button>
      </template>
      <n-tab-pane name="preset" :tab="t('device.preset_icons')">
        <div
          class="icon-grid"
          role="group"
          :aria-label="t('device.choose_icon')"
        >
          <n-button
            v-for="option in deviceIconOptions"
            :key="option"
            :aria-pressed="option === preset"
            :type="option === preset ? 'primary' : 'default'"
            :secondary="option === preset"
            :quaternary="option !== preset"
            @click="select({ t: 'preset', name: option })"
          >
            <span class="icon-option">
              <n-icon :component="presetIcon(option)" :size="21" />
              {{ t(`device.icons.${option}`) }}
            </span>
          </n-button>
        </div>
      </n-tab-pane>
      <n-tab-pane name="uploaded" :tab="t('device.upload_icon')">
        <n-flex vertical class="icon-upload">
          <DeviceIcon
            v-if="icon?.t === 'uploaded'"
            :icon="icon"
            :size="52"
            editing
            style="align-self: center"
          />
          <input
            ref="input"
            type="file"
            hidden
            accept="image/png,image/jpeg,image/webp,image/svg+xml"
            @change="chooseFile"
          />
          <n-button
            secondary
            type="primary"
            :loading="busy"
            @click="input?.click()"
            >{{ t("device.select_image") }}</n-button
          >
          <n-text depth="2"
            >{{ t("device.paste_image") }}<br />{{
              t("device.icon_formats")
            }}</n-text
          >
          <n-input
            v-model:value="base64"
            type="textarea"
            :rows="2"
            :placeholder="t('device.icon_base64')"
            :disabled="busy"
            @update:value="failed = false"
          />
          <n-text v-if="failed" type="error" role="alert">{{
            t("device.invalid_image")
          }}</n-text>
          <n-button
            :disabled="busy || !base64.trim()"
            @click="upload(base64)"
            >{{ t("device.apply_base64") }}</n-button
          >
        </n-flex>
      </n-tab-pane>
    </n-tabs>
  </n-popover>
  <DeviceIconPainter
    v-if="painting"
    @cancel="painting = false"
    @confirm="select({ t: 'uploaded', png_base64: $event })"
  />
  <DeviceIconCropper
    v-if="image"
    :image="image"
    @cancel="image = undefined"
    @confirm="select({ t: 'uploaded', png_base64: $event })"
  />
</template>

<style scoped>
.icon-trigger {
  padding-inline: 9px;
}
.icon-trigger :deep(.n-button__content) {
  gap: 5px;
}
.icon-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 3px;
}
.icon-picker {
  width: min(282px, calc(100vw - 48px));
}
@media (max-width: 620px) {
  .icon-picker {
    width: min(256px, calc(100vw - 48px));
  }
}
.icon-upload {
  font-size: 12px;
}
.icon-grid,
.icon-upload {
  max-height: min(50vh, 360px);
  overflow-y: auto;
}
.icon-grid .n-button {
  height: 54px;
  padding: 0;
}
.icon-option {
  display: grid;
  justify-items: center;
  gap: 5px;
  font-size: 12px;
}
</style>
