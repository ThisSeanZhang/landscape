<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useMessage } from "naive-ui";
import { EditIcon, TrashIcon } from "@/icons";
import { useEnrolledDeviceStore } from "@/stores/network/enrolled_device";
import type { DeviceTag } from "@landscape-router/types/api/schemas";
import {
  createDeviceTag,
  updateDeviceTag,
  deleteDeviceTag,
} from "@landscape-router/types/api/enrolled-devices/enrolled-devices";

const show = defineModel<boolean>("show", { required: true });
const { t } = useI18n();
const message = useMessage();
const store = useEnrolledDeviceStore();
const editing = ref<DeviceTag>();
const name = ref("");
const color = ref("#2080f0");
const busy = ref(false);
const duplicate = computed(() =>
  store.tags.some(
    (tag) =>
      tag.id !== editing.value?.id &&
      tag.name.toLowerCase() === name.value.trim().toLowerCase(),
  ),
);
const counts = computed(() => {
  const result = new Map<string, number>();
  for (const device of store.bindings) {
    for (const id of device.tag_ids) result.set(id, (result.get(id) ?? 0) + 1);
  }
  return result;
});

function edit(tag?: DeviceTag) {
  editing.value = tag;
  name.value = tag?.name ?? "";
  color.value = tag?.color ?? "#2080f0";
}

async function save() {
  if (busy.value || !name.value.trim() || duplicate.value) return;
  busy.value = true;
  try {
    const input = { name: name.value.trim(), color: color.value };
    const tag = editing.value;
    const saved = tag
      ? await updateDeviceTag(tag.id, { ...tag, ...input })
      : await createDeviceTag(input);
    store.tags = [
      ...store.tags.filter((item) => item.id !== saved.id),
      saved,
    ].sort((a, b) => a.name.localeCompare(b.name));
    edit();
  } catch (error) {
    message.error(
      error instanceof Error ? error.message : t("device.save_failed"),
    );
  } finally {
    busy.value = false;
  }
}

async function remove(tag: DeviceTag) {
  if (busy.value) return;
  busy.value = true;
  try {
    await deleteDeviceTag(tag.id);
    store.tags = store.tags.filter((item) => item.id !== tag.id);
    if (editing.value?.id === tag.id) edit();
    await store.UPDATE_INFO(true);
  } catch (error) {
    message.error(
      error instanceof Error ? error.message : t("device.delete_tag_failed"),
    );
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <n-modal
    v-model:show="show"
    preset="card"
    class="tag-manager"
    style="width: min(520px, calc(100vw - 24px))"
    :title="t('device.manage_tags')"
    @after-leave="edit()"
  >
    <form :class="{ editing: !!editing }" @submit.prevent="save">
      <input
        v-model="color"
        type="color"
        :aria-label="t('device.tag_color')"
        :title="t('device.tag_color')"
      />
      <n-input
        :input-props="{ 'aria-label': t('device.tag_name') }"
        v-model:value="name"
        :placeholder="t('device.tag_name')"
        :status="duplicate ? 'error' : undefined"
        clearable
      />
      <n-button
        type="primary"
        attr-type="submit"
        :disabled="duplicate || !name.trim() || busy"
      >
        {{ t(editing ? "device.save" : "device.create_tag") }}
      </n-button>
      <n-button v-if="editing" :disabled="busy" @click="edit()">{{
        t("common.cancel")
      }}</n-button>
    </form>
    <n-text v-if="duplicate" type="error" role="alert">{{
      t("device.tag_exists")
    }}</n-text>
    <n-divider style="margin: 16px 0 8px" />
    <n-scrollbar v-if="store.tags.length" style="max-height: 50vh">
      <div v-for="tag in store.tags" :key="tag.id" class="tag-row">
        <span class="swatch" :style="{ backgroundColor: tag.color }" />
        <span class="tag-name"
          ><n-ellipsis>{{ tag.name }}</n-ellipsis></span
        >
        <n-text depth="2">{{
          t("device.tag_devices", counts.get(tag.id) ?? 0)
        }}</n-text>
        <n-button
          quaternary
          circle
          :disabled="busy"
          :aria-label="t('common.edit')"
          @click="edit(tag)"
        >
          <template #icon><EditIcon /></template>
        </n-button>
        <n-popconfirm
          :positive-text="t('common.delete')"
          @positive-click="remove(tag)"
        >
          <template #trigger>
            <n-button
              quaternary
              circle
              type="error"
              :disabled="busy"
              :aria-label="t('common.delete')"
            >
              <template #icon><TrashIcon /></template>
            </n-button>
          </template>
          <div style="max-width: min(300px, 65vw); overflow-wrap: anywhere">
            {{
              t("device.delete_tag_confirm", {
                name: tag.name,
                count: counts.get(tag.id) ?? 0,
              })
            }}
          </div>
        </n-popconfirm>
      </div>
    </n-scrollbar>
    <n-empty
      v-else
      :description="t('device.no_tags')"
      style="padding-block: 24px"
    />
  </n-modal>
</template>

<style scoped>
form,
.tag-row {
  display: flex;
  align-items: center;
  gap: 8px;
}
form {
  flex-wrap: wrap;
  justify-content: flex-end;
}
@media (max-width: 420px) {
  form.editing .n-input {
    flex-basis: calc(100% - 42px);
  }
}
form .n-input {
  flex: 1 1 110px;
}
input[type="color"] {
  width: 34px;
  height: 34px;
  padding: 0;
  background: none;
  border: none;
  cursor: pointer;
}
input::-webkit-color-swatch {
  border: none;
  border-radius: 4px;
}
.tag-row {
  min-height: 44px;
  gap: 6px;
}
.swatch {
  flex: none;
  width: 12px;
  height: 12px;
  border-radius: 50%;
  margin-inline: 6px;
}
.tag-name {
  min-width: 0;
  flex: 1;
}
.tag-name :deep(.n-ellipsis) {
  max-width: 100%;
}
</style>
