<script setup lang="ts">
import { computed, ref } from "vue";
import { useMessage, type SelectOption } from "naive-ui";
import { useI18n } from "vue-i18n";
import { useEnrolledDeviceStore } from "@/stores/network/enrolled_device";

const { t } = useI18n();
const store = useEnrolledDeviceStore();
const props = defineProps<{ disabled?: boolean }>();
const ids = defineModel<string[]>("ids", { required: true });
const message = useMessage();
const search = ref("");
const creating = ref(false);
defineExpose({ creating });

// A transient option is never part of the device model.
const createPrefix = "new:";
const options = computed(() => {
  const items = store.tagOptions;
  const name = search.value.trim();
  if (!name) return items;
  const key = name.toLowerCase();
  const exact = items.find((item) => item.label.toLowerCase() === key);
  if (!exact) {
    return [
      {
        value: createPrefix + name,
        label: t("device.create_tag_named", { name }),
      },
      ...items,
    ];
  }
  if (ids.value.includes(exact.value)) {
    return [
      { value: "duplicate", label: t("device.tag_selected"), disabled: true },
      ...items,
    ];
  }
  return [exact, ...items.filter((item) => item !== exact)];
});

function matches(pattern: string, option: SelectOption) {
  if (options.value[0]?.value === "duplicate")
    return option.value === "duplicate";
  return String(option.label)
    .toLowerCase()
    .includes(pattern.trim().toLowerCase());
}

async function update(values: string[]) {
  if (props.disabled || creating.value) return;
  if (values.length > ids.value.length) search.value = "";
  const create = values.find((value) => value.startsWith(createPrefix));
  if (!create) {
    ids.value = values;
    return;
  }

  const original = ids.value;
  creating.value = true;
  try {
    const tag = await store.createTag(create.slice(createPrefix.length));
    if (ids.value === original && !original.includes(tag.id)) {
      ids.value = [...original, tag.id];
    }
  } catch (error) {
    // Another editor may have created the same name in the meantime.
    if (
      (error as { error_id?: string })?.error_id ===
      "enrolled_device.tag_name_conflict"
    ) {
      await store
        .loadTags()
        .catch(() => message.error(t("device.tags_load_failed")));
    } else if (error instanceof Error) {
      message.error(error.message);
    }
  } finally {
    creating.value = false;
  }
}
</script>

<template>
  <n-select
    class="device-tag-picker"
    multiple
    filterable
    clearable
    :value="ids"
    :loading="creating"
    :disabled="props.disabled || creating"
    :options="options"
    :placeholder="t('device.pick_tags')"
    :filter="matches"
    @search="search = $event"
    @update:show="
      (open: boolean) => {
        if (!open) search = '';
      }
    "
    @update:value="update"
  />
</template>
