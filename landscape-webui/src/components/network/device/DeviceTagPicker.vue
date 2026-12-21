<script setup lang="ts">
import { computed, ref } from "vue";
import type { SelectOption } from "naive-ui";
import { useI18n } from "vue-i18n";
import { useEnrolledDeviceStore } from "@/stores/network/enrolled_device";

const { t } = useI18n();
const store = useEnrolledDeviceStore();
const ids = defineModel<string[]>("ids", { required: true });
const names = defineModel<string[]>("names");
const search = ref("");

// UUIDs and pending names must remain distinct, even for UUID-shaped names.
const pending = "new:";
const selected = computed(() => [
  ...ids.value,
  ...(names.value ?? []).map((name) => pending + name),
]);
const options = computed(() => {
  const items = [
    ...store.tagOptions,
    ...(names.value ?? []).map((name) => ({
      value: pending + name,
      label: name,
    })),
  ];
  const name = search.value.trim();
  if (!name) return items;
  const key = name.toLowerCase();
  const exact = items.find((item) => item.label.toLowerCase() === key);
  if (!exact) {
    return [
      { value: pending + name, label: t("device.create_tag_named", { name }) },
      ...items,
    ];
  }
  if (selected.value.includes(exact.value)) {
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

function update(values: string[]) {
  if (values.length > selected.value.length) search.value = "";
  ids.value = values.filter((value) => !value.startsWith(pending));
  const added = values
    .filter((value) => value.startsWith(pending))
    .map((value) => value.slice(pending.length));
  names.value = added.length ? added : undefined;
}
</script>

<template>
  <n-select
    class="device-tag-picker"
    multiple
    filterable
    clearable
    :value="selected"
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
