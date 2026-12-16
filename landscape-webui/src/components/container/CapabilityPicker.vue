<script setup lang="ts">
import {
  ALL_CAPABILITIES,
  CAPABILITY_GROUPS,
  DEFAULT_CAPABILITIES,
  HIGH_RISK_CAPABILITIES,
  normalizeCapability,
} from "@/lib/container/capabilities";
import { computed } from "vue";
import { useI18n } from "vue-i18n";

const props = defineProps<{
  /** `add`: list every capability; `drop`: list ALL + the root default set. */
  mode: "add" | "drop";
}>();

/** Selected capabilities for this list. */
const value = defineModel<string[]>("value", { required: true });
/** The opposite list; a capability is removed from it when selected here. */
const other = defineModel<string[]>("other", { required: true });

const { t, te } = useI18n();

const selected = computed(
  () => new Set(value.value.map((c) => normalizeCapability(c))),
);
const defaultSet = new Set(DEFAULT_CAPABILITIES);
const knownSet = new Set([...ALL_CAPABILITIES, "ALL"]);

const groups = computed(() => {
  if (props.mode === "add") {
    return CAPABILITY_GROUPS.map((g) => ({
      key: g.key,
      title: t(`container.cap.group.${g.key}`),
      caps: g.caps,
    }));
  }
  return [
    {
      key: "default",
      title: t("container.cap.group.default"),
      caps: ["ALL", ...DEFAULT_CAPABILITIES],
    },
  ];
});

/** Values that are not in the known list (kept so they are not lost). */
const unknownSelected = computed(() =>
  value.value.filter((c) => !knownSet.has(normalizeCapability(c))),
);

const dropAll = computed(() => selected.value.has("ALL"));

function toggle(cap: string) {
  if (selected.value.has(cap)) {
    value.value = value.value.filter((c) => normalizeCapability(c) !== cap);
    return;
  }
  value.value = [...value.value, cap];
  if (cap !== "ALL") {
    other.value = other.value.filter((c) => normalizeCapability(c) !== cap);
  }
}

function removeRaw(raw: string) {
  value.value = value.value.filter((c) => c !== raw);
}

function tagType(cap: string) {
  if (!selected.value.has(cap)) return "default";
  if (props.mode === "drop") return "error";
  return HIGH_RISK_CAPABILITIES.has(cap) ? "warning" : "success";
}

function isDimmed(cap: string) {
  // When ALL is dropped, individual drops are redundant.
  return props.mode === "drop" && dropAll.value && cap !== "ALL";
}

function describe(cap: string) {
  const key = `container.cap.desc.${cap}`;
  return te(key) ? t(key) : cap;
}
</script>

<template>
  <div class="cap-picker">
    <div v-for="group in groups" :key="group.key" class="cap-group">
      <div class="cap-group-title">{{ group.title }}</div>
      <div class="cap-tags">
        <n-tooltip
          v-for="cap in group.caps"
          :key="cap"
          :delay="300"
          placement="top"
          style="max-width: 320px"
        >
          <template #trigger>
            <n-tag
              size="small"
              :type="tagType(cap)"
              :bordered="!selected.has(cap)"
              :strong="selected.has(cap)"
              class="cap-tag"
              :class="{
                'cap-tag--off': !selected.has(cap),
                'cap-tag--dim': isDimmed(cap),
              }"
              @click="toggle(cap)"
            >
              <span
                v-if="mode === 'add' && defaultSet.has(cap)"
                class="cap-default-dot"
              />
              {{ cap }}
            </n-tag>
          </template>
          <div class="cap-tip-title">
            {{ cap === "ALL" ? "ALL" : `CAP_${cap}` }}
          </div>
          <div>{{ describe(cap) }}</div>
          <div
            v-if="mode === 'add' && defaultSet.has(cap)"
            class="cap-tip-note"
          >
            {{ t("container.cap.tip_default") }}
          </div>
          <div v-if="HIGH_RISK_CAPABILITIES.has(cap)" class="cap-tip-warn">
            {{ t("container.cap.tip_high_risk") }}
          </div>
        </n-tooltip>
      </div>
    </div>

    <div v-if="unknownSelected.length" class="cap-group">
      <div class="cap-group-title">{{ t("container.cap.group.other") }}</div>
      <div class="cap-tags">
        <n-tag
          v-for="raw in unknownSelected"
          :key="raw"
          size="small"
          closable
          type="error"
          @close="removeRaw(raw)"
        >
          {{ raw }}
        </n-tag>
      </div>
    </div>
  </div>
</template>

<style scoped>
.cap-picker {
  display: flex;
  flex-direction: column;
  gap: 8px;
  width: 100%;
}

.cap-group {
  display: grid;
  grid-template-columns: 72px minmax(0, 1fr);
  gap: 8px;
  align-items: start;
}

.cap-group-title {
  padding-top: 3px;
  font-size: 12px;
  opacity: 0.6;
}

.cap-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.cap-tag {
  cursor: pointer;
  user-select: none;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11px;
  transition: opacity 0.15s;
}

.cap-tag--off {
  opacity: 0.5;
}

.cap-tag--off:hover {
  opacity: 1;
}

.cap-tag--dim {
  opacity: 0.3;
}

.cap-default-dot {
  display: inline-block;
  width: 5px;
  height: 5px;
  margin-right: 4px;
  border-radius: 50%;
  background: currentColor;
  vertical-align: middle;
  opacity: 0.7;
}

.cap-tip-title {
  margin-bottom: 2px;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-weight: 600;
}

.cap-tip-note {
  margin-top: 4px;
  opacity: 0.75;
}

.cap-tip-warn {
  margin-top: 4px;
  color: #f0a020;
}
</style>
