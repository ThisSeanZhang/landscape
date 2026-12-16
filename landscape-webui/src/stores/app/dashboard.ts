import { defineStore } from "pinia";
import { computed, ref, shallowRef } from "vue";
import {
  defaults,
  parseLayout,
  profileColumns,
  type Profile,
  type Widget,
} from "@/components/dashboard/layout";
import {
  getDashboardLayout,
  resetDashboardLayout,
  saveDashboardLayout,
} from "@landscape-router/types/api/dashboard/dashboard";

type Layout = Widget[] | null;
const silent = { silent: true };

export const useDashboardStore = defineStore("dashboard", () => {
  const profile = ref<Profile>("desktop");
  const columns = computed(() => profileColumns[profile.value]);
  const editing = ref(false);
  const status = ref<"idle" | "loading" | "ready" | "failed">("idle");
  const loading = computed(() => status.value === "loading");
  const loadFailed = computed(() => status.value === "failed");
  const saving = ref(false);
  const canEdit = computed(() => !editing.value && status.value === "ready");
  let generation = 0;
  let updatedAt = 0;

  // Immutable snapshots keep a drag, including all displaced items, in one undo step.
  const history = shallowRef<Layout[]>([null]);
  const cursor = ref(0);
  const layout = computed(() => history.value[cursor.value]);
  const items = computed(() => layout.value ?? defaults(columns.value));
  const dirty = computed(
    () => JSON.stringify(layout.value) !== JSON.stringify(history.value[0]),
  );
  const canRedo = computed(() => cursor.value + 1 < history.value.length);

  function replace(next: Layout) {
    history.value = [next];
    cursor.value = 0;
  }

  async function open(target: Profile) {
    if (editing.value) return;
    const request = ++generation;
    profile.value = target;
    status.value = "loading";
    updatedAt = 0;
    replace(null);
    try {
      const data = await getDashboardLayout(target, silent);
      if (request !== generation) return;
      if (!data || typeof data !== "object" || Array.isArray(data))
        throw new Error("Missing layout response");
      if (data.layout !== undefined) {
        const saved = parseLayout(data.layout, columns.value);
        if (!saved) throw new Error("Unsupported dashboard layout");
        replace(saved);
        updatedAt = data.layout.updated_at;
      }
      status.value = "ready";
    } catch {
      // Keep the dashboard readable, but never overwrite an unreadable layout.
      if (request === generation) status.value = "failed";
    }
  }
  function edit() {
    if (canEdit.value) editing.value = true;
  }
  function change(next: Layout) {
    if (
      !editing.value ||
      saving.value ||
      JSON.stringify(layout.value) === JSON.stringify(next)
    )
      return;
    history.value = [...history.value.slice(0, cursor.value + 1), next];
    cursor.value++;
  }
  function undo() {
    if (!saving.value && cursor.value) cursor.value--;
  }
  function redo() {
    if (!saving.value && canRedo.value) cursor.value++;
  }
  function cancel() {
    if (saving.value) return;
    replace(history.value[0]);
    editing.value = false;
  }
  async function save() {
    if (!editing.value || saving.value) return;
    const request = generation;
    const next = layout.value;
    saving.value = true;
    try {
      if (dirty.value && next !== null) {
        const result = await saveDashboardLayout(
          profile.value,
          { version: 1, widgets: next, updated_at: updatedAt },
          silent,
        );
        if (request !== generation) return;
        updatedAt = result.updated_at;
      } else if (dirty.value && updatedAt) {
        await resetDashboardLayout(
          profile.value,
          { updated_at: updatedAt },
          silent,
        );
        if (request !== generation) return;
        updatedAt = 0;
      }
      replace(next);
      editing.value = false;
    } finally {
      if (request === generation) saving.value = false;
    }
  }
  function close() {
    generation++;
    status.value = "idle";
    saving.value = editing.value = false;
    updatedAt = 0;
    replace(null);
  }
  return {
    profile,
    columns,
    editing,
    loading,
    loadFailed,
    saving,
    canEdit,
    cursor,
    layout,
    items,
    dirty,
    canRedo,
    open,
    edit,
    change,
    undo,
    redo,
    cancel,
    save,
    close,
  };
});
