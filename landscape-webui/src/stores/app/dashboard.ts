import { defineStore } from "pinia";
import { computed, ref, shallowRef } from "vue";
import {
  defaults,
  parseLayout,
  type Columns,
  type Widget,
} from "@/components/dashboard/layout";

type Layout = Widget[] | null;
const storageKey = (columns: Columns) => "landscape-dashboard-" + columns;

export const useDashboardStore = defineStore("dashboard", () => {
  const columns = ref<Columns>(12);
  const editing = ref(false);
  // Immutable snapshots keep a drag, including all displaced items, in one undo step.
  const history = shallowRef<Layout[]>([null]);
  const cursor = ref(0);
  const layout = computed(() => history.value[cursor.value]);
  const items = computed(() => layout.value ?? defaults(columns.value));
  const dirty = computed(
    () => JSON.stringify(layout.value) !== JSON.stringify(history.value[0]),
  );
  const canRedo = computed(() => cursor.value + 1 < history.value.length);

  function open(size: Columns) {
    if (editing.value) return;
    columns.value = size;
    let raw = null;
    try {
      raw = localStorage.getItem(storageKey(size));
    } catch {
      /* Browsing without storage still supports defaults. */
    }
    history.value = [parseLayout(raw, size)];
    cursor.value = 0;
  }
  function edit() {
    editing.value = true;
  }
  function change(next: Layout) {
    if (!editing.value || JSON.stringify(layout.value) === JSON.stringify(next))
      return;
    history.value = [...history.value.slice(0, cursor.value + 1), next];
    cursor.value++;
  }
  function undo() {
    if (cursor.value) cursor.value--;
  }
  function redo() {
    if (canRedo.value) cursor.value++;
  }
  function finish(save = false) {
    const next = save ? layout.value : history.value[0];
    if (save) {
      const key = storageKey(columns.value);
      if (next === null) localStorage.removeItem(key);
      else
        localStorage.setItem(
          key,
          JSON.stringify({ version: 1, widgets: next }),
        );
    }
    cursor.value = 0;
    history.value = [next];
    editing.value = false;
  }
  return {
    columns,
    editing,
    history,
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
    finish,
  };
});
