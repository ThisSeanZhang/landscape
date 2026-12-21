import { useMessage } from "naive-ui";
import {
  computed,
  nextTick,
  ref,
  shallowRef,
  useId,
  watch,
  type Ref,
} from "vue";
import { useI18n } from "vue-i18n";
import { useRoute, useRouter } from "vue-router";

type FocusId = string | number | null | undefined;

// URL parameters are inputs. In-page selection overrides them locally until
// navigation supplies a different target. An empty override dismisses the panel.
export function useRouteFocus(keys: string[]) {
  const route = useRoute();
  const router = useRouter();
  const name = route.name;
  const message = useMessage();
  const { t } = useI18n();
  const local = shallowRef<Record<string, string>>();
  watch(
    keys.map((key) => () => route.query[key]),
    () => {
      local.value = undefined;
    },
  );
  const linked = computed(() => local.value === undefined);
  const params = computed(() => local.value ?? route.query);
  const key = computed(() =>
    keys.find((key) => {
      const value = params.value[key];
      return typeof value === "string" && value.length > 0;
    }),
  );
  const id = computed(() => {
    const value = key.value && params.value[key.value];
    return typeof value === "string" ? value : undefined;
  });

  function set(values: Record<string, string>) {
    local.value = values;
  }
  function clear() {
    set({});
  }
  function missing() {
    if (route.name !== name) return;
    if (!linked.value) return clear();
    message.warning(t("common.focus_missing"));
    const query = { ...route.query };
    for (const key of keys) delete query[key];
    void router.replace({ path: route.path, query, hash: route.hash });
  }
  return { key, id, params, linked, set, clear, missing };
}

// Lists replace their initial empty array when the first request succeeds.
// Watch the matched ID, not the row object, so polling never steals scroll.
export function useListFocus<T>(
  rows: Readonly<Ref<readonly T[]>>,
  getId: (row: T) => FocusId,
  param = "id",
  options: {
    focus?: ReturnType<typeof useRouteFocus>;
    interactive?: boolean;
    reveal?: (id: string) => void;
    ready?: () => boolean;
  } = {},
) {
  const focus = options.focus ?? useRouteFocus([param]);
  const marker = useId();
  const loaded = ref(rows.value.length > 0);
  if (!options.ready && !loaded.value)
    watch(
      rows,
      () => {
        loaded.value = true;
      },
      { once: true },
    );
  const id = computed(() =>
    focus.key.value === param ? focus.id.value : undefined,
  );
  const selected = computed(() => {
    const target = id.value;
    if (!target) return;
    return rows.value.find((row) => {
      const value = getId(row);
      return value != null && String(value) === target;
    });
  });
  const visible = computed({
    get: () => !!selected.value,
    set: (open: boolean) => {
      if (!open) focus.clear();
    },
  });

  watch(
    [id, visible, options.ready ?? loaded, focus.linked],
    async ([target, found, ready, linked], _, onCleanup) => {
      if (!target || !ready) return;
      if (!found) return focus.missing();
      if (!linked) return;
      options.reveal?.(target);
      let cancelled = false;
      onCleanup(() => {
        cancelled = true;
      });
      await nextTick();
      if (!cancelled)
        document
          .querySelector(`[data-route-focus="${marker}"]`)
          ?.scrollIntoView({ block: "center", inline: "nearest" });
    },
    { immediate: true },
  );

  function select(row: T) {
    const value = getId(row);
    if (value != null) focus.set({ [param]: String(value) });
  }
  function props(row: T) {
    const value = getId(row);
    if (value == null) return {};
    const active = id.value === String(value);
    const attrs = { "data-route-focus": active ? marker : undefined };
    if (!options.interactive) return attrs;
    function toggle() {
      if (active) focus.clear();
      else select(row);
    }
    return {
      ...attrs,
      tabindex: 0,
      "data-route-item": "",
      onClick(event: MouseEvent) {
        if (event.defaultPrevented || window.getSelection()?.type === "Range")
          return;
        if (
          (event.target as Element).closest(
            "a,button,input,label,select,textarea,[role=button],[role=switch],[contenteditable]",
          )
        )
          return;
        toggle();
      },
      onKeydown(event: KeyboardEvent) {
        if (event.target === event.currentTarget && event.key === "Enter")
          toggle();
      },
    };
  }
  return { selected, visible, props, select, clear: focus.clear };
}

// Views opt in to individual UI actions. A URL may open a form, never submit it.
export function useRouteAction(action: string) {
  const focus = useRouteFocus(["action"]);
  return computed({
    get: () => focus.id.value === action,
    set: (open: boolean) => {
      if (open) focus.set({ action });
      else if (focus.id.value === action) focus.clear();
    },
  });
}
