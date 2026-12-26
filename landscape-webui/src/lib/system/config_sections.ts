import { computed, markRaw, reactive, ref, type ComputedRef } from "vue";

export type ConfigSectionId =
  | "ui"
  | "dns_cache"
  | "doh"
  | "time"
  | "lan_hostname"
  | "connect_metric"
  | "dns_metric";

export type ConfigSectionLoadStatus = "idle" | "loading" | "loaded" | "error";

export interface ConfigLoadTask {
  id: string;
  run: () => Promise<unknown>;
}

export interface ConfigSectionDefinition<TId extends string = ConfigSectionId> {
  id: TId;
  titleKey: string;
  tasks: readonly ConfigLoadTask[];
}

export interface ConfigSectionRuntimeState {
  status: ConfigSectionLoadStatus;
  retrying: boolean;
  error: unknown | null;
  failedTaskIds: string[];
}

export interface ConfigSectionsController<
  TId extends string = ConfigSectionId,
> {
  sections: readonly ConfigSectionDefinition<TId>[];
  states: Record<TId, ConfigSectionRuntimeState>;
  loading: ComputedRef<boolean>;
  failedSectionIds: ComputedRef<TId[]>;
  hasErrors: ComputedRef<boolean>;
  allLoaded: ComputedRef<boolean>;
  loadAll: () => Promise<TId[]>;
  retrySection: (id: TId) => Promise<boolean>;
}

export interface ConfigSectionsControllerOptions {
  nonFatalTasks?: readonly (() => Promise<unknown>)[];
}

export const CONFIG_SECTION_TITLE_KEYS: Record<ConfigSectionId, string> = {
  ui: "config.ui_title",
  dns_cache: "config.dns_title",
  doh: "config.doh_title",
  time: "config.time_title",
  lan_hostname: "config.lan_hostname_title",
  connect_metric: "config.connect_metric_title",
  dns_metric: "config.dns_metric_title",
};

function invokeTask(fn: () => Promise<unknown>): Promise<unknown> {
  try {
    return Promise.resolve(fn());
  } catch (err) {
    return Promise.reject(err);
  }
}

function toRawError(error: unknown): unknown {
  return error !== null && typeof error === "object" ? markRaw(error) : error;
}

export function createConfigSectionsController<
  TId extends string = ConfigSectionId,
>(
  sections: readonly ConfigSectionDefinition<TId>[],
  options: ConfigSectionsControllerOptions = {},
): ConfigSectionsController<TId> {
  const sectionMap = new Map<TId, ConfigSectionDefinition<TId>>();
  const initialStates = {} as Record<TId, ConfigSectionRuntimeState>;

  for (const section of sections) {
    sectionMap.set(section.id, section);
    initialStates[section.id] = {
      status: "idle",
      retrying: false,
      error: null,
      failedTaskIds: [],
    };
  }

  const states = reactive(initialStates) as Record<
    TId,
    ConfigSectionRuntimeState
  >;
  const loadingAllCount = ref(0);
  const inFlight = new Map<TId, Promise<boolean>>();

  const loading = computed(
    () =>
      loadingAllCount.value > 0 ||
      sections.some((section) => states[section.id].status === "loading"),
  );

  const failedSectionIds = computed(() =>
    sections
      .filter((section) => states[section.id].status === "error")
      .map((section) => section.id),
  );

  const hasErrors = computed(() => failedSectionIds.value.length > 0);

  const allLoaded = computed(
    () =>
      sections.length > 0 &&
      sections.every((section) => states[section.id].status === "loaded"),
  );

  async function runSectionTasks(
    section: ConfigSectionDefinition<TId>,
    mode: "initial" | "retry",
  ): Promise<boolean> {
    const existing = inFlight.get(section.id);
    if (existing) {
      return existing;
    }

    const state = states[section.id];
    const targetTasks =
      mode === "retry" && state.failedTaskIds.length > 0
        ? section.tasks.filter((task) => state.failedTaskIds.includes(task.id))
        : section.tasks;

    const tasksToRun = targetTasks.length > 0 ? targetTasks : section.tasks;

    if (mode === "initial") {
      state.status = "loading";
      state.error = null;
      state.failedTaskIds = [];
    } else {
      state.retrying = true;
    }

    const runPromise = (async () => {
      try {
        const results = await Promise.allSettled(
          tasksToRun.map((task) => invokeTask(task.run)),
        );

        const nextFailedIds: string[] = [];
        let firstError: unknown = null;

        results.forEach((result, index) => {
          if (result.status === "rejected") {
            nextFailedIds.push(tasksToRun[index].id);
            if (firstError === null) {
              firstError = toRawError(result.reason);
            }
          }
        });

        if (nextFailedIds.length > 0) {
          state.status = "error";
          state.error = firstError;
          state.failedTaskIds = nextFailedIds;
          return false;
        }

        state.status = "loaded";
        state.error = null;
        state.failedTaskIds = [];
        return true;
      } finally {
        if (mode === "retry") {
          state.retrying = false;
        }
        inFlight.delete(section.id);
      }
    })();

    inFlight.set(section.id, runPromise);
    return runPromise;
  }

  async function loadAll(): Promise<TId[]> {
    loadingAllCount.value += 1;
    try {
      const nonFatalPromises = (options.nonFatalTasks ?? []).map((task) =>
        invokeTask(task).catch(() => undefined),
      );
      const sectionPromises = sections.map((section) =>
        runSectionTasks(section, "initial"),
      );

      await Promise.allSettled([...nonFatalPromises, ...sectionPromises]);
      return sections
        .filter((section) => states[section.id].status === "error")
        .map((section) => section.id);
    } finally {
      loadingAllCount.value -= 1;
    }
  }

  async function retrySection(id: TId): Promise<boolean> {
    const section = sectionMap.get(id);
    if (!section) {
      return false;
    }
    return runSectionTasks(section, "retry");
  }

  return {
    sections,
    states,
    loading,
    failedSectionIds,
    hasErrors,
    allLoaded,
    loadAll,
    retrySection,
  };
}

export function formatFailedSectionsMessage<TId extends string>(
  failedIds: readonly TId[],
  titleKeys: Record<TId, string>,
  t: (key: string, params?: Record<string, unknown>) => string,
): string {
  if (failedIds.length === 0) {
    return t("config.load_failed");
  }
  const separator = t("config.section_list_separator");
  const names = failedIds
    .map((id) => {
      const key = titleKeys[id];
      return key ? t(key) : id;
    })
    .filter(Boolean);

  if (names.length === 0) {
    return t("config.load_failed");
  }
  return t("config.load_failed_sections", {
    sections: names.join(separator),
  });
}

export function formatErrorTemplate(
  template: string,
  args: Record<string, unknown> | undefined,
): string {
  if (!args) return template;
  return template.replace(/\{([^}]+)\}/g, (_match, key: string) => {
    const value = args[key];
    return value == null ? `{${key}}` : String(value);
  });
}

export const AUTH_REDIRECT_ERROR_IDS: ReadonlySet<string> = new Set([
  "auth.missing_header",
  "auth.invalid_format",
  "auth.invalid_token",
  "auth.unauthorized",
  "auth.user_disabled",
]);

export function isAuthRedirectError(error: unknown): boolean {
  if (!error || typeof error !== "object") return false;
  const record = error as {
    error_id?: unknown;
    response?: { status?: unknown };
  };
  if (record.response?.status === 401) {
    return true;
  }
  return (
    typeof record.error_id === "string" &&
    AUTH_REDIRECT_ERROR_IDS.has(record.error_id)
  );
}

export function selectToastFailedSectionIds<TId extends string>(
  failedIds: readonly TId[],
  getError: (id: TId) => unknown,
): TId[] {
  if (failedIds.some((id) => isAuthRedirectError(getError(id)))) {
    return [];
  }
  return [...failedIds];
}

export function extractConfigErrorDetail(
  error: unknown,
  lookupErrorTemplate?: (errorId: string) => string | undefined,
): string | null {
  if (error == null) return null;
  if (typeof error === "string") {
    const trimmed = error.trim();
    return trimmed ? trimmed : null;
  }
  if (typeof error === "object") {
    const record = error as {
      error_id?: unknown;
      message?: unknown;
      args?: Record<string, unknown>;
    };
    const errorId =
      typeof record.error_id === "string" ? record.error_id.trim() : "";
    if (errorId && lookupErrorTemplate) {
      const template = lookupErrorTemplate(errorId);
      if (template) {
        return formatErrorTemplate(template, record.args);
      }
    }
    if (typeof record.message === "string") {
      const trimmed = record.message.trim();
      if (trimmed) return trimmed;
    }
  }
  return null;
}
