import { describe, expect, it, vi } from "vitest";
import zhConfig from "@/i18n/zh/config/index";
import enConfig from "@/i18n/en/config/index";
import {
  CONFIG_SECTION_TITLE_KEYS,
  createConfigSectionsController,
  extractConfigErrorDetail,
  formatFailedSectionsMessage,
  isAuthRedirectError,
  selectToastFailedSectionIds,
  type ConfigSectionDefinition,
  type ConfigSectionId,
} from "./config_sections";

function createSevenSections(
  overrides: Partial<Record<ConfigSectionId, () => Promise<unknown>>> = {},
) {
  const spies = {} as Record<ConfigSectionId, ReturnType<typeof vi.fn>>;
  const ids = Object.keys(CONFIG_SECTION_TITLE_KEYS) as ConfigSectionId[];
  const sections: ConfigSectionDefinition<ConfigSectionId>[] = ids.map((id) => {
    const fn = vi.fn(overrides[id] ?? (() => Promise.resolve()));
    spies[id] = fn;
    return {
      id,
      titleKey: CONFIG_SECTION_TITLE_KEYS[id],
      tasks: [{ id, run: fn }],
    };
  });
  return { sections, spies };
}

function makeTranslator(dict: Record<string, string>) {
  return (key: string, params?: Record<string, unknown>): string => {
    const shortKey = key.startsWith("config.")
      ? key.slice("config.".length)
      : key;
    let template = dict[shortKey] ?? key;
    if (params) {
      template = template.replace(/\{([^}]+)\}/g, (_m, k: string) =>
        params[k] == null ? `{${k}}` : String(params[k]),
      );
    }
    return template;
  };
}

describe("createConfigSectionsController", () => {
  it("loads all 7 sections cleanly and reports allLoaded", async () => {
    const { sections, spies } = createSevenSections();
    const controller = createConfigSectionsController(sections);

    expect(controller.allLoaded.value).toBe(false);
    expect(controller.hasErrors.value).toBe(false);

    const failed = await controller.loadAll();

    expect(failed).toEqual([]);
    expect(controller.loading.value).toBe(false);
    expect(controller.allLoaded.value).toBe(true);
    expect(controller.hasErrors.value).toBe(false);
    expect(controller.failedSectionIds.value).toEqual([]);
    for (const section of sections) {
      expect(spies[section.id]).toHaveBeenCalledTimes(1);
      expect(controller.states[section.id].status).toBe("loaded");
      expect(controller.states[section.id].error).toBeNull();
      expect(controller.states[section.id].failedTaskIds).toEqual([]);
    }
  });

  it("isolates a single failing section while keeping the other 6 loaded", async () => {
    const timeError = { error_id: "internal.error", message: "boom" };
    const { sections } = createSevenSections({
      time: () => Promise.reject(timeError),
    });
    const controller = createConfigSectionsController(sections);

    const failed = await controller.loadAll();

    expect(failed).toEqual(["time"]);
    expect(controller.allLoaded.value).toBe(false);
    expect(controller.hasErrors.value).toBe(true);
    expect(controller.failedSectionIds.value).toEqual(["time"]);
    expect(controller.states.time.status).toBe("error");
    expect(controller.states.time.error).toBe(timeError);
    for (const id of [
      "ui",
      "dns_cache",
      "doh",
      "lan_hostname",
      "connect_metric",
      "dns_metric",
    ] as ConfigSectionId[]) {
      expect(controller.states[id].status).toBe("loaded");
      expect(controller.states[id].error).toBeNull();
    }
  });

  it("reports multiple failing sections in deterministic registry order and supports independent retry", async () => {
    let failDnsCache = true;
    let failConnectMetric = true;
    const { sections, spies } = createSevenSections({
      dns_cache: () =>
        failDnsCache
          ? Promise.reject(new Error("dns cache timeout"))
          : Promise.resolve(),
      connect_metric: () =>
        failConnectMetric
          ? Promise.reject(new Error("metric 500"))
          : Promise.resolve(),
    });
    const controller = createConfigSectionsController(sections);

    const failed = await controller.loadAll();
    expect(failed).toEqual(["dns_cache", "connect_metric"]);
    expect(controller.failedSectionIds.value).toEqual([
      "dns_cache",
      "connect_metric",
    ]);

    failDnsCache = false;
    const retryDnsOk = await controller.retrySection("dns_cache");
    expect(retryDnsOk).toBe(true);
    expect(controller.states.dns_cache.status).toBe("loaded");
    expect(controller.states.dns_cache.error).toBeNull();
    expect(controller.states.connect_metric.status).toBe("error");
    expect(controller.failedSectionIds.value).toEqual(["connect_metric"]);
    expect(controller.allLoaded.value).toBe(false);

    // Only dns_cache was re-fetched; all other sections remain at 1 call.
    expect(spies.dns_cache).toHaveBeenCalledTimes(2);
    expect(spies.connect_metric).toHaveBeenCalledTimes(1);
    expect(spies.ui).toHaveBeenCalledTimes(1);
    expect(spies.doh).toHaveBeenCalledTimes(1);
    expect(spies.time).toHaveBeenCalledTimes(1);
    expect(spies.lan_hostname).toHaveBeenCalledTimes(1);
    expect(spies.dns_metric).toHaveBeenCalledTimes(1);

    failConnectMetric = false;
    const retryMetricOk = await controller.retrySection("connect_metric");
    expect(retryMetricOk).toBe(true);
    expect(controller.allLoaded.value).toBe(true);
    expect(controller.hasErrors.value).toBe(false);
    expect(spies.connect_metric).toHaveBeenCalledTimes(2);
  });

  it("keeps error state and clears retrying flag when retry fails again", async () => {
    const firstErr = new Error("first failure");
    const secondErr = new Error("second failure");
    let attempt = 0;
    const { sections, spies } = createSevenSections({
      doh: () => {
        attempt += 1;
        return Promise.reject(attempt === 1 ? firstErr : secondErr);
      },
    });
    const controller = createConfigSectionsController(sections);

    await controller.loadAll();
    expect(controller.states.doh.error).toBe(firstErr);

    const ok = await controller.retrySection("doh");
    expect(ok).toBe(false);
    expect(controller.states.doh.status).toBe("error");
    expect(controller.states.doh.retrying).toBe(false);
    expect(controller.states.doh.error).toBe(secondErr);
    expect(spies.doh).toHaveBeenCalledTimes(2);
  });

  it("handles a multi-task section with partial failure and retries only failed subtasks", async () => {
    let failSecond = true;
    const taskA = vi.fn(() => Promise.resolve());
    const taskB = vi.fn(() =>
      failSecond
        ? Promise.reject(new Error("subtask B failed"))
        : Promise.resolve(),
    );

    const controller = createConfigSectionsController<"composite">([
      {
        id: "composite",
        titleKey: "config.dns_title",
        tasks: [
          { id: "a", run: taskA },
          { id: "b", run: taskB },
        ],
      },
    ]);

    const failed = await controller.loadAll();
    expect(failed).toEqual(["composite"]);
    expect(controller.states.composite.failedTaskIds).toEqual(["b"]);
    expect(taskA).toHaveBeenCalledTimes(1);
    expect(taskB).toHaveBeenCalledTimes(1);

    failSecond = false;
    const ok = await controller.retrySection("composite");
    expect(ok).toBe(true);
    expect(controller.states.composite.status).toBe("loaded");
    expect(controller.states.composite.failedTaskIds).toEqual([]);
    expect(taskA).toHaveBeenCalledTimes(1);
    expect(taskB).toHaveBeenCalledTimes(2);
  });

  it("handles a multi-task section when all subtasks fail and recovers incrementally", async () => {
    let failA = true;
    let failB = true;
    const taskA = vi.fn(() =>
      failA ? Promise.reject(new Error("A failed")) : Promise.resolve(),
    );
    const taskB = vi.fn(() =>
      failB ? Promise.reject(new Error("B failed")) : Promise.resolve(),
    );

    const controller = createConfigSectionsController<"composite">([
      {
        id: "composite",
        titleKey: "config.dns_title",
        tasks: [
          { id: "a", run: taskA },
          { id: "b", run: taskB },
        ],
      },
    ]);

    await controller.loadAll();
    expect(controller.states.composite.failedTaskIds).toEqual(["a", "b"]);

    failA = false;
    const firstRetry = await controller.retrySection("composite");
    expect(firstRetry).toBe(false);
    expect(controller.states.composite.status).toBe("error");
    expect(controller.states.composite.failedTaskIds).toEqual(["b"]);
    expect(taskA).toHaveBeenCalledTimes(2);
    expect(taskB).toHaveBeenCalledTimes(2);

    failB = false;
    const secondRetry = await controller.retrySection("composite");
    expect(secondRetry).toBe(true);
    expect(controller.states.composite.status).toBe("loaded");
    expect(controller.states.composite.failedTaskIds).toEqual([]);
    expect(taskA).toHaveBeenCalledTimes(2);
    expect(taskB).toHaveBeenCalledTimes(3);
  });

  it("deduplicates concurrent retry clicks for the same section", async () => {
    let resolveRetry!: () => void;
    let calls = 0;
    const { sections } = createSevenSections({
      ui: () => {
        calls += 1;
        if (calls === 1) {
          return Promise.reject(new Error("ui 500"));
        }
        return new Promise<void>((resolve) => {
          resolveRetry = resolve;
        });
      },
    });
    const controller = createConfigSectionsController(sections);

    await controller.loadAll();
    expect(calls).toBe(1);

    const p1 = controller.retrySection("ui");
    const p2 = controller.retrySection("ui");
    expect(controller.states.ui.retrying).toBe(true);
    expect(calls).toBe(2);

    resolveRetry();
    const [r1, r2] = await Promise.all([p1, p2]);
    expect(r1).toBe(true);
    expect(r2).toBe(true);
    expect(controller.states.ui.retrying).toBe(false);
    expect(controller.states.ui.status).toBe("loaded");
  });

  it("keeps non-fatal capability probe completely isolated from config failures", async () => {
    const { sections } = createSevenSections();
    const failingCapabilityProbe = vi.fn(() =>
      Promise.reject(new Error("404 capabilities not supported")),
    );
    const throwingCapabilityProbe = vi.fn(() => {
      throw new Error("sync probe error");
    });

    const controller = createConfigSectionsController(sections, {
      nonFatalTasks: [failingCapabilityProbe, throwingCapabilityProbe],
    });

    const failed = await controller.loadAll();

    expect(failingCapabilityProbe).toHaveBeenCalledTimes(1);
    expect(throwingCapabilityProbe).toHaveBeenCalledTimes(1);
    expect(failed).toEqual([]);
    expect(controller.allLoaded.value).toBe(true);
    expect(controller.hasErrors.value).toBe(false);
  });
});

describe("formatFailedSectionsMessage and error detail extraction", () => {
  it("formats single and multiple section errors cleanly in zh and en", () => {
    const tZh = makeTranslator(zhConfig as Record<string, string>);
    const tEn = makeTranslator(enConfig as Record<string, string>);

    expect(
      formatFailedSectionsMessage(["time"], CONFIG_SECTION_TITLE_KEYS, tZh),
    ).toBe("加载配置失败: 时间同步配置");
    expect(
      formatFailedSectionsMessage(
        ["dns_cache", "time"],
        CONFIG_SECTION_TITLE_KEYS,
        tZh,
      ),
    ).toBe("加载配置失败: DNS 缓存、时间同步配置");

    expect(
      formatFailedSectionsMessage(["time"], CONFIG_SECTION_TITLE_KEYS, tEn),
    ).toBe("Failed to load configuration: Time Synchronization");
    expect(
      formatFailedSectionsMessage(
        ["dns_cache", "time"],
        CONFIG_SECTION_TITLE_KEYS,
        tEn,
      ),
    ).toBe("Failed to load configuration: DNS Cache, Time Synchronization");

    expect(
      formatFailedSectionsMessage([], CONFIG_SECTION_TITLE_KEYS, tEn),
    ).toBe("Failed to load configuration");
  });

  it("extracts localized API errors, Error messages, and ignores empty values", () => {
    const lookup = (id: string) =>
      ({
        "internal.error": "服务器内部错误",
        "metric.invalid_db_max_mb": "{field} 无效: {value}",
      })[id];

    expect(
      extractConfigErrorDetail(
        { error_id: "internal.error", message: "Internal server error" },
        lookup,
      ),
    ).toBe("服务器内部错误");

    expect(
      extractConfigErrorDetail(
        {
          error_id: "metric.invalid_db_max_mb",
          args: { field: "max_mb", value: 4 },
        },
        lookup,
      ),
    ).toBe("max_mb 无效: 4");

    expect(
      extractConfigErrorDetail(
        { error_id: "unknown.error", message: "Raw backend error" },
        lookup,
      ),
    ).toBe("Raw backend error");

    expect(extractConfigErrorDetail(new Error("Network Error"), lookup)).toBe(
      "Network Error",
    );
    expect(extractConfigErrorDetail("  timeout  ", lookup)).toBe("timeout");
    expect(extractConfigErrorDetail(null, lookup)).toBeNull();
    expect(extractConfigErrorDetail(undefined, lookup)).toBeNull();
    expect(extractConfigErrorDetail({}, lookup)).toBeNull();
  });

  it("identifies 401 and auth redirect errors and suppresses config toasts during login redirect", () => {
    expect(isAuthRedirectError({ error_id: "auth.missing_header" })).toBe(true);
    expect(isAuthRedirectError({ error_id: "auth.invalid_format" })).toBe(true);
    expect(isAuthRedirectError({ error_id: "auth.invalid_token" })).toBe(true);
    expect(isAuthRedirectError({ error_id: "auth.unauthorized" })).toBe(true);
    expect(isAuthRedirectError({ response: { status: 401 } })).toBe(true);

    expect(isAuthRedirectError({ error_id: "internal.error" })).toBe(false);
    expect(isAuthRedirectError({ error_id: "auth.invalid_credentials" })).toBe(
      false,
    );
    expect(isAuthRedirectError({ response: { status: 500 } })).toBe(false);
    expect(isAuthRedirectError(new Error("timeout"))).toBe(false);
    expect(isAuthRedirectError(null)).toBe(false);
    expect(isAuthRedirectError("auth.invalid_token")).toBe(false);

    const authErrors: Record<ConfigSectionId, unknown> = {
      ui: { error_id: "auth.invalid_token" },
      dns_cache: { error_id: "auth.missing_header" },
      doh: null,
      time: null,
      lan_hostname: null,
      connect_metric: null,
      dns_metric: null,
    };
    expect(
      selectToastFailedSectionIds(["ui", "dns_cache"], (id) => authErrors[id]),
    ).toEqual([]);

    const mixedWithAuth: Record<string, unknown> = {
      ui: { response: { status: 401 } },
      time: new Error("Request aborted"),
    };
    expect(
      selectToastFailedSectionIds(["ui", "time"], (id) => mixedWithAuth[id]),
    ).toEqual([]);

    const normalErrors: Record<string, unknown> = {
      dns_cache: { error_id: "internal.error" },
      time: new Error("Request failed with status code 502"),
    };
    expect(
      selectToastFailedSectionIds(
        ["dns_cache", "time"],
        (id) => normalErrors[id],
      ),
    ).toEqual(["dns_cache", "time"]);
  });
});

describe("config i18n key parity", () => {
  it("keeps zh and en config keys symmetric, populated for all sections, and free of U+00B7", () => {
    const zhKeys = Object.keys(zhConfig).sort();
    const enKeys = Object.keys(enConfig).sort();
    expect(zhKeys).toEqual(enKeys);

    const zhRecord = zhConfig as Record<string, string>;
    const enRecord = enConfig as Record<string, string>;

    for (const titleKey of Object.values(CONFIG_SECTION_TITLE_KEYS)) {
      const shortKey = titleKey.replace(/^config\./, "");
      expect(zhRecord[shortKey]).toBeTruthy();
      expect(enRecord[shortKey]).toBeTruthy();
    }

    for (const key of [
      "load_failed",
      "load_failed_sections",
      "section_list_separator",
      "section_load_failed",
      "retrying",
    ]) {
      expect(zhRecord[key]).toBeTruthy();
      expect(enRecord[key]).toBeTruthy();
      expect(zhRecord[key]).not.toContain("\u00b7");
      expect(enRecord[key]).not.toContain("\u00b7");
    }
  });
});
