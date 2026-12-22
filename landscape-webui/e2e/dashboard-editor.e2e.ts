import { expect, test } from "./fixtures";
import webuiPackage from "../package.json" with { type: "json" };
import type { DashboardLayout } from "@landscape-router/types/api/schemas";
import type { Page } from "@playwright/test";

test.use({ viewport: { width: 1920, height: 1080 } });
const button = (page: Page, name: string) =>
  page.getByRole("button", { name, exact: true });

test.beforeEach(async ({ page }) => {
  const layouts = new Map<string, DashboardLayout>();
  let clock = 0;
  await page.route("**/api/v1/system/dashboard/*", (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const key = url.pathname;
    const current = layouts.get(key);
    if (req.method() === "GET")
      return route.fulfill({ json: { data: { layout: current } } });
    if (req.method() === "DELETE") {
      expect(Number(url.searchParams.get("updated_at"))).toEqual(
        current?.updated_at,
      );
      layouts.delete(key);
      return route.fulfill({ json: { data: null } });
    }
    expect(req.method()).toBe("PUT");
    const data = req.postDataJSON();
    expect(data.updated_at).toBe(current?.updated_at ?? 0);
    const layout = { ...data, updated_at: ++clock };
    layouts.set(key, layout);
    return route.fulfill({ json: { data: layout } });
  });
});

test("1080p dashboard fits the viewport and saves only committed grid changes", async ({
  page,
}) => {
  await page.goto("/");
  const cpu = page.locator('[data-widget="cpu"]');
  await expect(page.locator(".logical-flow")).toBeVisible();
  await expect(page.locator(".topology-widget > .n-divider")).toHaveCount(0);
  const radius = await page
    .locator(".logical-flow")
    .evaluate((el) => getComputedStyle(el).borderRadius);
  await expect(cpu.locator(".n-card")).toHaveCSS("border-radius", radius);
  expect(
    await page
      .locator(".main-body")
      .evaluate((e) => [
        e.scrollHeight - e.clientHeight,
        e.scrollWidth - e.clientWidth,
      ]),
  ).toEqual([0, 0]);
  await button(page, "Edit dashboard").click();
  await expect(page.locator(".logical-flow .is-router")).toBeInViewport({
    ratio: 0.999999,
  });
  await button(page, "Remove widget Network topology").click();
  async function drag(selector: string, dx: number, dy: number) {
    const box = (await cpu.locator(selector).boundingBox())!;
    const x = box.x + box.width / 2,
      y = box.y + box.height / 2;
    await page.mouse.move(x, y);
    await page.mouse.down();
    await page.mouse.move(x + dx, y + dy, { steps: 15 });
    await page.mouse.up();
  }
  await drag(".widget-grip", 0, (await cpu.boundingBox())!.height);
  await expect(cpu).toHaveAttribute("gs-y", "4");
  await drag(".ui-resizable-se", 300, -80);
  await expect(cpu).toHaveAttribute("gs-w", "5");
  await button(page, "Undo").click();
  await expect(cpu).toHaveAttribute("gs-w", "3");
  await button(page, "Redo").click();
  await button(page, "Save").click();
  await page.reload();
  await expect(cpu).toHaveAttribute("gs-w", "5");
  await expect(cpu).toHaveAttribute("gs-y", "4");
  await expect(page.locator(".widget-grip")).toHaveCount(0);
  await cpu.click({ button: "right" });
  await page.getByText("Edit dashboard", { exact: true }).click();
  await button(page, "Restore defaults").click();
  await expect(page.locator(".logical-flow")).toBeVisible();
  await button(page, "Cancel").click();
  await expect(page.locator(".logical-flow")).toHaveCount(0);
  await expect(cpu).toHaveAttribute("gs-w", "5");
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(button(page, "Show details")).toBeVisible();
  await page.setViewportSize({ width: 1920, height: 1080 });
  await expect(cpu).toHaveAttribute("gs-w", "5");
});

test("traffic widgets share fresh interface readings after removing the map", async ({
  page,
}) => {
  let rate = 1;
  const managed = ["wan0", "wan1"].map((name, i) => ({
    config: {
      name,
      create_dev_type: { t: "no_need_to_create" },
      zone_type: "wan",
      enable_in_boot: true,
      wifi_mode: "undefined",
    },
    status: {
      iface_name: name,
      index: i + 1,
      dev_kind: "unknow",
      dev_type: "ethernet",
      dev_status: { t: "up" },
      carrier: true,
      is_wireless: false,
    },
  }));
  await page.route("**/api/v1/**", (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path.includes("/system/dashboard/")) return route.fallback();
    let data: unknown = [];
    if (path.endsWith("/config/ui")) data = { language: "en" };
    if (path.endsWith("/interfaces/all")) data = { managed, unmanaged: [] };
    if (path.endsWith("/iface_stats"))
      data = managed.map(({ status }) => ({
        ifindex: status.index,
        stats: { ingress_bps: rate * status.index * 1000000, egress_bps: 0 },
      }));
    if (path.includes("/dns/summary")) data = { total_queries: 0 };
    return route.fulfill({ json: { data } });
  });
  await page.goto("/");
  await button(page, "Edit dashboard").click();
  const drawer = page.getByRole("dialog");
  for (const index of [0, 1]) {
    await button(page, "Add widget").click();
    await drawer.getByRole("button", { name: "Interface traffic" }).click();
    if (index) {
      await drawer.locator(".n-select").click();
      await page
        .locator(".n-base-select-option")
        .filter({ hasText: "wan1" })
        .click();
    }
    await drawer.getByRole("button", { name: "Add widget" }).click();
    await expect(drawer).toBeHidden();
    await expect(page.locator(".traffic").last()).toBeInViewport();
  }
  await button(page, "Remove widget Network topology").click();
  await button(page, "Save").click();
  const cards = page.locator(".traffic");
  await expect(cards).toHaveCount(2);
  await expect(cards.first()).toContainText("1.00 Mbps");
  rate = 4;
  await expect(cards.last()).toContainText("8.00 Mbps", { timeout: 8000 });
  await expect(cards.first()).toContainText("4.00 Mbps");
  await button(page, "Edit dashboard").click();
  await button(page, "Widget settings Interface traffic").first().click();
  const width = drawer.getByLabel("Width (columns)");
  await width.fill("6");
  await width.press("Enter");
  await drawer.getByRole("button", { name: "Apply" }).click();
  await expect(page.locator('[data-widget="traffic"]').first()).toHaveAttribute(
    "gs-w",
    "6",
  );
});

test.describe("mobile", () => {
  test.use({ hasTouch: true, isMobile: true });
  test("touch long press opens the mobile editor without changing desktop", async ({
    page,
  }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto("/");
    const cpu = page.locator("#overview-cards .n-card").first();
    const box = (await cpu.boundingBox())!;
    const touch = await page.context().newCDPSession(page);
    await touch.send("Input.dispatchTouchEvent", {
      type: "touchStart",
      touchPoints: [{ x: box.x + 8, y: box.y + 8 }],
    });
    await expect(button(page, "Add widget")).toBeVisible();
    await touch.send("Input.dispatchTouchEvent", {
      type: "touchEnd",
      touchPoints: [],
    });
    await button(page, "Remove widget CPU").click();
    await button(page, "Save").click();
    await page.reload();
    await expect(page.locator('[data-widget="memory"]')).toBeVisible();
    await expect(page.locator('[data-widget="cpu"]')).toHaveCount(0);
    await page.setViewportSize({ width: 1920, height: 1080 });
    await expect(page.locator('[data-widget="cpu"]')).toBeVisible();
  });
});

async function mockOverview(page: Page) {
  await page.route("**/api/v1/system/info", (route) =>
    route.fulfill({
      json: {
        data: {
          host_name: "landscape",
          system_name: "Linux",
          kernel_version: "6.12",
          landscape_version: webuiPackage.version,
          start_at: 1,
        },
      },
    }),
  );
  await page.route("**/api/v1/system/info/interval", (route) =>
    route.fulfill({
      json: {
        data: {
          global_cpu_info: 24,
          global_cpu_temp: 42,
          cpus: [100, 34, 21, 19, 35, 50, 12, 0].map((usage, i) => ({
            name: "CPU " + i,
            usage,
            frequency: 2450,
            brand: "Intel(R) Core(TM) i7-13700KF CPU @ 3.40GHz",
          })),
          mem: { used_mem: 1e9, total_mem: 8e9, used_swap: 0, total_swap: 2e9 },
          load_avg: { one: 0.23, five: 0.24, fifteen: 0.26 },
        },
      },
    }),
  );
  await page.route("**/api/v1/metrics/dns/summary/lightweight**", (route) =>
    route.fulfill({
      json: {
        data: {
          total_queries: 6472,
          cache_hit_count: 4200,
          total_effective_queries: 6000,
        },
      },
    }),
  );
}

test("cards adapt to their own dimensions as the viewport changes", async ({
  page,
}) => {
  await mockOverview(page);
  const widgets = [
    { type: "system", x: 0, y: 0, w: 4, h: 2 },
    { type: "cpu", x: 4, y: 0, w: 4, h: 5 },
    { type: "memory", x: 8, y: 0, w: 2, h: 4 },
    { type: "dns", x: 10, y: 0, w: 2, h: 4 },
  ].map((item) => ({ ...item, id: item.type }));
  await page.route("**/api/v1/system/dashboard/desktop", (route) =>
    route.fulfill({
      json: { data: { layout: { version: 1, widgets, updated_at: 1 } } },
    }),
  );
  await page.setViewportSize({ width: 1920, height: 960 });
  await page.goto("/");
  const cpu = page.locator('[data-widget="cpu"]');
  const system = page.locator('[data-widget="system"]');
  await expect(system.getByText("Uptime")).toBeVisible();
  await expect(system.getByText("Kernel")).toHaveCount(0);
  await expect(cpu.getByText("2450 MHz")).toHaveCount(8);
  await button(page, "Edit dashboard").click();
  await expect(cpu.locator(".widget-grip")).toBeVisible();
  await expect(cpu.locator(".frequency")).toHaveCount(8);
  await button(page, "Cancel").click();
  await expect(page.locator(".latency")).toBeVisible();
  await expect(page.getByRole("meter")).toHaveCount(2);
  for (const [width, height] of [
    [1920, 960],
    [1536, 760],
    [1366, 680],
    [1920, 960],
  ]) {
    await page.setViewportSize({ width, height });
    await expect(cpu.locator(".frequency")).toHaveCount(width === 1920 ? 8 : 0);
    await expect(page.locator(".latency")).toHaveCount(height === 680 ? 0 : 1);
    if (height !== 680) {
      const lines = page.locator(
        '[data-widget="memory"] .n-divider, [data-widget="dns"] .n-divider',
      );
      await expect(lines).toHaveCount(2);
      await expect
        .poll(async () => {
          const [first, second] = await lines.evaluateAll((els) =>
            els.map((el) => el.getBoundingClientRect().top),
          );
          return Math.abs(first - second);
        })
        .toBeLessThan(1);
    }
    await expect
      .poll(() =>
        page
          .locator(".widget-body")
          .evaluateAll((els) =>
            els.every(
              (el) =>
                el.scrollWidth <= el.clientWidth + 1 &&
                el.scrollHeight <= el.clientHeight + 1,
            ),
          ),
      )
      .toBe(true);
  }
});

test("browser chrome and scaled desktops leave the default dashboard fully visible", async ({
  page,
}) => {
  await mockOverview(page);
  await page.goto("/");
  const cores = page.locator(".cpu-core-box");
  await expect(cores).toHaveCount(8);
  await expect(cores.first()).toHaveText(/^100%(?:\s*2450 MHz)?$/);
  await cores.first().hover();
  await expect(page.getByText("CPU 0 · 100.0% · 2450 MHz")).toBeVisible();
  await page.mouse.move(0, 0);
  await expect(
    page.locator(".dns-status-card .n-statistic").first(),
  ).toBeVisible();
  await page.evaluate(() => document.fonts.ready);
  for (const [width, height] of [
    [1920, 960],
    [1920, 900],
    [1536, 760],
    [1366, 768],
    [1366, 680],
  ]) {
    await page.setViewportSize({ width, height });
    const map = page.locator(".logical-flow");
    await expect
      .poll(async () =>
        Math.round(
          (await map.boundingBox())!.y + (await map.boundingBox())!.height,
        ),
      )
      .toBe(height - 12);
    await expect(page.locator(".logical-flow .is-router")).toBeInViewport({
      ratio: 0.999999,
    });
    if (height >= 760) {
      await expect(page.locator(".cpu-stats")).toBeVisible();
      await expect(cores.locator(".core-level").first()).toBeVisible();
      await expect(cores.locator(".core-usage").first()).toBeVisible({
        visible: width === 1920,
      });
      const dividers = page.locator(".overview-sections > .n-divider");
      await expect(dividers).toHaveCount(4);
      const positions = await dividers.evaluateAll((lines) =>
        lines.map((line) => line.getBoundingClientRect().top),
      );
      expect(Math.max(...positions) - Math.min(...positions)).toBeLessThan(1);
    }
    await expect
      .poll(() =>
        page
          .locator(".main-body, .widget-body")
          .evaluateAll((elements) =>
            elements
              .filter(
                (e) =>
                  e.scrollHeight > e.clientHeight + 1 ||
                  e.scrollWidth > e.clientWidth + 1,
              )
              .map(
                (e) =>
                  e.closest("[data-widget]")?.getAttribute("data-widget") ??
                  "dashboard",
              ),
          ),
      )
      .toEqual([]);
  }
});

test("2K and 4K changes stay separate across saves, resizes and resets", async ({
  page,
}) => {
  const cpu = page.locator('[data-widget="cpu"]');
  const memory = page.locator('[data-widget="memory"]');
  const edit = button(page, "Edit dashboard");
  const save = button(page, "Save");
  await page.setViewportSize({ width: 2560, height: 1320 });
  await page.goto("/");
  await expect(cpu).toHaveAttribute("gs-w", "4");
  await edit.click();
  await expect(page.locator(".toolbar .profile")).toContainText(
    "2K · 16 columns",
  );
  await button(page, "Remove widget CPU").click();
  await page.setViewportSize({ width: 3840, height: 2040 });
  await expect(page.locator(".toolbar .profile")).toContainText(
    "2K · 16 columns",
  );
  await save.click();
  await expect(cpu).toHaveAttribute("gs-w", "6");
  await edit.click();
  await expect(page.locator(".toolbar .profile")).toContainText(
    "4K · 24 columns",
  );
  await button(page, "Remove widget Memory").click();
  await save.click();
  await expect(save).toBeHidden();
  await page.reload();
  await expect(cpu).toHaveAttribute("gs-w", "6");
  await expect(memory).toHaveCount(0);
  await page.setViewportSize({ width: 2560, height: 1320 });
  await expect(memory).toHaveAttribute("gs-w", "4");
  await expect(cpu).toHaveCount(0);
  await edit.click();
  await button(page, "Restore defaults").click();
  await save.click();
  await expect(save).toBeHidden();
  await page.reload();
  await expect(cpu).toHaveAttribute("gs-w", "4");
  await page.setViewportSize({ width: 3840, height: 2040 });
  await expect(cpu).toHaveAttribute("gs-w", "6");
  await expect(memory).toHaveCount(0);
});

test("failed reads allow retry and a conflicting save keeps the draft until cancel", async ({
  page,
}) => {
  const path = "**/api/v1/system/dashboard/desktop";
  await page.route(path, (route) => route.abort(), { times: 1 });
  await page.goto("/");
  await expect(page.getByText(/Could not load your dashboard/)).toBeVisible();
  const edit = button(page, "Edit dashboard");
  await expect(edit).toBeDisabled();
  await button(page, "Retry").first().click();
  await edit.click();
  await button(page, "Remove widget CPU").click();
  await page.route(
    path,
    (route) =>
      route.fulfill({
        status: 400,
        json: { error_id: "dashboard.invalid_layout" },
      }),
    { times: 1 },
  );
  await button(page, "Save").click();
  await expect(page.getByText(/Invalid dashboard layout/)).toBeVisible();
  await expect(page.locator('[data-widget="cpu"]')).toHaveCount(0);
  await page.route(
    path,
    (route) =>
      route.fulfill({ status: 409, json: { error_id: "config.conflict" } }),
    { times: 1 },
  );
  await button(page, "Save").click();
  await expect(page.getByText(/This layout changed elsewhere/)).toBeVisible();
  await expect(page.locator('[data-widget="cpu"]')).toHaveCount(0);
  // The other browser saved an empty dashboard. Cancel must fetch it from the server.
  await page.route(path, (route) =>
    route.fulfill({
      json: { data: { layout: { version: 1, widgets: [], updated_at: 2 } } },
    }),
  );
  await button(page, "Cancel").click();
  await expect(page.getByText("No widgets on this dashboard")).toBeVisible();
  await expect(page.locator("[data-widget]")).toHaveCount(0);
});

test("temperature widget is optional and keeps non-CPU readings separate", async ({
  page,
}) => {
  let sensors = [
    {
      id: "hwmon1_1",
      label: "nvme Composite",
      kind: "nvme",
      temperature: 72,
      max: 81,
      critical: 70,
    },
    {
      id: "hwmon2_1",
      label: "acpitz temp1",
      kind: "other",
      temperature: 0,
      max: 30,
      critical: null,
    },
  ];
  await page.route("**/api/v1/system/info/interval", (route) =>
    route.fulfill({ json: { data: { temperature_sensors: sensors } } }),
  );
  await page.goto("/");
  const card = page.locator('[data-widget="temperature"]');
  await expect(card).toHaveCount(0);
  await button(page, "Edit dashboard").click();
  await button(page, "Remove widget Network topology").click();
  await button(page, "Add widget").click();
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "Temperatures" })
    .click();
  await button(page, "Save").click();
  await page.reload();
  await expect(page.locator('[data-widget="cpu"]')).toContainText("N/A");
  const nvme = card.getByRole("row").filter({ hasText: "nvme Composite" });
  await expect(nvme).toContainText("72.0°C");
  await expect(nvme).toContainText("81.0°C");
  await expect(nvme).toContainText("70.0°C");
  await expect(nvme).toContainText("Critical temperature reached");
  await expect(card).toContainText("0.0°C");
  sensors = [];
  await page.reload();
  await expect(card).toContainText("No sensor data");
});
