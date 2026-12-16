import { expect, test } from "./fixtures";
import type { Page } from "@playwright/test";

test.use({ viewport: { width: 1920, height: 1080 } });
const button = (page: Page, name: string) =>
  page.getByRole("button", { name, exact: true });

test("1080p dashboard fits the viewport and saves only committed grid changes", async ({
  page,
}) => {
  await page.goto("/");
  const cpu = page.locator('[data-widget="cpu"]');
  await expect(page.locator(".topology-flow")).toBeVisible();
  await expect(page.locator(".topology-widget > .n-divider")).toHaveCount(0);
  const radius = await page
    .locator(".topology-flow")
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
  await expect(page.locator(".topology-minimap")).toBeInViewport({ ratio: 1 });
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
  await expect(page.locator(".topology-flow")).toBeVisible();
  await button(page, "Cancel").click();
  await expect(page.locator(".topology-flow")).toHaveCount(0);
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
          landscape_version: "0.28.3",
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
  await page.addInitScript(() => {
    const widgets = [
      { type: "system", x: 0, y: 0, w: 4, h: 2 },
      { type: "cpu", x: 4, y: 0, w: 4, h: 5 },
      { type: "memory", x: 8, y: 0, w: 2, h: 4 },
      { type: "dns", x: 10, y: 0, w: 2, h: 4 },
    ].map((item) => ({ ...item, id: item.type }));
    localStorage.setItem(
      "landscape-dashboard-12",
      JSON.stringify({ version: 1, widgets }),
    );
  });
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
  await expect(page.locator(".cpu-core-box")).toHaveCount(8);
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
    const map = page.locator(".topology-flow");
    await expect
      .poll(async () =>
        Math.round(
          (await map.boundingBox())!.y + (await map.boundingBox())!.height,
        ),
      )
      .toBe(height - 12);
    await expect(page.locator(".topology-minimap")).toBeInViewport({
      ratio: 1,
    });
    if (height >= 760) {
      await expect(page.locator(".cpu-stats")).toBeVisible();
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
