import { expect, test } from "./fixtures";

test("content and toolbars share page margins across screen sizes", async ({
  page,
}) => {
  for (const [width, horizontal, vertical] of [
    [1360, 24, 12],
    [390, 12, 8],
  ]) {
    await page.setViewportSize({ width, height: 720 });
    await page.goto("/mac-binding");
    const divider = page.locator("main .n-divider");
    await expect(divider).toBeVisible();
    const header = (await page.getByRole("banner").boundingBox())!;
    const toolbar = (await page.locator("main .n-flex").first().boundingBox())!;
    const line = (await divider.boundingBox())!;
    expect(toolbar.x - header.x).toBe(horizontal);
    expect(width - toolbar.x - toolbar.width).toBe(horizontal);
    expect(toolbar.y - header.y - header.height).toBe(vertical);
    expect(line.y - toolbar.y - toolbar.height).toBeCloseTo(12, 0);

    await page.goto("/geo/ip");
    const panes = page.locator(".geo-page .panes");
    await expect(panes).toBeVisible();
    const box = (await panes.boundingBox())!;
    expect(box.x).toBe(toolbar.x);
    expect(box.width).toBe(toolbar.width);
    expect(720 - box.y - box.height).toBeCloseTo(vertical, 0);
  }
});

test("narrow screens keep settings and topology inside the page", async ({
  page,
}) => {
  await page.setViewportSize({ width: 320, height: 640 });
  for (const [path, selector] of [
    ["/config?section=backup", "#backup-config"],
    ["/topology/logical", ".logical-list"],
  ]) {
    await page.goto(path);
    await expect(page.locator(selector)).toBeVisible();
    await page.evaluate(() => document.fonts.ready);
    expect(
      await page
        .locator(".main-body")
        .evaluate((body) => body.scrollWidth - body.clientWidth),
    ).toBe(0);
  }
});

test("both topology views open Portal profiles without a separate sidebar entry", async ({
  page,
}) => {
  await page.route("**/api/v1/services/portal-profiles", (route) =>
    route.fulfill({ json: { data: [] } }),
  );
  for (const [path, width] of [
    ["/topology/logical", 1280],
    ["/topology/physical", 320],
  ] as const) {
    await page.setViewportSize({ width, height: 720 });
    await page.goto(path);
    const manage = page.getByRole("button", { name: "Portal profiles" });
    await expect(manage).toBeInViewport({ ratio: 1 });
    await manage.click();
    await expect(page).toHaveURL("/network/portal-profiles");
    await expect(
      page.getByRole("button", { name: "Import JSON" }),
    ).toBeVisible();
    if (width === 1280) {
      const menu = page.locator("#sidebar-menu");
      await expect(menu.getByText("Portal profiles")).toHaveCount(0);
      await expect(menu.locator(".n-menu-item-content--selected")).toHaveText(
        "Network Topology",
      );
    }
    await page.goBack();
    await expect(page).toHaveURL(path);
  }
});

test("physical interface scrollbar stays outside the list", async ({
  page,
}) => {
  const unmanaged = Array.from({ length: 12 }, (_, i) => ({
    status: {
      iface_name: `eth${i}`,
      index: i + 2,
      dev_type: "ethernet",
      dev_kind: "unknow",
      dev_status: { t: "up" },
      carrier: true,
    },
  }));
  await page.route("**/api/v1/interfaces/all", (route) =>
    route.fulfill({ json: { data: { managed: [], unmanaged } } }),
  );
  await page.route("**/api/v1/services/lan-networks/topology", (route) =>
    route.fulfill({ json: { data: { networks: [], members: [] } } }),
  );
  await page.goto("/topology/physical");
  const list = page.locator(".tree-list").first();
  const rail = page.locator(
    ".physical-main-scroll .n-scrollbar-rail--vertical",
  );
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 600 });
    if (width === 1440) {
      await page.locator(".tree-name").first().click();
      await expect(page.locator(".physical-detail-aside")).toBeVisible();
    }
    await list.hover();
    await expect(rail).toBeInViewport();
    const box = (await list.boundingBox())!;
    expect((await rail.boundingBox())!.x).toBeGreaterThan(box.x + box.width);
    expect(
      await page
        .locator(".main-body")
        .evaluate((el) => el.scrollWidth - el.clientWidth),
    ).toBe(0);
  }
});

test("settings tabs keep drafts and scope the directory to the visible cards", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1360, height: 660 });
  await page.route("**/api/v1/system/config/edit/time", (route) => {
    expect(route.request().method()).toBe("GET");
    return route.fulfill({ json: { data: { time: {}, hash: "initial" } } });
  });
  await page.goto("/config");
  const header = page.getByRole("banner");
  const headerBox = await header.boundingBox();
  const directory = page.getByRole("navigation", { name: "Config Directory" });
  const items = directory.getByRole("button");
  await expect(items).toHaveText(["System Preference", "Time Synchronization"]);
  const servers = page.locator("#time-config textarea").first();
  await servers.fill("clock.example:123");
  const general = page.getByRole("tab", { name: "General" });
  await expect(general).toBeInViewport();
  await general.press("ArrowRight");
  await expect(page.getByRole("tab", { name: "DNS" })).toBeFocused();
  await expect(items).toHaveText([
    "DNS Cache",
    "DNS over HTTPS (DoH)",
    "LAN Hostname Config",
  ]);
  await expect(page.locator("#time-config")).toBeHidden();
  await page.getByRole("tab", { name: "Monitoring" }).click();
  await expect(items).toHaveText(["Connection metrics", "DNS metrics"]);
  await page.getByRole("tab", { name: "Maintenance" }).click();
  await expect(items).toHaveText(["Change Password", "Backup & Export"]);
  await items.last().click();
  await expect(page.locator("#backup-config")).toBeInViewport();
  await expect(general).toBeInViewport();
  await expect(page.locator('aside a[href="/docs/"]')).toBeInViewport();
  expect(await header.boundingBox()).toEqual(headerBox);
  await page.getByTitle("WebShell").click();
  await expect(page.locator(".terminal-dock.at-right")).toBeInViewport();
  await expect(directory).toBeHidden();
  await general.click();
  await expect(page.locator("#ui-config")).toBeInViewport();
  await expect(servers).toHaveValue("clock.example:123");
  await expect(page).toHaveURL("/config");
});

test("mobile navigation closes when switching between drawer and sidebar", async ({
  page,
}) => {
  await page.setViewportSize({ width: 320, height: 560 });
  await page.goto("/network/lan-devices");
  const menu = page.getByRole("button", { name: "Navigation" });
  await expect(
    page.getByRole("banner").getByText("IP Allocation"),
  ).toBeInViewport();
  await menu.click();
  await expect(
    page.getByText("Network Topology", { exact: true }),
  ).toBeVisible();

  await page.setViewportSize({ width: 769, height: 560 });
  await expect(page.locator("aside")).toBeVisible();
  await expect(menu).toBeHidden();
  await page.setViewportSize({ width: 768, height: 560 });
  await expect(menu).toHaveAttribute("aria-expanded", "false");
  await expect(
    page.getByText("Network Topology", { exact: true }),
  ).toBeHidden();
});

test("the menu toggle matches the navigation items and stays in sync with the bar", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1280, height: 560 });
  await page.goto("/");
  const sidebar = page.locator("aside");
  const toggle = sidebar.getByRole("menuitem", {
    name: /^(Expand|Collapse) menu$/,
  });
  const firstItem = sidebar
    .locator("#sidebar-menu")
    .getByRole("menuitem")
    .first();
  const label = toggle.locator(".n-menu-item-content-header");
  async function checkAlignment() {
    const icon = await toggle.locator("svg").boundingBox();
    const reference = await firstItem.locator("svg").boundingBox();
    expect(icon).toMatchObject({ x: reference!.x, width: reference!.width });
  }
  await expect(toggle).toBeInViewport({ ratio: 1 });
  await checkAlignment();
  await expect(sidebar.locator(".sidebar-footer")).toBeInViewport({ ratio: 1 });
  const buttonBox = await toggle.boundingBox();
  const footerBox = await sidebar.locator(".sidebar-footer").boundingBox();
  expect(buttonBox!.y + buttonBox!.height).toBeLessThanOrEqual(footerBox!.y);
  await expect(toggle).toHaveAttribute("aria-expanded", "false");
  await sidebar.locator(".n-layout-toggle-bar").click();
  await expect(sidebar).toHaveCSS("width", "240px");
  await expect(label).toHaveText("Collapse menu");
  await expect(label).toHaveCSS("opacity", "1");
  await checkAlignment();
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  await toggle.click();
  await expect(sidebar).toHaveCSS("width", "64px");
  await expect(toggle).toHaveAccessibleName("Expand menu");
  await expect(label).toHaveCSS("opacity", "0");
  await toggle.press("Enter");
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  await toggle.press("Space");
  await expect(toggle).toHaveAttribute("aria-expanded", "false");
});

test("CPU readings fit on one line with the sidebar expanded at 1080p", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1920, height: 1080 });
  await page.route("**/api/v1/system/info/interval", (route) =>
    route.fulfill({
      json: {
        data: {
          global_cpu_info: 23.75,
          global_cpu_temp: 42,
          load_avg: { one: 0.83, five: 0.72, fifteen: 0.62 },
        },
      },
    }),
  );
  await page.goto("/");
  await page.getByRole("menuitem", { name: "Expand menu" }).click();
  await expect(page.locator("aside")).toHaveCSS("width", "240px");
  const stats = page.locator(".cpu-stats");
  await expect(stats.getByText("0.83 / 0.72 / 0.62")).toBeVisible();
  await page.evaluate(() => document.fonts.ready);
  const readings = stats.locator(".n-statistic-value");
  await expect(readings).toHaveCount(3);
  const rows = await readings.evaluateAll((values) =>
    values.map((value) => Math.round(value.getBoundingClientRect().top)),
  );
  expect(new Set(rows).size).toBe(1);
  expect(
    await stats
      .locator("*")
      .evaluateAll((elements) =>
        elements.every(
          (el) => !el.clientWidth || el.scrollWidth <= el.clientWidth + 1,
        ),
      ),
  ).toBe(true);
});

test("settings links select the right tab and keep local navigation out of the URL", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 700 });
  const path = "/config?section=lan-hostname";
  await page.goto(path);
  const nav = page.getByRole("navigation", { name: "Config Directory" });
  const hostname = nav.getByRole("button", { name: "LAN Hostname Config" });
  await expect(page.getByRole("tab", { name: "DNS" })).toHaveAttribute(
    "aria-selected",
    "true",
  );
  await expect(hostname).toHaveAttribute("aria-current", "location");
  await expect(page.locator("#lan-hostname-config")).toBeInViewport();
  await nav.getByRole("button", { name: "DNS Cache" }).click();
  await expect(page.locator("#dns-config")).toBeInViewport();
  await page
    .locator(".settings-scroll")
    .evaluate((el) => el.scrollTo(0, el.scrollHeight));
  await expect(hostname).toHaveAttribute("aria-current", "location");
  await page.getByRole("tab", { name: "Maintenance" }).click();
  await expect(page).toHaveURL(path);
  await page.setViewportSize({ width: 1920, height: 1080 });
  const backup = nav.getByRole("button", { name: "Backup & Export" });
  await backup.click();
  await expect(backup).toHaveAttribute("aria-current", "location");
  await page.getByTitle("WebShell").click();
  await page.getByRole("button", { name: "Switch to bottom" }).click();
  await expect(page.locator("#backup-config")).toBeInViewport();
  await expect(backup).toHaveAttribute("aria-current", "location");
  await page.reload();
  await expect(hostname).toHaveAttribute("aria-current", "location");
});

test("settings keep linked sections reachable on mobile and honor optional monitoring", async ({
  page,
}) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await page.route("**/api/v1/system/info/capabilities", (r) =>
    r.fulfill({ json: { data: ["mem_track"] } }),
  );
  await page.goto("/config?tab=maintenance");
  await expect(page.getByRole("tab", { name: "Maintenance" })).toHaveAttribute(
    "aria-selected",
    "true",
  );
  await expect(page.locator("#password-config")).toBeInViewport();
  await page.goto("/config?section=self-monitor");
  await expect(page.locator("#self-monitor-config")).toBeInViewport();
  await expect(page.locator(".side-nav")).toBeHidden();
  await page.setViewportSize({ width: 1440, height: 750 });
  await expect(
    page.locator(".side-nav").getByRole("button", { name: "Self-monitoring" }),
  ).toHaveAttribute("aria-current", "location");
});
