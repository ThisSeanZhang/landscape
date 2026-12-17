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
    ["/config", "#backup-config"],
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

test("settings scroll independently of the header, sidebar and directory", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1360, height: 660 });
  await page.goto("/config");

  const header = page.getByRole("banner");
  const directory = page.getByRole("link", { name: "System Preference" });
  const backup = page.getByRole("link", { name: "Backup & Export" });
  await expect(backup).toBeInViewport();
  const headerBox = await header.boundingBox();
  await backup.click();
  await expect(page.locator("#backup-config")).toBeInViewport();
  await expect(directory).toBeInViewport();
  await expect(page.locator('aside a[href="/api/docs"]')).toBeInViewport();
  expect(await header.boundingBox()).toEqual(headerBox);

  await page.getByTitle("WebShell").click();
  await expect(page.locator(".terminal-dock.at-right")).toBeInViewport();
  await expect(directory).toBeHidden();
  await page.getByTitle("WebShell").click();
  await directory.click();
  await expect(page.locator("#ui-config")).toBeInViewport();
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

test("settings highlight the last section on scroll and respect explicit links at 1080p", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1920, height: 1080 });
  await page.goto("/config");
  const backup = page.getByRole("link", { name: "Backup & Export" });
  const password = page.getByRole("link", { name: "Change Password" });
  const doh = page.getByRole("link", { name: "DNS over HTTPS (DoH)" });
  await expect(doh).toBeInViewport();
  await page.evaluate(() => document.fonts.ready);
  expect(
    await doh.evaluate((link) => link.scrollWidth <= link.clientWidth),
  ).toBe(true);

  const main = page.locator(".main-body");
  await main.evaluate((el) => el.scrollTo(0, el.scrollHeight));
  await expect(backup).toHaveAttribute("aria-current", "location");
  const bottomGap = await page
    .locator("#backup-config")
    .evaluate(
      (card) => window.innerHeight - card.getBoundingClientRect().bottom,
    );
  expect(bottomGap).toBeCloseTo(12, 0);

  await password.click();
  await expect(password).toHaveAttribute("aria-current", "location");
  await expect(page.locator("#password-config")).toBeInViewport();
  await backup.click();
  await expect(backup).toHaveAttribute("aria-current", "location");
  await page.getByTitle("WebShell").click();
  await page.getByRole("button", { name: "Switch to bottom" }).click();
  await expect(page.locator("#backup-config")).toBeInViewport({ ratio: 1 });
  await expect(backup).toHaveAttribute("aria-current", "location");
  await doh.click();
  await expect(doh).toHaveAttribute("aria-current", "location");
  await expect(page.locator("#doh-config")).toBeInViewport();
});
