import { expect, test } from "./fixtures";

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
  await page.locator(".n-layout-toggle-bar").click();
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
  expect(bottomGap).toBeCloseTo(24, 0);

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
