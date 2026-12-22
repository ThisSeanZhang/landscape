import { expect, test } from "./fixtures";

test.use({
  viewport: { width: 390, height: 844 },
  isMobile: true,
  hasTouch: true,
});

test("mobile dashboard distinguishes failed samples from zero and retains the last DNS reading", async ({
  page,
}) => {
  let failed = true;
  await page.route("**/api/v1/system/info/interval", (route) =>
    failed
      ? route.fulfill({ status: 503, json: {} })
      : route.fulfill({ json: { data: { global_cpu_info: 0 } } }),
  );
  await page.route("**/api/v1/metrics/dns/summary/lightweight**", (route) =>
    failed
      ? route.fulfill({ status: 503, json: {} })
      : route.fulfill({ json: { data: { total_queries: 42 } } }),
  );
  await page.goto("/");
  const cpu = page
    .locator("#overview-cards .n-card")
    .filter({ has: page.getByText("CPU", { exact: true }) });
  const dns = page.locator(".dns-status-card");
  await expect(cpu.getByText("Sample failed")).toBeVisible();
  await expect(cpu.getByText("0.0%")).toHaveCount(0);
  await expect(dns.getByText("Sample failed")).toBeVisible();
  await expect(
    page.getByRole("region", { name: "Network topology" }),
  ).toBeInViewport();

  failed = false;
  await cpu.getByRole("button", { name: "Retry" }).click();
  await expect(cpu.getByText("0.0%", { exact: true })).toBeVisible();
  await dns.getByRole("button", { name: "Retry" }).click();
  await expect(dns.getByText("42", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Show details" }).click();
  await expect(cpu.getByText("Average Load", { exact: true })).toBeVisible();

  failed = true;
  await dns.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(dns.getByText("Sample failed")).toBeVisible();
  await expect(dns.getByText(/Updated At/)).toBeVisible();
  await page.getByRole("button", { name: "Hide details" }).click();
  await expect(dns.getByText("42", { exact: true })).toBeVisible();
});

test("a phone opens WAN details before entering interface management to edit a service", async ({
  page,
}) => {
  await page.setViewportSize({ width: 320, height: 670 });
  await page.route("**/api/v1/interfaces/all", (route) =>
    route.fulfill({
      json: {
        data: {
          managed: [
            {
              config: {
                name: "eth-wan",
                create_dev_type: { t: "no_need_to_create" },
                zone_type: "wan",
                enable_in_boot: true,
                wifi_mode: "undefined",
              },
              status: {
                iface_name: "eth-wan",
                index: 4,
                dev_kind: "unknow",
                dev_type: "ethernet",
                dev_status: { t: "up" },
                carrier: true,
                is_wireless: false,
              },
            },
          ],
          unmanaged: [],
        },
      },
    }),
  );
  const endpoint = "**/api/v1/services/wan-links";
  const link = {
    id: "aaa",
    attach_iface_name: "eth-wan",
    session: { kind: { t: "ethernet" } },
    firewall: { enable: false },
    update_at: 1,
  };
  let writes = 0;
  await page.route(endpoint, (route) =>
    route.fulfill({ json: { data: [link] } }),
  );
  await page.route(endpoint + "/status", (route) =>
    route.fulfill({
      json: {
        data: {
          aaa: {
            firewall: { t: link.firewall.enable ? "running" : "disabled" },
          },
        },
      },
    }),
  );
  await page.route(endpoint + "/aaa", (route) => {
    expect(route.request().method()).toBe("PUT");
    const payload = route.request().postDataJSON();
    expect(payload.attach_iface_name).toBe(link.attach_iface_name);
    link.firewall.enable = payload.firewall.enable;
    writes++;
    return route.fulfill({ json: { data: link } });
  });
  await page.goto("/");
  await expect(page.locator(".is-router")).toContainText("0/1");
  await expect(page.locator(".logical-list .is-wan_link")).toHaveCount(0);
  await page.getByRole("button", { name: "Show inactive networks" }).click();
  await page.locator(".logical-list .is-wan_link").click();
  const detail = page.locator(".logical-side-panel");
  await expect(detail).toBeInViewport();
  await expect(page).toHaveURL("/");
  await detail
    .getByRole("button", { name: "Edit in Interface Management" })
    .click();
  await expect(page).toHaveURL(/topology\/physical/);
  const panel = page.getByTestId("topology-detail-4");
  const services = panel.getByRole("region", { name: "Link settings" });
  const firewall = services.getByRole("button", { name: /Firewall/ });
  await expect(firewall).toContainText("Disabled");
  await expect.poll(() => panel.evaluate((el) => el.clientWidth)).toBe(320);
  await expect(services.getByRole("button", { name: /DHCPv4/ })).toHaveCount(0);
  const editor = page
    .getByRole("dialog")
    .filter({ has: page.getByRole("switch") });
  const toggle = editor.getByRole("switch", { name: "Enable", exact: true });
  await firewall.click();
  await expect(toggle).not.toBeChecked();
  await expect(editor).toBeInViewport({ ratio: 0.99 });
  await toggle.click();
  await page.keyboard.press("Escape");
  await expect(editor).toHaveCount(0);
  await expect(firewall).toContainText("Disabled");
  expect(writes).toBe(0);
  await firewall.click();
  await expect(toggle).not.toBeChecked();
  await toggle.click();
  await editor.getByRole("button", { name: "Update" }).click();
  await expect(firewall).toContainText("Enabled");
  expect(writes).toBe(1);
});

test("mobile topology shows the selected device above the panel and opens its IP record", async ({
  page,
}) => {
  await page.route("**/api/v1/services/lan-networks/topology", (route) =>
    route.fulfill({
      json: {
        data: {
          networks: Array.from({ length: 9 }, (_, index) => ({
            id: String(index),
            name: "Office " + index,
            mode: { t: "vlan_filtering", vid: index + 10 },
          })),
          members: [],
        },
      },
    }),
  );
  await page.route("**/api/v1/services/lan_devices", (route) =>
    route.fulfill({
      json: {
        data: Array.from({ length: 30 }, (_, index) => ({
          entry_id: "device-" + index,
          hostname: "Laptop " + index,
          iface_name: index === 29 ? "ld_sw.18" : "other",
          online: true,
          ipv6_addrs: [],
          arp_presence: [],
          last_active: 1000,
        })),
      },
    }),
  );
  await page.goto("/");
  const list = page.locator(".logical-list");
  const clients = list.getByRole("button", { name: "Show all devices" });
  const inactive = list.getByRole("button", { name: "Show inactive networks" });
  await expect(inactive).toHaveAttribute("aria-pressed", "false");
  await expect(clients).toHaveAttribute("aria-pressed", "false");
  const bounds = (await list.boundingBox())!;
  const firstButton = (await inactive.boundingBox())!;
  expect(firstButton.x - bounds.x).toBeCloseTo(2, 0);
  expect(firstButton.y - bounds.y).toBeCloseTo(2, 0);
  await expect(list.locator(".is-lan_client")).toHaveCount(0);
  await clients.click();
  await expect(list.locator(".is-lan_network")).toHaveCount(0);
  await inactive.click();
  await expect(list.locator(".is-lan_network")).toHaveCount(9);
  const device = list.locator(".is-lan_client");
  await expect(device).toHaveCount(1);
  await clients.click();
  await expect(device).toHaveCount(0);
  await page.reload();
  await expect(inactive).toHaveAttribute("aria-pressed", "true");
  await expect(clients).toHaveAttribute("aria-pressed", "false");
  await expect(list.locator(".is-lan_network")).toHaveCount(9);
  await clients.click();
  await device.click();
  const panel = page.locator(".logical-side-panel");
  await expect(panel).toContainText("Laptop 29");
  await expect(panel).toBeInViewport({ ratio: 0.99 });
  const selected = (await device.boundingBox())!;
  expect(selected.y + selected.height).toBeLessThan(
    (await panel.boundingBox())!.y,
  );
  await panel.getByRole("button", { name: "Open IP Allocation" }).click();
  const row = page.locator("tr.highlighted.expanded");
  await expect(row).toContainText("Laptop 29");
  await expect(page).toHaveURL("/network/lan-devices?entry=device-29");
  await expect(row).toBeInViewport({ ratio: 0.99 });
  await expect(row).toHaveCount(0);
  await expect(page.locator("tr.expanded")).toContainText("Laptop 29");
});

test("phone details show sensor readings and missing values without horizontal scrolling", async ({
  page,
}) => {
  await page.setViewportSize({ width: 320, height: 670 });
  await page.route("**/api/v1/system/info/interval", (route) =>
    route.fulfill({
      json: {
        data: {
          temperature_sensors: [
            {
              label: "coretemp Core 10",
              kind: "cpu_core",
              temperature: null,
              max: 43,
            },
            {
              label: "coretemp Core 2",
              kind: "cpu_core",
              temperature: 37,
              max: 41,
              critical: 95,
            },
            {
              label: "nvme Composite VeryLongModelNameForSmallDashboardCards",
              kind: "nvme",
              temperature: 53,
            },
          ],
        },
      },
    }),
  );
  await page.goto("/");
  const table = page.getByRole("table", { name: "Temperatures" });
  await expect(table).toHaveCount(0);
  await page.getByRole("button", { name: "Show details" }).click();
  await expect(table).toBeVisible();
  const rows = table.locator("tbody tr");
  await expect(rows.nth(0)).toContainText("Core 2");
  await expect(rows.nth(1).locator(".current")).toHaveText("—");
  await expect(rows.nth(2)).toContainText("53.0°C");
  expect(
    await table.evaluate(
      (el) => el.scrollWidth <= el.parentElement!.clientWidth,
    ),
  ).toBe(true);
});
