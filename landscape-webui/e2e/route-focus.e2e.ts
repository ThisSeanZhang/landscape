import type { Page } from "@playwright/test";
import { expect, test } from "./fixtures";

async function mockJobs(page: Page) {
  const jobs = Array.from({ length: 32 }, (_, index) => ({
    id: "j" + index,
    name: "Office " + index,
    zone_name: "example.org",
    provider_profile_id: "profile",
    sources:
      index === 0
        ? [
            { t: "local_wan", link_id: "fiber", family: "ipv4" },
            {
              t: "enrolled_device",
              device_id: "nas",
              wan_pd_link_id: "fiber",
              family: "ipv6",
            },
          ]
        : [],
    records: [{ name: "@", enable: true }],
  }));
  for (const [path, data] of Object.entries({
    "dns/ddns": jobs,
    "dns/ddns/tasks": [],
    "dns/ddns/status": [],
    "dns/provider_profiles": [{ id: "profile", name: "Test Provider" }],
    "services/wan-links": [
      {
        id: "fiber",
        name: "Fiber",
        attach_iface_name: "eth0",
        session: { kind: { t: "ethernet" } },
      },
    ],
    "services/ipv6pd/infos": {},
    "devices/all": [
      { id: "nas", name: "NAS", mac: "02:00:00:00:00:01", tag_ids: [] },
    ],
    "devices/tags": [],
    "services/lan/networks": [],
  })) {
    await page.route("**/api/v1/" + path, (route) =>
      route.fulfill({ json: { data } }),
    );
  }
}

test("DDNS selects the row, restores the drawer and preserves unrelated URL state", async ({
  page,
}) => {
  await mockJobs(page);
  const drawer = page.locator(".n-drawer");
  const selected = page.locator("tr[data-route-focus]");
  const path = "/domains/ddns?source=wan&job=j31#jobs";
  await page.goto(path);
  await expect(drawer).toContainText("Office 31");
  await expect(selected).toContainText("Office 31");
  await expect(selected).toBeInViewport();
  await page.reload();
  await expect(drawer).toContainText("Office 31");
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(path);
  await expect(drawer).toHaveCount(0);
  await page.getByText("Office 2", { exact: true }).click();
  await expect(drawer).toContainText("Office 2");
  await expect(page).toHaveURL(path);
  await page.reload();
  await expect(drawer).toContainText("Office 31");
});

test("invalid links give feedback after load and clear only the missing ID", async ({
  page,
}) => {
  await mockJobs(page);
  await page.goto("/domains/ddns?job=unknown&source=lan");
  await expect(page.getByText(/linked item could not be found/)).toBeVisible();
  await expect(page).toHaveURL("/domains/ddns?source=lan");
  await expect(page.locator(".n-drawer")).toHaveCount(0);
});

test("login restores the original query and hash", async ({ page }) => {
  await mockJobs(page);
  await page.route(
    "**/api/v1/dns/ddns",
    (route) =>
      route.fulfill({ status: 401, json: { message: "Login required" } }),
    { times: 1 },
  );
  await page.route("**/api/auth/login", (route) =>
    route.fulfill({ json: { data: { success: true, token: "mock" } } }),
  );
  const path = "/domains/ddns?job=j3#jobs";
  await page.goto(path);
  await expect(page).toHaveURL("/login");
  await page.locator('input[type="text"]').fill("e2e-user");
  await page.locator('input[type="password"]').fill("e2e-password");
  await page.getByRole("button", { name: "Login" }).click();
  await expect(page).toHaveURL(path);
  await expect(page.locator(".n-drawer")).toContainText("Office 3");
});

test("logical topology resolves an entry in a client group and navigates between nodes", async ({
  page,
}) => {
  const network = {
    id: "office",
    name: "Office",
    mode: { t: "vlan_filtering", vid: 10 },
  };
  const deviceId = "00000000-0000-4000-9000-000000000110";
  const services = {
    "lan-networks/topology": { networks: [network], members: [] },
    "lan/networks": [{ ...network, iface_name: "ld_sw.10", vid: 10 }],
    lan_devices: Array.from({ length: 12 }, (_, i) => ({
      entry_id: "pc/" + i,
      device_id: i === 9 ? deviceId : undefined,
      hostname: "Laptop " + i,
      iface_name: "ld_sw.10",
      online: true,
      ipv6_addrs: [],
      arp_presence: [],
      last_active: 1000,
    })),
    "wan-links": [
      {
        id: "fiber",
        name: "Fiber",
        attach_iface_name: "eth0",
        session: { kind: { t: "ethernet" } },
      },
    ],
  };
  for (const [path, data] of Object.entries(services)) {
    await page.route("**/api/v1/services/" + path, (route) =>
      route.fulfill({ json: { data } }),
    );
  }
  await page.goto("/topology/logical?entry=pc%2F9");
  const panel = page.locator(".logical-side-panel");
  await expect(panel.locator("h3")).toHaveText("Laptop 9");
  await expect(page.locator(".is-lan_clients.is-selected")).toBeVisible();
  await page.locator(".logical-node.is-lan_network").click();
  await expect(panel.locator("h3")).toContainText("Office");
  await expect(page).toHaveURL("/topology/logical?entry=pc%2F9");
  await page.reload();
  await expect(panel.locator("h3")).toHaveText("Laptop 9");
  services.lan_devices[9].entry_id = "rebuilt";
  await page.goto("/topology/logical?device_id=" + deviceId);
  await expect(panel.locator("h3")).toHaveText("Laptop 9");
  await expect(page.locator(".is-lan_clients.is-selected")).toBeVisible();
  await panel.getByRole("button", { name: "Open IP Allocation" }).click();
  await expect(page).toHaveURL("/network/lan-devices?device_id=" + deviceId);
  const target = page.locator("tr[data-route-focus]");
  await expect(target).toContainText("Laptop 9");
  services.lan_devices[9].entry_id = "rebuilt-again";
  await page.setViewportSize({ width: 390, height: 844 });
  await page.reload();
  await expect(target).toHaveClass(/expanded/);
  await expect(target).toContainText("Laptop 9");
  await page.goto("/topology/logical?link=fiber");
  await expect(panel).toContainText("Fiber");
  await page.keyboard.press("Escape");
  await expect(panel).toHaveCount(0);
  await expect(page).toHaveURL("/topology/logical?link=fiber");
});

test("a LAN route link activates its tab and highlights the matching row", async ({
  page,
}) => {
  await page.route("**/api/v1/services/routing/status", (route) =>
    route.fulfill({
      json: {
        data: {
          ipv4_lan: [
            {
              owner: "office",
              info: {
                iface_name: "lan0",
                iface_ip: "192.0.2.1",
                prefix: 24,
                mode: "Reachable",
              },
            },
          ],
          ipv6_lan: [],
          ipv4_wan: [],
          ipv6_wan: [],
        },
      },
    }),
  );
  await page.goto("/network/routes?lan4=office");
  await expect(page.locator("[data-route-focus]")).toBeInViewport();
  await expect(page.locator("[data-route-focus]")).toContainText("lan0");
});

test("container network focus opens the corresponding tab", async ({
  page,
}) => {
  for (const [path, data] of Object.entries({
    "system/info/capabilities": ["container"],
    "container/containers": [],
    "container/images": [],
    "container/images/tasks": [],
    "container/networks": [
      {
        id: "net-1",
        name: "Staging",
        bridge_name: "test",
        gateway: "192.0.2.1",
        prefix: 24,
      },
    ],
  }))
    await page.route("**/api/v1/" + path, (route) =>
      route.fulfill({ json: { data } }),
    );
  await page.goto("/container?network=net-1");
  await expect(page.locator("[data-route-focus]")).toContainText("Staging");
  await expect(page.locator("[data-route-focus]")).toBeInViewport();
});

test("refreshing a selected card does not reset scroll or invoke an action", async ({
  page,
}) => {
  let revision = 0;
  await page.route("**/api/v1/devices/all", (route) =>
    route.fulfill({
      json: {
        data: Array.from({ length: 48 }, (_, i) => ({
          id: "device-" + i,
          name: "Device " + i + " revision " + revision,
          mac: "02:00:00:00:00:" + i.toString(16).padStart(2, "0"),
          tag_ids: [],
        })),
      },
    }),
  );
  for (const path of ["devices/tags", "services/lan/networks"]) {
    await page.route("**/api/v1/" + path, (route) =>
      route.fulfill({ json: { data: [] } }),
    );
  }
  await page.goto("/mac-binding");
  const historyLength = await page.evaluate(() => history.length);
  await page.getByText("Device 0 revision 0", { exact: true }).click();
  await expect(page).toHaveURL("/mac-binding");
  await expect(
    page.locator("[data-route-focus], [data-route-item]"),
  ).toHaveCount(0);
  expect(await page.evaluate(() => history.length)).toBe(historyLength);
  await page.goto("/mac-binding?id=device-47");
  const target = page.locator("[data-route-focus]");
  await expect(target).toBeInViewport();
  await expect(target).toContainText("Device 47 revision 0");
  revision++;
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(target).toContainText("Device 47 revision 1");
  await expect(target).not.toBeInViewport();
  await page.getByText("Device 0 revision 1", { exact: true }).click();
  await expect(page).toHaveURL("/mac-binding?id=device-47");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(target).toContainText("Device 47 revision 1");
  await page.goBack();
  await expect(page).toHaveURL("/mac-binding");
});

test("a pinned tab restores the incoming topology link after local selection changes", async ({
  page,
}) => {
  await page.goto("/topology/logical?node=router-core");
  const tab = page.locator(".app-header .n-tag").first();
  await tab.locator(".n-icon").first().click();
  await expect(page.locator(".logical-side-panel")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.locator(".logical-side-panel")).toHaveCount(0);
  await expect(page).toHaveURL("/topology/logical?node=router-core");
  await page.goto("/about");
  await tab.click();
  await expect(page).toHaveURL("/topology/logical?node=router-core");
  await expect(page.locator(".logical-side-panel")).toBeVisible();
});

test("DDNS links to its provider, WAN and enrolled source device", async ({
  page,
}) => {
  await mockJobs(page);
  await page.goto("/domains/ddns?job=j0");
  for (const container of [
    page.locator(".n-drawer"),
    page.locator("tr[data-route-focus]"),
  ]) {
    await expect(
      container.getByRole("link", {
        name: "Test Provider",
        includeHidden: true,
      }),
    ).toHaveAttribute("href", "/domains/dns-providers?id=profile");
    await expect(
      container.locator('a[href="/topology/physical?link=fiber"]'),
    ).toHaveCount(2);
    await expect(
      container.getByRole("link", { name: "NAS", includeHidden: true }),
    ).toHaveAttribute("href", "/mac-binding?id=nas");
  }
  await page.locator(".n-drawer").getByRole("link", { name: "NAS" }).click();
  await expect(page.locator("[data-route-focus]")).toContainText("NAS");
  await page.goBack();
  await expect(page.locator(".n-drawer")).toContainText("Office 0");
});

test("Flow create opens from a URL or locally without writing to history or submitting on navigation", async ({
  page,
}) => {
  const writes: string[] = [];
  await page.route("**/api/v1/flow/rules", (route) => {
    if (route.request().method() !== "GET")
      writes.push(route.request().method());
    return route.fulfill({ json: { data: [] } });
  });
  const name = page.getByPlaceholder(/Optional; the remark/);
  const path = "/flow?source=guide&action=create#rules";
  await page.goto(path);
  await expect(name).toBeVisible();
  await name.fill("Unsubmitted");
  await page.reload();
  await expect(name).toHaveValue("");
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(name).toHaveCount(0);
  await expect(page).toHaveURL(path);
  await page.goto("/flow?source=guide#rules");
  await page.getByRole("button", { name: "Create a new Flow" }).click();
  await expect(name).toBeVisible();
  await expect(page).toHaveURL("/flow?source=guide#rules");
  expect(writes).toEqual([]);
  await page
    .getByRole("dialog")
    .locator(".n-input-number input")
    .first()
    .fill("42");
  await name.fill("Office");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page).toHaveURL("/flow?source=guide#rules");
  await expect(name).toHaveCount(0);
  await page.goto("/flow?action=delete");
  await expect(
    page.getByRole("button", { name: "Create a new Flow" }),
  ).toBeVisible();
  await expect(name).toHaveCount(0);
  expect(writes).toEqual(["POST"]);
});

test("ACME certificate details link to the account used for issuance", async ({
  page,
}) => {
  const account = { id: "work", name: "Office ACME", status: "registered" };
  for (const [path, data] of Object.entries({
    "cert/certs": [
      {
        id: "order",
        name: "Website",
        status: "pending",
        domains: ["example.org"],
        cert_type: { t: "acme", account_id: account.id },
      },
    ],
    "cert/certs/tasks": [],
    "cert/accounts/work": account,
  }))
    await page.route("**/api/v1/" + path, (route) =>
      route.fulfill({ json: { data } }),
    );
  await page.goto("/domains/certs?id=order");
  await expect(page.getByRole("link", { name: account.name })).toHaveAttribute(
    "href",
    "/domains/cert-accounts?id=work",
  );
});

test("IPv6 delegated prefix links to its physical WAN", async ({ page }) => {
  await page.route("**/api/v1/services/wan-links", (route) =>
    route.fulfill({
      json: {
        data: [
          {
            id: "fiber",
            name: "Fiber",
            attach_iface_name: "eth0",
            session: { kind: { t: "ethernet" } },
          },
        ],
      },
    }),
  );
  await page.route("**/api/v1/services/ipv6pd/prefix-status", (route) =>
    route.fulfill({
      json: {
        data: {
          fiber: {
            meets_expected_pd_len: true,
            actual_prefix: {
              prefix_ip: "2001:db8::",
              prefix_len: 56,
              last_update_time: Date.now(),
              valid_lifetime: 3600,
              preferred_lifetime: 1800,
            },
          },
        },
      },
    }),
  );
  await page.goto("/network/ipv6-pd?link=fiber");
  await expect(
    page.locator("[data-route-focus]").getByRole("link", { name: "Fiber" }),
  ).toHaveAttribute("href", "/topology/physical?link=fiber");
});

test("DHCP warnings link each invalid binding to the corresponding device", async ({
  page,
}) => {
  const network = {
    id: "office",
    name: "Office",
    mode: { t: "vlan_filtering", vid: 10 },
  };
  const devices = ["nas", "printer"].map((name, index) => ({
    id: name,
    name,
    mac: "02:00:00:00:00:0" + index,
    tag_ids: [],
  }));
  for (const [path, data] of Object.entries({
    "services/lan-networks/topology": { networks: [network], members: [] },
    "services/lan-networks/status": {
      svis: [{ vid: 10, ifindex: 10, up: true }],
      ifaces: [],
      missing_ifaces: [],
    },
    "services/lan/networks": [{ ...network, iface_name: "ld_sw.10", vid: 10 }],
    "services/dhcp_v4/status": { office: { t: "running" } },
    "services/dhcp_v4/office": {
      enable: true,
      lan_network_id: "office",
      config: {
        server_ip_addr: "192.168.5.1",
        network_mask: 24,
        ip_range_start: "192.168.5.2",
        ip_range_end: "192.168.5.255",
        address_lease_time: null,
      },
    },
    "devices/check_invalid/office": devices,
    "devices/all": devices,
    "devices/tags": [],
  }))
    await page.route("**/api/v1/" + path, (route) =>
      route.fulfill({ json: { data } }),
    );
  await page.goto("/topology/physical?lan=office");
  await page
    .getByRole("button", { name: /DHCPv4/ })
    .first()
    .click();
  await page.getByRole("button", { name: "Update", exact: true }).click();
  const warning = page.locator(".n-notification");
  for (const device of devices)
    await expect(
      warning.getByRole("link", { name: new RegExp(device.name) }),
    ).toHaveAttribute("href", "/mac-binding?id=" + device.id);
  await warning.getByRole("link", { name: /printer/ }).click();
  await expect(page.locator("[data-route-focus]")).toContainText("printer");
});
