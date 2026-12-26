import { expect, test } from "./fixtures";

import type { Page } from "@playwright/test";
import type {
  PortalProfile,
  WanLinkPortalConfig,
} from "@landscape-router/types/api/schemas";

async function mockNic(
  page: Page,
  zone = "wan",
  withVlan = false,
  controllerId?: number,
  pppIndex?: () => number | undefined,
) {
  const vlan = {
    config: {
      name: "guest",
      create_dev_type: { t: "vlan", parent_iface_name: "eth0", vlan_id: 100 },
      zone_type: "wan",
      enable_in_boot: true,
      wifi_mode: "undefined",
    },
    status: {
      iface_name: "guest",
      index: 5,
      dev_kind: "vlan",
      dev_type: "ethernet",
      dev_status: { t: "up" },
      carrier: true,
      is_wireless: false,
    },
  };
  await page.route("**/api/v1/interfaces/all", (route) =>
    route.fulfill({
      json: {
        data: {
          managed: [
            {
              config: {
                name: "eth0",
                create_dev_type: { t: "no_need_to_create" },
                zone_type: zone,
                enable_in_boot: true,
                wifi_mode: "undefined",
              },
              status: {
                iface_name: "eth0",
                index: 4,
                controller_id: controllerId,
                dev_kind: "unknow",
                dev_type: "ethernet",
                dev_status: { t: "up" },
                carrier: true,
                is_wireless: false,
              },
            },
            ...(withVlan ? [vlan] : []),
          ],
          unmanaged: pppIndex?.()
            ? [
                {
                  status: {
                    iface_name: "ppp0",
                    index: pppIndex(),
                    dev_type: "ppp",
                    dev_kind: "unknow",
                    dev_status: { t: "up" },
                    carrier: true,
                    is_wireless: false,
                  },
                },
              ]
            : [],
        },
      },
    }),
  );
}

async function expectLinkSettings(page: Page) {
  const settings = page.getByRole("region", { name: "Link settings" });
  const names = [
    "Access and IP Settings",
    "Portal authentication",
    "Health Check",
    "MSS Clamp",
    "NAT",
    "Firewall",
  ];
  await expect(settings.getByRole("button")).toHaveCount(names.length);
  for (const name of names) {
    await expect(
      settings.getByRole("button", { name, exact: true }),
    ).toBeVisible();
  }
  return settings;
}

test("a VLAN interface creates a direct link without another tag selector", async ({
  page,
}) => {
  await mockNic(page, "undefined", true);
  let saved: { vlan?: { t: string } } | undefined;
  await page.route("**/api/v1/services/wan-links", (route) => {
    if (route.request().method() === "POST") {
      saved = { ...route.request().postDataJSON(), id: "direct", update_at: 1 };
      return route.fulfill({ json: { data: saved } });
    }
    return route.fulfill({ json: { data: saved ? [saved] : [] } });
  });
  await page.goto("/topology/physical");
  await page
    .locator(".tree-row.is-child")
    .filter({ hasText: "guest" })
    .getByTitle("Create sub-interface / config")
    .click();
  await page.getByText("New WAN Link", { exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByTestId("wan-access")).toBeVisible();
  await expect(dialog.getByTestId("wan-vlan-mode")).toHaveCount(0);
  await dialog.getByRole("button", { name: "Create", exact: true }).click();
  await expect(page.locator('[data-wan-id="direct"]')).toBeVisible();
  expect(saved).toMatchObject({
    attach_iface_name: "guest",
    session: { kind: { t: "ethernet" } },
  });
  expect(saved?.vlan?.t ?? "none").toBe("none");
});

test("an existing nested VLAN needs explicit removal before saving", async ({
  page,
}) => {
  await mockNic(page, "undefined", true);
  const endpoint = "**/api/v1/services/wan-links";
  const link = {
    id: "legacy",
    name: "Legacy",
    attach_iface_name: "guest",
    session: {
      kind: { t: "ethernet" },
      v4: { enable: true, model: { t: "dhcp_client" } },
    },
    vlan: { t: "single", vid: 41, pcp: 0 },
    update_at: 1,
  };
  await page.route(endpoint, (route) =>
    route.fulfill({ json: { data: [link] } }),
  );
  await page.route(endpoint + "/legacy", (route) => {
    Object.assign(link, route.request().postDataJSON());
    return route.fulfill({ json: { data: link } });
  });
  await page.goto("/topology/physical");
  const row = page.locator('[data-wan-id="legacy"]');
  await row.click();
  await page.getByRole("button", { name: "Access and IP Settings" }).click();
  const dialog = page.getByRole("dialog");
  const save = dialog.getByRole("button", { name: "Update", exact: true });
  await expect(save).toBeDisabled();
  await dialog.getByRole("button", { name: "Remove extra tags" }).click();
  await save.click();
  await expect(row).toContainText("Untagged");
  expect(link.vlan).toEqual({ t: "none" });
});

test("manage tagged links independently on a shared WAN interface", async ({
  page,
}) => {
  await mockNic(page);
  const endpoint = "**/api/v1/services/wan-links";
  const primary = {
    id: "first",
    name: "Primary",
    attach_iface_name: "eth0",
    session: {
      kind: { t: "ethernet" },
      v4: { enable: true, model: { t: "dhcp_client" } },
    },
    update_at: 1,
  };
  const links = new Map([[primary.id, primary]]);
  await page.route(endpoint, (route) => {
    if (route.request().method() === "POST") {
      const data = {
        ...route.request().postDataJSON(),
        id: "second",
        update_at: 2,
      };
      links.set(data.id, data);
      return route.fulfill({ json: { data } });
    }
    return route.fulfill({ json: { data: [...links.values()] } });
  });
  await page.route(endpoint + "/second", (route) => {
    if (route.request().method() === "DELETE") {
      links.delete("second");
      return route.fulfill({ json: { data: null } });
    }
    const data = route.request().postDataJSON();
    links.set("second", data);
    return route.fulfill({ json: { data } });
  });
  await page.goto("/topology/physical");
  const first = page.locator('[data-wan-id="first"]');
  const second = page.locator('[data-wan-id="second"]');
  await expect(first).toContainText("Untagged");
  const parent = page
    .locator(".tree-row:not(.is-child)")
    .filter({ hasText: "eth0" });
  await expect(parent.locator(".service-pill")).toHaveText(["WR"]);
  await expect(first.locator(".service-pill")).toHaveText([
    "IPv4",
    "IPv6-PD",
    "MSS",
    "HC",
    "NAT",
    "FW",
  ]);
  await parent.getByTitle("Create sub-interface / config").click();
  await page.getByText("New WAN Link", { exact: true }).click();
  const dialog = page.getByRole("dialog");
  const create = dialog.getByRole("button", { name: "Create", exact: true });
  await expect(dialog.getByText(/already uses these tags/)).toBeVisible();
  await expect(create).toBeDisabled();
  await dialog.getByLabel("Link name", { exact: true }).fill("Backup");
  await page.getByTestId("wan-access").click();
  await page.getByText("PPPoE (Native)", { exact: true }).last().click();
  await expect(dialog.getByText(/cannot share an interface/)).toBeVisible();
  await page.getByTestId("wan-access").click();
  await page.getByText("DHCP Client", { exact: true }).last().click();
  await page.getByTestId("wan-vlan-mode").click();
  await page.getByText("QinQ", { exact: true }).last().click();
  await dialog.getByLabel("S-VID", { exact: true }).fill("100");
  await dialog.getByLabel("C-VID", { exact: true }).fill("41");
  await dialog.getByLabel("C-PCP", { exact: true }).fill("4");
  await create.click();
  await expect(second).toContainText("QinQ 100 / 41");
  expect(links.get("second")).toMatchObject({
    name: "Backup",
    vlan: { t: "qinq", s_vid: 100, c_vid: 41, c_pcp: 4, outer_tpid: 0x88a8 },
  });
  await second.getByText("FW", { exact: true }).click();
  await dialog.getByRole("switch", { name: "Enable", exact: true }).click();
  await dialog.getByRole("button", { name: "Update" }).click();
  await expect(dialog).toHaveCount(0);
  expect(links.get("second")).toMatchObject({
    firewall: { enable: true },
    vlan: { c_vid: 41 },
  });
  await second.getByText("Backup", { exact: true }).click();
  const settings = await expectLinkSettings(page);
  await settings
    .getByRole("button", { name: "Access and IP Settings" })
    .click();
  await expect(dialog.getByLabel("C-PCP", { exact: true })).toHaveValue("4");
  await dialog.getByLabel("Link name", { exact: true }).fill("Backup 2");
  await dialog.getByRole("button", { name: "Update" }).click();
  await expect(second).toContainText("Backup 2");
  await second.getByRole("button", { name: "Delete" }).click();
  await page.locator(".n-popconfirm .n-button--error-type").click();
  await expect(second).toHaveCount(0);
  await expect(first).toBeVisible();
  expect([...links.values()]).toEqual([primary]);
});

test("create a single-tag native PPPoE link and switch it to static IP on mobile", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mockNic(page);
  const endpoint = "**/api/v1/services/wan-links";
  let payload: unknown;
  await page.route(endpoint, (route) => {
    if (route.request().method() === "POST") {
      payload = { ...route.request().postDataJSON(), id: "dial", update_at: 1 };
      return route.fulfill({ json: { data: payload } });
    }
    return route.fulfill({ json: { data: payload ? [payload] : [] } });
  });
  await page.route(endpoint + "/dial", (route) => {
    payload = route.request().postDataJSON();
    return route.fulfill({ json: { data: payload } });
  });
  await page.goto("/topology/physical");
  await page.getByTitle("Create sub-interface / config").click();
  await page.getByText("New WAN Link", { exact: true }).click();
  const dialog = page.getByRole("dialog");
  await page.getByTestId("wan-access").click();
  await page.getByText("PPPoE (Native)", { exact: true }).last().click();
  await page.getByTestId("wan-vlan-mode").click();
  await page.getByText("802.1Q", { exact: true }).last().click();
  const vid = dialog.getByLabel("VLAN ID", { exact: true });
  await vid.fill("4095");
  await vid.blur();
  const create = dialog.getByRole("button", { name: "Create", exact: true });
  await expect(create).toBeDisabled();
  await vid.fill("41");
  await dialog.getByLabel("Username", { exact: true }).fill("isp");
  await dialog.getByLabel("Password", { exact: true }).fill("test");
  await expect(create).toBeInViewport();
  await create.click();
  const link = page.locator('[data-wan-id="dial"]');
  await expect(link).toContainText("VLAN 41");
  expect(payload).toMatchObject({
    session: {
      kind: { t: "pppoe_native", username: "isp" },
      v4: { model: { t: "ipcp" } },
    },
    vlan: { t: "single", vid: 41, pcp: 0 },
  });
  await page.getByRole("button", { name: "Close", exact: true }).last().click();
  await link.getByText("IPv6-PD", { exact: true }).click();
  await expect(dialog.getByRole("switch", { name: "IPv6" })).toBeInViewport();
  await page.getByTestId("wan-access").click();
  await page.getByText("Static IP", { exact: true }).last().click();
  await dialog.getByPlaceholder("IPv4").first().fill("192.0.2.10");
  await dialog.getByRole("button", { name: "Update" }).click();
  await expect(link).toContainText("Static IP");
  expect(payload).toMatchObject({
    id: "dial",
    session: {
      kind: { t: "ethernet" },
      v4: { model: { t: "static", ipv4: "192.0.2.10" } },
    },
    vlan: { t: "single", vid: 41 },
  });
});

async function openZone(page: Page) {
  await page.goto("/topology/physical?iface=eth0");
  await page.getByTestId("topology-detail-4-action-change_zone").click();
  return page.getByRole("dialog").filter({ hasText: "Change Interface Zone" });
}

for (const zone of ["undefined", "lan"]) {
  test(`standalone VLAN creation is available in zone ${zone}`, async ({
    page,
  }) => {
    const active = zone === "lan";
    await mockNic(page, zone, false, active ? 8 : undefined);
    const topology = active
      ? {
          networks: [
            {
              id: "office",
              name: "Office",
              mode: { t: "vlan_filtering", vid: 24 },
            },
          ],
          members: [
            { lan_network_id: "office", iface_name: "eth0", tagged: false },
          ],
        }
      : { networks: [], members: [] };
    await page.route("**/api/v1/services/lan-networks/topology", (r) =>
      r.fulfill({ json: { data: topology } }),
    );
    await page.route("**/api/v1/interfaces/vlan", (route) =>
      route.fulfill({ json: { data: null } }),
    );
    await page.goto("/topology/physical");
    await page.getByTitle("Create sub-interface / config").click();
    await page.getByText("New VLAN Interface", { exact: true }).click();
    const dialog = page
      .getByRole("dialog")
      .filter({ hasText: "Create VLAN Interface" });
    const pending = page.waitForRequest("**/api/v1/interfaces/vlan");
    await dialog.getByRole("button", { name: "Create", exact: true }).click();
    expect((await pending).postDataJSON()).toMatchObject({
      parent_iface_name: "eth0",
      vlan_id: 100,
    });
  });
}

test("VLAN parents can switch to LAN but must remove children before switching to WAN", async ({
  page,
}) => {
  await mockNic(page, "undefined", true);
  await page.route("**/api/v1/services/wan-links", (r) =>
    r.fulfill({ json: { data: [] } }),
  );
  await page.route("**/api/v1/services/lan-networks/topology", (r) =>
    r.fulfill({ json: { data: { networks: [], members: [] } } }),
  );
  const modal = await openZone(page);
  const confirm = modal.getByRole("button", { name: "Confirm", exact: true });
  await modal.getByText("WAN", { exact: true }).click();
  await expect(modal).toContainText("Remove these VLAN interfaces");
  await expect(modal).not.toContainText("Changing zones removes");
  await expect(modal).toContainText("guest");
  await expect(confirm).toBeDisabled();
  await modal.getByText("LAN", { exact: true }).click();
  await expect(modal).toContainText("VLAN interfaces and settings to keep");
  await expect(modal).toContainText("guest");
  await expect(confirm).toBeEnabled();
});

test("an office bridge member cannot create a standalone VLAN", async ({
  page,
}) => {
  await mockNic(page, "lan", false, 8);
  await page.route("**/api/v1/services/lan-networks/topology", (r) =>
    r.fulfill({
      json: {
        data: {
          networks: [
            {
              id: "office",
              name: "Office",
              mode: {
                t: "interface",
                iface_name: "office",
                create_bridge: true,
              },
            },
          ],
          members: [
            { lan_network_id: "office", iface_name: "eth0", tagged: false },
          ],
        },
      },
    }),
  );
  await page.goto("/topology/physical?iface=eth0");
  await page.getByTitle("Create sub-interface / config").first().click();
  await expect(page.getByText(/detach from the bridge first/)).toBeVisible();
});

test("the WAN menu disables standalone VLAN creation", async ({ page }) => {
  await mockNic(page, "wan");
  await page.goto("/topology/physical");
  await page.getByTitle("Create sub-interface / config").click();
  const entry = page.getByText(/requires LAN or Unassigned/);
  await expect(entry).toBeVisible();
  await expect(
    entry
      .locator("xpath=ancestor::*[contains(@class, 'n-dropdown-option-body')]")
      .last(),
  ).toHaveClass(/disabled/);
});

test("unchanged zones and WAN links in use cannot be removed", async ({
  page,
}) => {
  await mockNic(page);
  const link = {
    name: "Office fiber",
    id: "fiber",
    attach_iface_name: "eth0",
    session: {
      kind: { t: "ethernet" },
      v4: { enable: true, model: { t: "dhcp_client" } },
    },
  };
  const api: Record<string, unknown> = {
    "services/wan-links": [link],
    "services/wan-link-shapers": [{ link_id: "fiber" }],
    "services/lan_ipv6": [],
    "services/lan-networks/topology": { networks: [], members: [] },
    "flow/rules": [
      {
        flow_id: 2,
        name: "Staff",
        flow_targets: [{ target: { t: "interface", link_id: "fiber" } }],
      },
    ],
    "dns/ddns": [
      {
        id: "public",
        name: "Public DNS",
        sources: [{ t: "enrolled_device", wan_pd_link_id: "fiber" }],
      },
    ],
    "nat/static_mappings/v4": [{ wan_link_id: "other", name: "Unrelated" }],
    "nat/static_mappings/v6": [
      { id: "camera", wan_link_id: "fiber", name: "Camera" },
    ],
  };
  for (const [path, data] of Object.entries(api))
    await page.route("**/api/v1/" + path, (r) => r.fulfill({ json: { data } }));
  const modal = await openZone(page);
  const confirm = modal.getByRole("button", { name: "Confirm", exact: true });
  await expect(confirm).toBeDisabled();
  await modal.getByText("LAN", { exact: true }).click();
  await expect(modal).toContainText("Office fiber");
  await expect(modal).toContainText("Staff");
  await expect(modal).toContainText("Public DNS");
  await expect(modal).toContainText("Camera");
  for (const [name, href] of [
    ["Staff", "/flow?flow_id=2"],
    ["Includes traffic shaping", "/flow?shaper=fiber"],
    ["Public DNS", "/domains/ddns?job=public"],
    ["Camera", "/firewall-nat/nat/v6?id=camera"],
  ]) {
    await expect(
      modal.getByRole("link", { name: new RegExp(name) }),
    ).toHaveAttribute("href", href);
  }
  await expect(modal).not.toContainText("Unrelated");
  await expect(confirm).toBeDisabled();
  await modal.getByRole("button", { name: "Cancel" }).click();
  await page
    .locator('[data-wan-id="fiber"]')
    .getByRole("button", { name: "Delete", exact: true })
    .click();
  const prompt = page.locator(".n-popconfirm");
  await expect(prompt).toContainText("Staff");
  await expect(prompt.getByRole("button").last()).toBeDisabled();
});

test("LAN IPv6 PD alone blocks WAN deletion and zone changes until reassigned", async ({
  page,
}) => {
  await mockNic(page);
  const api: Record<string, unknown> = {
    "services/wan-links": [
      {
        name: "Office fiber",
        id: "fiber",
        attach_iface_name: "eth0",
        session: { kind: { t: "ethernet" } },
      },
    ],
    "services/lan-networks/topology": {
      networks: [
        {
          id: "office",
          name: "Office",
          mode: { t: "vlan_filtering", vid: 24 },
        },
      ],
      members: [],
    },
    "flow/rules": [],
    "dns/ddns": [],
    "nat/static_mappings/v4": [],
    "nat/static_mappings/v6": [],
    "services/wan-link-shapers": [],
  };
  for (const [path, data] of Object.entries(api))
    await page.route("**/api/v1/" + path, (r) => r.fulfill({ json: { data } }));
  let parent = "fiber";
  await page.route("**/api/v1/services/lan_ipv6", (r) =>
    r.fulfill({
      json: {
        data: [
          {
            lan_network_id: "office",
            enable: false,
            config: {
              prefix_groups: [
                { parent: { t: "static", base_prefix: "fd00::" } },
                { parent: { t: "pd", link_id: parent } },
                { parent: { t: "pd", link_id: parent } },
              ],
            },
          },
        ],
      },
    }),
  );

  const modal = await openZone(page);
  await modal.getByText("LAN", { exact: true }).click();
  const name = "LAN IPv6 PD · Office";
  await expect(modal.getByRole("link", { name })).toBeVisible();
  await expect(
    modal.getByRole("button", { name: "Confirm", exact: true }),
  ).toBeDisabled();
  await modal.getByRole("button", { name: "Cancel" }).click();
  const remove = page
    .locator('[data-wan-id="fiber"]')
    .getByRole("button", { name: "Delete", exact: true });
  await remove.click();
  const prompt = page.locator(".n-popconfirm");
  const dependency = prompt.getByRole("link", { name });
  await expect(dependency).toBeVisible();
  await expect(prompt.getByRole("button").last()).toBeDisabled();
  await dependency.click();
  await expect(prompt).not.toBeVisible();
  await expect(page.locator(".editor")).toContainText("Office");

  parent = "backup";
  await page.goto("/topology/physical?iface=eth0");
  await remove.click();
  await expect(prompt.getByRole("button").last()).toBeEnabled();
  await expect(prompt).not.toContainText(name);
});

test("WAN conversion lists existing LAN membership and links to the LAN", async ({
  page,
}) => {
  await mockNic(page, "lan");
  await page.route("**/api/v1/services/wan-links", (r) =>
    r.fulfill({ json: { data: [] } }),
  );
  await page.route("**/api/v1/services/lan-networks/topology", (r) =>
    r.fulfill({
      json: {
        data: {
          networks: [
            {
              id: "office",
              name: "Office",
              mode: { t: "vlan_filtering", vid: 24 },
            },
          ],
          members: [
            { lan_network_id: "office", iface_name: "eth0", tagged: true },
          ],
        },
      },
    }),
  );
  const modal = await openZone(page);
  await modal.getByText("WAN", { exact: true }).click();
  await expect(
    modal.getByRole("button", { name: "Confirm", exact: true }),
  ).toBeDisabled();
  await modal.getByText("Unassigned", { exact: true }).click();
  const lan = modal.getByRole("link", { name: /Office.*VLAN 24.*Tagged/ });
  await expect(lan).toBeVisible();
  await expect(
    modal.getByRole("button", { name: "Confirm", exact: true }),
  ).toBeDisabled();
  await lan.click();
  await expect(page.locator(".editor")).toContainText("Office");
});

test("a free port can change zones once after the preview succeeds", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mockNic(page, "lan");
  await page.route("**/api/v1/services/wan-links", (r) =>
    r.fulfill({ json: { data: [] } }),
  );
  await page.route("**/api/v1/services/lan-networks/topology", (r) =>
    r.fulfill({ json: { data: { networks: [], members: [] } } }),
  );
  await page.route("**/api/v1/services/client/caller", (r) =>
    r.fulfill({ json: { data: { iface_name: "other" } } }),
  );
  const changes: unknown[] = [];
  await page.route("**/api/v1/interfaces/zone", (r) => {
    changes.push(r.request().postDataJSON());
    return r.fulfill({ json: { data: null } });
  });
  await page.goto("/topology/physical?iface=eth0");
  const drawer = page.getByTestId("topology-detail-4");
  await drawer
    .locator(".topology-detail__title-actions button")
    .first()
    .click();
  await page.getByText("Change zone", { exact: true }).click();
  const modal = page
    .getByRole("dialog")
    .filter({ hasText: "Change Interface Zone" })
    .last();
  await modal.getByText("WAN", { exact: true }).click();
  const confirm = modal.getByRole("button", { name: "Confirm", exact: true });
  await expect(confirm).toBeInViewport();
  await confirm.click();
  await expect
    .poll(() => changes)
    .toEqual([{ iface_name: "eth0", zone: "wan" }]);
});

test("adding another WAN link to a native carrier defaults to native PPPoE", async ({
  page,
}) => {
  await mockNic(page);
  const first = {
    id: "first",
    attach_iface_name: "eth0",
    link_chain_id: 1,
    session: {
      kind: {
        t: "pppoe_native",
        username: "first",
        password: "test",
        requested_mru: 1492,
      },
      v4: { enable: true, model: { t: "ipcp", default_router: true } },
    },
  };
  let saved: unknown;
  await page.route("**/api/v1/services/wan-links", (route) => {
    if (route.request().method() === "POST") {
      saved = {
        ...route.request().postDataJSON(),
        id: "second",
        link_chain_id: 2,
        update_at: 1,
      };
      return route.fulfill({ json: { data: saved } });
    }
    return route.fulfill({ json: { data: saved ? [first, saved] : [first] } });
  });
  await page.goto("/topology/physical");
  await expect(page.locator('[data-wan-id="first"]')).toBeVisible();
  await page.getByTitle("Create sub-interface / config").click();
  await page.getByText("New WAN Link", { exact: true }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Username", { exact: true }).fill("second");
  await dialog.getByLabel("Password", { exact: true }).fill("test");
  await dialog.getByRole("button", { name: "Create", exact: true }).click();
  await expect(page.locator('[data-wan-id="second"]')).toBeVisible();
  await expect(page.locator('[data-wan-id="first"]')).toBeVisible();
  expect(saved).toMatchObject({
    session: { kind: { t: "pppoe_native", username: "second" } },
    attach_iface_name: "eth0",
  });
});

test("native PPPoE includes IPv4 and exposes an optional IPv6 PD switch", async ({
  page,
}) => {
  await mockNic(page);
  let saved: object | undefined;
  await page.route("**/api/v1/services/wan-links", (route) => {
    if (route.request().method() === "POST") {
      saved = { ...route.request().postDataJSON(), id: "v6", update_at: 1 };
      return route.fulfill({ json: { data: saved } });
    }
    return route.fulfill({ json: { data: saved ? [saved] : [] } });
  });
  await page.goto("/topology/physical");
  await page.getByTitle("Create sub-interface / config").click();
  await page.getByText("New WAN Link", { exact: true }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByTestId("wan-access").click();
  await page.getByText("PPPoE (Native)", { exact: true }).last().click();
  await dialog.getByLabel("Username", { exact: true }).fill("isp");
  await dialog.getByLabel("Password", { exact: true }).fill("test");
  await expect(dialog.getByRole("switch", { name: "IPv4" })).toHaveCount(0);
  await expect(
    dialog.getByRole("switch", { name: "Enable PPP dialing" }),
  ).toBeChecked();
  await dialog.getByRole("switch", { name: "IPv6" }).click();
  await dialog.getByRole("checkbox").last().click();
  await dialog.getByRole("button", { name: "Create", exact: true }).click();
  await expect(page.locator('[data-wan-id="v6"]')).toBeVisible();
  expect(saved).toMatchObject({
    session: {
      kind: { t: "pppoe_native", username: "isp" },
      v4: { enable: true, model: { t: "ipcp", default_router: false } },
      pd: {
        enable: true,
        default_router: true,
        expected_pd_len: 60,
        mac: expect.stringMatching(/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i),
      },
    },
  });
});

test("Ethernet supports IPv6 PD without IPv4", async ({ page }) => {
  await mockNic(page);
  let saved: object | undefined;
  await page.route("**/api/v1/services/wan-links", (route) => {
    if (route.request().method() === "POST") {
      saved = { ...route.request().postDataJSON(), id: "only6", update_at: 1 };
      return route.fulfill({ json: { data: saved } });
    }
    return route.fulfill({ json: { data: saved ? [saved] : [] } });
  });
  await page.goto("/topology/physical");
  await page.getByTitle("Create sub-interface / config").click();
  await page.getByText("New WAN Link", { exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(
    dialog.getByRole("switch", { name: "Enable PPP dialing" }),
  ).toHaveCount(0);
  await dialog.getByRole("switch", { name: "IPv4" }).click();
  await dialog.getByRole("switch", { name: "IPv6" }).click();
  await dialog.getByRole("button", { name: "Create", exact: true }).click();
  await expect(page.locator('[data-wan-id="only6"]')).toBeVisible();
  expect(saved).toMatchObject({
    session: {
      kind: { t: "ethernet" },
      v4: { enable: false },
      pd: { enable: true },
    },
  });
});

test("disabled address settings keep invalid fields visible until corrected", async ({
  page,
}) => {
  await mockNic(page);
  await page.route("**/api/v1/services/wan-links", (route) =>
    route.fulfill({ json: { data: [] } }),
  );
  await page.goto("/topology/physical");
  await page.getByTitle("Create sub-interface / config").click();
  await page.getByText("New WAN Link", { exact: true }).click();
  const dialog = page.getByRole("dialog");
  const save = dialog.getByRole("button", { name: "Create", exact: true });
  await dialog.getByTestId("wan-access").click();
  await page.getByText("Static IP", { exact: true }).last().click();
  const address = dialog.getByPlaceholder("IPv4").first();
  await address.fill("999.1.1.1");
  await dialog.getByRole("switch", { name: "IPv4" }).click();
  await expect(save).toBeDisabled();
  await expect(address).toBeVisible();
  await address.fill("192.0.2.12");
  await expect(save).toBeEnabled();
  const pd = dialog.getByRole("switch", { name: "IPv6" });
  await pd.click();
  const mac = dialog.getByLabel("DHCPv6-PD MAC");
  await mac.fill("ab:cd");
  await pd.click();
  await expect(save).toBeDisabled();
  await expect(mac).toBeVisible();
  await mac.fill("02:00:00:00:00:01");
  await expect(save).toBeEnabled();
});

test("editing an existing PPPD service initializes the form on first open", async ({
  page,
}) => {
  await mockNic(page);
  const link = {
    id: "existing-ppp",
    attach_iface_name: "eth0",
    session: {
      kind: {
        t: "pppd",
        ppp_iface_name: "ppp0",
        peer_id: "isp",
        password: "test",
        plugin: "pppoe",
      },
      v4: { enable: true, model: { t: "ipcp", default_router: true } },
      pd: {
        enable: true,
        mac: "02:00:00:00:00:01",
        expected_pd_len: 60,
        default_router: false,
      },
    },
    update_at: 3,
  };
  await page.route("**/api/v1/services/wan-links", (route) =>
    route.fulfill({ json: { data: [link] } }),
  );
  let saved: object | undefined;
  await page.route("**/api/v1/services/wan-links/existing-ppp", (route) => {
    saved = route.request().postDataJSON();
    return route.fulfill({ json: { data: saved } });
  });

  await page.goto("/topology/physical");
  const ppp = page.locator('[data-wan-id="existing-ppp"]');
  await expect(ppp.getByText("WR", { exact: true })).toBeVisible();
  await ppp.getByText("IPv6-PD", { exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText("Edit PPPD Service")).toBeVisible();
  const iface = dialog.getByRole("textbox").nth(1);
  await expect(iface).toHaveValue("ppp0");
  await expect(iface).toBeDisabled();
  await expect(dialog.getByRole("switch", { name: "IPv6" })).toBeChecked();
  const save = dialog.getByRole("button", { name: "Save", exact: true });
  await expect(save).toBeDisabled();
  const username = dialog.getByRole("textbox").nth(2);
  await expect(username).toHaveValue("isp");
  await username.fill("new-user");
  await save.click();
  await expect(dialog).toHaveCount(0);
  expect(saved).toMatchObject({
    ...link,
    session: {
      ...link.session,
      kind: { ...link.session.kind, peer_id: "new-user" },
    },
  });
});

test("new PPPD services check existing interface names before saving", async ({
  page,
}) => {
  await mockNic(page, "wan", true);
  await page.route("**/api/v1/services/wan-links", (route) =>
    route.fulfill({ json: { data: [] } }),
  );
  await page.goto("/topology/physical");
  await page.getByTitle("Create sub-interface / config").first().click();
  await page.getByText("New PPPD Config", { exact: true }).click();
  const dialog = page.getByRole("dialog");
  const iface = dialog.getByRole("textbox").nth(1);
  await expect(iface).toHaveValue(/^ppp-eth0-/);
  await iface.fill("guest");
  await dialog.getByRole("button", { name: "Save", exact: true }).click();
  await expect(
    page.getByText(
      "PPPoE interface name cannot conflict with an existing interface",
    ),
  ).toBeVisible();
});

test("WR follows its interface while IPv4 and PD show independent link status", async ({
  page,
}) => {
  await mockNic(page, "wan", true);
  await page.route("**/api/v1/services/wan/status", (route) =>
    route.fulfill({
      json: { data: { eth0: { t: "running" }, guest: { t: "disabled" } } },
    }),
  );
  await page.route("**/api/v1/services/wan/guest", (route) =>
    route.fulfill({
      json: { data: { iface_name: "guest", enable: false, update_at: 3 } },
    }),
  );
  await page.route("**/api/v1/services/wan-links", (route) =>
    route.fulfill({
      json: {
        data: [
          {
            id: "dual",
            attach_iface_name: "guest",
            name: "Dual",
            session: {
              kind: { t: "ethernet" },
              v4: { enable: true, model: { t: "dhcp_client" } },
              pd: { enable: true },
            },
            link_chain_id: 42,
            update_at: 3,
          },
        ],
      },
    }),
  );
  await page.route("**/api/v1/services/wan-links/status", (route) =>
    route.fulfill({
      json: {
        data: {
          dual: {
            state: "degraded",
            session: { t: "running" },
            ipv4: { t: "running" },
            pd: { t: "failed" },
          },
        },
      },
    }),
  );
  await page.goto("/topology/physical");
  const parent = page.getByTestId("topology-node-4-service-route_wan");
  const vlan = page.getByTestId("topology-node-5-service-route_wan");
  await expect(parent).toHaveAccessibleName("WAN Route · Running");
  await expect(vlan).toHaveAccessibleName("WAN Route · Disabled");
  await vlan.click();
  const panel = page.getByTestId("topology-detail-5");
  await expect(panel).toHaveCount(0);
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("switch")).toBeEnabled();
  await expect(dialog.getByRole("switch")).not.toBeChecked();
  await page.keyboard.press("Escape");
  const link = page.locator('[data-wan-id="dual"]');
  await expect(link.getByText("WR", { exact: true })).toHaveCount(0);
  await expect(link.getByText("IPv4", { exact: true })).toHaveAccessibleName(
    "IPv4 · Running",
  );
  const pd = link.getByText("IPv6-PD", { exact: true });
  await expect(pd).toHaveAccessibleName("IPv6-PD · Failed");
  await pd.click();
  await expect(dialog.getByRole("switch", { name: "IPv6" })).toBeChecked();
  await page.keyboard.press("Escape");
  await link.getByText("IPv4", { exact: true }).click();
  await expect(dialog.getByRole("switch", { name: "IPv4" })).toBeChecked();
  await page.keyboard.press("Escape");
  await link.getByText("Dual", { exact: true }).click();
  await expect(panel.getByText("Degraded")).toBeVisible();
  await expect(panel.getByRole("button", { name: "WAN Route" })).toHaveCount(0);
  await expect(dialog).toHaveCount(0);
  await panel.getByText("Advanced details").click();
  await expect(panel.getByText("42", { exact: true })).toBeVisible();
});

test("PPPD keeps the same link panel across redials and uses the PPP interface for WR", async ({
  page,
}) => {
  let index: number | undefined;
  await mockNic(page, "wan", false, undefined, () => index);
  const link = {
    id: "redial",
    attach_iface_name: "eth0",
    name: "Uplink",
    session: {
      kind: { t: "pppd", ppp_iface_name: "ppp0" },
      v4: { enable: true, model: { t: "ipcp" } },
    },
    update_at: 1,
  };
  await page.route("**/api/v1/services/wan-links", (route) =>
    route.fulfill({ json: { data: [link] } }),
  );
  await page.route("**/api/v1/services/wan/status", (route) =>
    route.fulfill({
      json: {
        data: {
          eth0: { t: "disabled" },
          ppp0: { t: index ? "running" : "stop" },
        },
      },
    }),
  );
  await page.route("**/api/v1/services/wan/ppp0", (route) =>
    route.fulfill({
      json: { data: { iface_name: "ppp0", enable: true, update_at: 2 } },
    }),
  );
  await page.goto("/topology/physical");
  const row = page.locator('[data-wan-id="redial"]');
  await row.getByText("ppp0", { exact: true }).click();
  const wr = page
    .getByRole("region", { name: "Interface settings" })
    .getByRole("button", { name: "WAN Route" });
  await expect(wr).toBeDisabled();
  for (const next of [10, undefined, 12]) {
    index = next;
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    if (next) {
      await expect(page.getByTestId("topology-detail-" + next)).toBeVisible();
      await expect(wr).toBeEnabled();
      await expect(row.getByText("WR", { exact: true })).toHaveAccessibleName(
        "WAN Route · Running",
      );
    } else {
      await expect(wr).toBeDisabled();
    }
    await expect(row).toHaveClass(/is-selected/);
    await expectLinkSettings(page);
  }
  await wr.click();
  await expect(page.getByRole("dialog").getByRole("switch")).toBeChecked();
});

test("interface actions and service indicators stay aligned across nested rows", async ({
  page,
}) => {
  await mockNic(page, "wan", true);
  const ethernet = {
    id: "direct",
    attach_iface_name: "eth0",
    session: {
      kind: { t: "ethernet" },
      v4: { enable: true, model: { t: "dhcp_client" } },
    },
    update_at: 1,
  };
  await page.route("**/api/v1/services/wan-links", (route) =>
    route.fulfill({
      json: {
        data: [
          ethernet,
          { ...ethernet, id: "nested", attach_iface_name: "guest" },
          {
            ...ethernet,
            id: "ppp",
            session: {
              kind: { t: "pppd", ppp_iface_name: "ppp0" },
              v4: { enable: true, model: { t: "ipcp" } },
            },
          },
        ],
      },
    }),
  );
  await page.goto("/topology/physical");
  const tree = page.locator(".nic-list");
  await expect(tree.locator("[data-wan-id]")).toHaveCount(3);
  await expect(tree.getByText("WR", { exact: true })).toHaveCount(3);
  for (const width of [1360, 390, 320]) {
    await page.setViewportSize({ width, height: 900 });
    const actions = tree.getByRole("button", {
      name: /^(Create sub-interface \/ config|Delete)$/,
    });
    await expect(actions).toHaveCount(4);
    for (const column of [
      tree.getByText("WR", { exact: true }),
      tree.getByText("IPv4", { exact: true }),
      tree.getByText("IPv6-PD", { exact: true }),
      tree.getByText("FW", { exact: true }),
      actions,
    ]) {
      const centers = await column.evaluateAll((items) =>
        items.map((item) => {
          const rect = item.getBoundingClientRect();
          return rect.x + rect.width / 2;
        }),
      );
      expect(Math.max(...centers) - Math.min(...centers)).toBeLessThan(1);
    }
    expect(await tree.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(
      true,
    );
  }
});

test("logical WAN keeps a connected VLAN online and directs WR fixes to its interface", async ({
  page,
}) => {
  await mockNic(page, "wan", true);
  const endpoint = "**/api/v1/services/wan-links";
  const links = ["main", "spare"].map((name, index) => ({
    id: name,
    name,
    attach_iface_name: "guest",
    session: {
      kind: { t: "ethernet" },
      v4: { enable: index === 0, model: { t: "dhcp_client" } },
      pd: { enable: index === 0 },
    },
    update_at: 1,
  }));
  await page.route(endpoint, (route) =>
    route.fulfill({ json: { data: links } }),
  );
  await page.route(endpoint + "/status", (route) =>
    route.fulfill({
      json: {
        data: {
          main: {
            state: "running",
            session: { t: "running" },
            ipv4: { t: "running" },
            pd: { t: "running" },
          },
        },
      },
    }),
  );
  await page.route("**/api/v1/services/wan/status", (route) =>
    route.fulfill({
      json: { data: { eth0: { t: "running" }, guest: { t: "disabled" } } },
    }),
  );
  await page.goto("/topology/logical");
  const main = page.locator(".is-wan_link").filter({ hasText: "main" });
  const spare = page.locator(".is-wan_link").filter({ hasText: "spare" });
  await expect(main).toContainText("Connected");
  await expect(main).toContainText("WR disabled on guest");
  await expect(spare).toContainText("Disabled");
  await expect(spare).not.toContainText("WR");
  await page.route("**/api/v1/services/wan/guest", (route) =>
    route.fulfill({
      json: { data: { iface_name: "guest", enable: false, update_at: 1 } },
    }),
  );
  await main.getByText("WR disabled on guest").click();
  await expect(page.getByRole("dialog").getByRole("switch")).toBeEnabled();
  await expect(page.locator(".logical-side-panel")).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await main.getByRole("button", { name: "IPv6-PD · Running" }).press("Enter");
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("switch", { name: "IPv6" })).toBeFocused();
  await expect(dialog.getByRole("switch", { name: "IPv4" })).toBeChecked();
  await expect(page.locator(".logical-side-panel")).toHaveCount(0);
  await page.keyboard.press("Escape");
  await main.getByText("main", { exact: true }).click();
  await page
    .getByRole("button", { name: "Manage WAN routing on guest" })
    .click();
  await expect(
    page
      .getByTestId("topology-detail-5")
      .getByRole("button", { name: "WAN Route" }),
  ).toBeVisible();
});

test("WAN route creates once, then edits by interface and keeps a deleted draft open", async ({
  page,
}) => {
  await mockNic(page);
  const base = "**/api/v1/services/wan";
  const writes: string[] = [];
  let exists = false;
  await page.route(base + "/status", (route) =>
    route.fulfill({ json: { data: { eth0: { t: "disabled" } } } }),
  );
  await page.route(base, (route) => {
    const request = route.request();
    writes.push(request.method());
    expect(request.postDataJSON()).toMatchObject({
      iface_name: "eth0",
      enable: true,
    });
    exists = true;
    return route.fulfill({ json: { data: null } });
  });
  await page.route(base + "/eth0", (route) => {
    const request = route.request();
    if (request.method() === "GET" && exists) {
      return route.fulfill({
        json: { data: { iface_name: "eth0", enable: true, update_at: 42 } },
      });
    }
    if (request.method() !== "GET") {
      writes.push(request.method());
      expect(request.postDataJSON()).toMatchObject({
        iface_name: "eth0",
        enable: false,
        update_at: 42,
      });
    }
    return route.fulfill({
      status: 404,
      json: {
        error_id: "service.config_not_found",
        args: { service_name: "Route Wan" },
      },
    });
  });
  await page.goto("/topology/physical");
  const badge = page.getByTestId("topology-node-4-service-route_wan");
  const dialog = page.getByRole("dialog");
  const save = dialog.getByRole("button", { name: "Update", exact: true });
  await badge.click();
  await save.click();
  await expect(dialog).toHaveCount(0);
  expect(writes).toEqual(["POST"]);
  await badge.click();
  await expect(save).toBeEnabled();
  const toggle = dialog.getByRole("switch");
  await toggle.click();
  await save.click();
  await expect(
    page.getByText("Route Wan service config not found"),
  ).toBeVisible();
  await expect(toggle).not.toBeChecked();
  expect(writes).toEqual(["POST", "PUT"]);
});

async function blockExternalRequests(page: Page, baseURL: string) {
  const origin = new URL(baseURL).origin;
  const external: string[] = [];
  await page.route(
    (url) => /^https?:$/.test(url.protocol) && url.origin !== origin,
    (route) => {
      external.push(new URL(route.request().url()).origin);
      return route.abort();
    },
  );
  return external;
}

test("Portal saves drop retired overrides and preserve empty values and inherited intervals", async ({
  page,
  baseURL,
}) => {
  const external = await blockExternalRequests(page, baseURL!);
  await mockNic(page);
  const profile: PortalProfile = {
    name: "Test profile",
    id: crypto.randomUUID(),
    update_at: 1,
    config: {
      t: "ruijie_eportal",
      url: "https://portal.example.org/eportal",
      probe_url: "http://probe.example.org/",
      service: "example-service",
    },
  };
  const link = {
    id: "primary",
    name: "Primary",
    attach_iface_name: "eth0",
    session: { kind: { t: "ethernet" } },
    update_at: 1,
    portal: {
      enable: true,
      profile_id: profile.id,
      params: { service: "", former_isp: "old-suffix" },
      credentials: { username: crypto.randomUUID(), has_password: true },
      interval_secs: null,
      retry_interval_secs: null,
    },
  };
  const writes: WanLinkPortalConfig[] = [];
  await page.route("**/api/v1/services/portal-profiles", (route) =>
    route.fulfill({ json: { data: [profile] } }),
  );
  await page.route("**/api/v1/services/wan-links", (route) =>
    route.fulfill({ json: { data: [link] } }),
  );
  await page.route("**/api/v1/services/wan-links/primary", (route) => {
    const { portal } = route.request().postDataJSON();
    writes.push(portal);
    Object.assign(link.portal, portal, {
      credentials: link.portal.credentials,
    });
    link.update_at++;
    return route.fulfill({ json: { data: link } });
  });
  await page.goto("/topology/physical?link=primary");
  const open = page.getByRole("button", { name: /Portal authentication/ });
  const dialog = page.getByRole("dialog");
  const update = dialog.getByRole("button", { name: "Update", exact: true });
  const reset = dialog.getByRole("button", { name: "Use default" });
  await open.click();
  await expect(dialog).toContainText("Send an empty value");
  await expect(dialog).not.toContainText("former_isp");
  await update.click();
  await expect(dialog).toHaveCount(0);
  expect(writes[0].params).toEqual({ service: "" });
  expect(writes[0]).toMatchObject({
    interval_secs: null,
    retry_interval_secs: null,
  });
  await open.click();
  await reset.click();
  await expect(dialog).toContainText("example-service");
  const interval = dialog.locator(".n-input-number input").first();
  await interval.fill("90");
  await interval.blur();
  await update.click();
  await expect(dialog).toHaveCount(0);
  expect(writes[1].params).toEqual({});
  expect(writes[1].interval_secs).toBe(90);
  expect(writes[1].retry_interval_secs).toBeNull();
  await open.click();
  await expect(interval).toHaveValue("90");
  await expect(reset).toHaveCount(0);
  const service = dialog
    .locator(".n-form-item")
    .filter({ hasText: "Parameter: service" })
    .locator("input");
  await service.fill("test");
  await service.clear();
  await update.click();
  await expect(dialog).toHaveCount(0);
  expect(writes[2].params).toEqual({ service: "" });
  expect(writes[2].interval_secs).toBe(90);

  // A missing profile is not an explicit request to unbind it.
  link.portal.enable = false;
  link.portal.profile_id = crypto.randomUUID();
  await open.click();
  await update.click();
  await expect(
    page.getByText("Select a profile", { exact: true }),
  ).toBeVisible();
  await expect(dialog).toBeVisible();
  expect(writes).toHaveLength(3);
  expect(external).toEqual([]);
});

test("campus Portal keeps the carrier selection and credentials on each WAN", async ({
  page,
  baseURL,
}) => {
  const external = await blockExternalRequests(page, baseURL!);
  await mockNic(page);
  const link = {
    id: "primary",
    name: "Primary",
    attach_iface_name: "eth0",
    session: { kind: { t: "ethernet" } },
    update_at: 1,
  };
  const schoolName = "南昌交通学院（NCJTI-Student）";
  const manual: PortalProfile = {
    name: schoolName,
    id: crypto.randomUUID(),
    update_at: 1,
    config: { t: "srun4000", url: "https://portal.example.org", ac_id: "1" },
  };
  const profiles: PortalProfile[] = [manual];
  const writes: WanLinkPortalConfig[] = [];
  await page.route("**/api/v1/services/portal-profiles", (route) => {
    if (route.request().method() === "POST") {
      const profile = {
        ...route.request().postDataJSON(),
        id: "campus",
        update_at: 1,
      };
      profiles.push(profile);
      return route.fulfill({ json: { data: profile } });
    }
    return route.fulfill({ json: { data: profiles } });
  });
  await page.route("**/api/v1/services/wan-links", (route) =>
    route.fulfill({ json: { data: [link] } }),
  );
  await page.route("**/api/v1/services/wan-links/primary", (route) => {
    const { portal } = route.request().postDataJSON();
    writes.push(portal);
    Object.assign(link, {
      portal: {
        ...portal,
        credentials: {
          username: portal.credentials.username,
          has_password: true,
        },
      },
      update_at: link.update_at + 1,
    });
    return route.fulfill({ json: { data: link } });
  });

  await page.goto("/topology/physical?link=primary");
  const open = page.getByRole("button", { name: /Portal authentication/ });
  const dialog = page.getByRole("dialog");
  const update = dialog.getByRole("button", { name: "Update", exact: true });
  await open.click();
  const selector = dialog.locator(".n-select").first();
  const choices = page
    .locator(".n-base-select-option")
    .getByText(schoolName, { exact: true });
  await selector.click();
  await expect(choices).toHaveCount(2);
  await choices.first().click();
  await expect(dialog).toContainText("https://portal.example.org");
  await selector.click();
  await choices.last().click();
  await expect(dialog).toContainText(`${schoolName} (2)`);
  await expect(dialog).not.toContainText("https://portal.example.org");
  const carrier = dialog
    .locator(".n-form-item")
    .filter({ hasText: "Carrier (account suffix)" })
    .locator(".n-select");
  await carrier.click();
  await page.getByText("China Unicom (unicom)", { exact: true }).click();
  await dialog.getByRole("switch").click();
  const username = crypto.randomUUID();
  const password = crypto.randomUUID();
  await dialog.getByLabel("Username").fill(username);
  await dialog.getByLabel("Password", { exact: true }).fill(password);
  await update.click();
  await page
    .locator(".n-dialog")
    .getByRole("button", { name: "Update" })
    .click();
  await expect(dialog).toHaveCount(0);
  expect(profiles[1]).toMatchObject({
    name: `${schoolName} (2)`,
    config: { params: { isp: "cmcc" } },
  });
  expect(JSON.stringify(profiles)).not.toContain(username);
  expect(JSON.stringify(profiles)).not.toContain(password);
  expect(writes[0]).toMatchObject({
    profile_id: "campus",
    credentials: { username, password },
  });
  expect(writes[0].params).toEqual({ isp: "unicom" });

  await open.click();
  await expect(carrier).toHaveText("China Unicom (unicom)");
  await expect(dialog.getByText("Parameter: isp")).toHaveCount(0);
  await carrier.click();
  await page.keyboard.type("@custom");
  await page.keyboard.press("Enter");
  await update.click();
  await expect(dialog).toHaveCount(0);
  expect(writes[1].params).toEqual({ isp: "custom" });
  expect(writes[1].credentials?.password).toBeUndefined();

  // Older links may rely on the carrier stored in the shared profile.
  Object.assign(link, { portal: { profile_id: "campus", params: {} } });
  Object.assign(profiles[1].config, { params: { isp: "telecom" } });
  await open.click();
  await expect(carrier).toHaveText("China Telecom (telecom)");
  await dialog.getByRole("button", { name: "Edit", exact: true }).click();
  const editor = dialog.filter({ hasText: "Use template" });
  await editor.getByText("Use template", { exact: true }).click();
  await expect(editor.getByText(/Choose the carrier/)).toBeVisible();
  await expect(editor.getByText("Carrier (account suffix)")).toHaveCount(0);
  await editor.getByRole("button", { name: "Cancel" }).click();
  await update.click();
  await expect(dialog).toHaveCount(0);
  expect(writes[2].params).toEqual({});
  expect(external).toEqual([]);
  expect(profiles).toHaveLength(2);
  expect(profiles[0]).toMatchObject({
    name: schoolName,
    config: { t: "srun4000" },
  });
});

test("renaming a WAN link preserves the raw settings and rejects stale edits", async ({
  page,
}) => {
  await mockNic(page);
  const endpoint = "**/api/v1/services/wan-links";
  const link = {
    id: "primary",
    name: "Primary",
    link_chain_id: 42,
    attach_iface_name: "eth0",
    session: {
      kind: { t: "ethernet" },
      v4: { enable: true, model: { t: "dhcp_client" } },
    },
    nat: { enable: true, tcp_range: null },
    update_at: 1,
  };
  const writes: unknown[] = [];
  await page.route(endpoint, (route) =>
    route.fulfill({ json: { data: [link] } }),
  );
  await page.route(endpoint + "/primary", (route) => {
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON();
      writes.push(body);
      Object.assign(link, body, { update_at: link.update_at + 1 });
    }
    return route.fulfill({ json: { data: link } });
  });
  await page.goto("/topology/physical");
  const row = page.locator('[data-wan-id="primary"]');
  await row.getByText("Primary", { exact: true }).click();
  const rename = page.getByRole("button", { name: "Rename", exact: true });
  const dialog = page.getByRole("dialog");
  const name = dialog.getByLabel("Link name");
  const save = dialog.getByRole("button", { name: "Save" });
  await rename.click();
  await expect(dialog.locator("input")).toHaveCount(1);
  await expect(name).toHaveValue("Primary");
  await expect(name).toBeFocused();
  await expect(save).toBeDisabled();
  await name.fill("Discard this");
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toHaveCount(0);
  expect(writes).toEqual([]);
  const expected = { ...link, name: "New label" };
  await rename.click();
  await name.fill("  New label  ");
  await name.press("Enter");
  await expect(row).toContainText("New label");
  await expect(page.locator(".topology-detail__title")).toHaveText("New label");
  expect(writes).toEqual([expected]);
  await page.setViewportSize({ width: 390, height: 844 });
  await rename.click();
  await name.fill("Stale");
  link.update_at++;
  await save.click();
  await expect(page.getByText(/Configuration conflict/i)).toBeVisible();
  await expect(name).toHaveValue("Stale");
  expect(writes).toHaveLength(1);
});

test("physical selection survives reload and supports direct WAN and LAN links", async ({
  page,
}) => {
  await mockNic(page);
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
  await page.route("**/api/v1/services/lan-networks/topology", (route) =>
    route.fulfill({
      json: {
        data: {
          networks: [
            {
              id: "office",
              name: "Office",
              mode: { t: "vlan_filtering", vid: 10 },
            },
          ],
          members: [],
        },
      },
    }),
  );
  await page.goto("/topology/physical?link=fiber");
  const selected = page.locator(".tree-row.is-selected");
  await expect(selected).toContainText("Fiber");
  await page.locator(".lan-row").click();
  await expect(page.locator(".editor")).toContainText("Office");
  await expect(page).toHaveURL("/topology/physical?link=fiber");
  await page.reload();
  await expect(selected).toContainText("Fiber");
  await page.locator(".nic-list .tree-row:not(.is-child)").first().click();
  await expect(selected).toContainText("eth0");
  await expect(page).toHaveURL("/topology/physical?link=fiber");
  await page.goto("/topology/physical?lan=office");
  await expect(page.locator(".editor")).toContainText("Office");
  await page.getByRole("button", { name: "Edit LAN", exact: true }).click();
  await page.getByLabel("Network name").fill("Draft");
  // Dismissing beforeunload cancels navigation, so there is no load event.
  const prompt = page.waitForEvent("dialog");
  await page.evaluate(() => history.back());
  await (await prompt).dismiss();
  await expect(page).toHaveURL("/topology/physical?lan=office");
  await expect(page.getByLabel("Network name")).toHaveValue("Draft");
  page.once("dialog", (dialog) => dialog.accept());
  await page.goBack();
  await expect(selected).toContainText("Fiber");
});

test("NAT card links to the assigned WAN without opening the editor", async ({
  page,
}) => {
  await mockNic(page);
  for (const [path, data] of Object.entries({
    "services/wan-links": [
      {
        id: "fiber",
        name: "Fiber",
        attach_iface_name: "eth0",
        session: { kind: { t: "ethernet" } },
      },
    ],
    "services/lan-networks/topology": { networks: [], members: [] },
    "nat/static_mappings/v4": [
      {
        id: "rule",
        enable: true,
        name: "Server",
        remark: "",
        l4_protocols: [6],
        mapping_pair_ports: [{ wan_port: 80, lan_port: 80 }],
        wan_link_id: "fiber",
        lan_target: { t: "device", device_id: "nas" },
      },
    ],
  }))
    await page.route("**/api/v1/" + path, (route) =>
      route.fulfill({ json: { data } }),
    );
  await page.goto("/firewall-nat/nat/v4?id=rule");
  const card = page.locator("[data-route-focus]");
  await expect(card.locator('a[href="/mac-binding?id=nas"]')).toBeVisible();
  await card.locator('a[href="/topology/physical?link=fiber"]').click();
  await expect(page).toHaveURL("/topology/physical?link=fiber");
  await expect(page.locator(".tree-row.is-selected")).toContainText("Fiber");
  await expect(page.getByRole("dialog")).toHaveCount(0);
});
