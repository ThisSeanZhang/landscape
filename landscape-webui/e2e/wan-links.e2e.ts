import { expect, test } from "./fixtures";

import type { Page } from "@playwright/test";

async function mockNic(
  page: Page,
  zone = "wan",
  withVlan = false,
  controllerId?: number,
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
          unmanaged: [],
        },
      },
    }),
  );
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
  await row.getByRole("button", { name: "Edit WAN Link" }).click();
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
  await expect(parent.locator(".service-pill")).toHaveCount(0);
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
  await second.getByRole("button", { name: "Firewall" }).click();
  await dialog.getByRole("switch", { name: "Enable", exact: true }).click();
  await dialog.getByRole("button", { name: "Update" }).click();
  await expect(dialog).toHaveCount(0);
  expect(links.get("second")).toMatchObject({
    firewall: { enable: true },
    vlan: { c_vid: 41 },
  });
  await second.getByRole("button", { name: "Edit WAN Link" }).click();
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
  await link.getByRole("button", { name: "Edit WAN Link" }).click();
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
        name: "Public DNS",
        sources: [{ t: "enrolled_device", wan_pd_link_id: "fiber" }],
      },
    ],
    "nat/static_mappings/v4": [{ wan_link_id: "other", name: "Unrelated" }],
    "nat/static_mappings/v6": [{ wan_link_id: "fiber", name: "Camera" }],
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
