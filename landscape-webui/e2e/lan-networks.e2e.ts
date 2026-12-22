import type { Page } from "@playwright/test";
import { expect, test } from "./fixtures";
import type { LanTopology } from "@landscape-router/types/api/schemas";

function networkBranch(page: Page, name: string) {
  return page.locator(".network-section .tree-branch").filter({
    has: page.locator(".lan-row").getByText(name, { exact: true }),
  });
}

test("saves one LAN or one interface and blocks occupied VIDs", async ({
  page,
}) => {
  const id = "00000000-0000-4000-8000-000000000010";
  const ifaces = ["lan0", "lan1", "lan1.30"];
  const saved: LanTopology = {
    networks: [
      {
        id,
        mode: { t: "vlan_filtering", vid: 10, pcp: 0 },
        name: "Office",
        update_at: 1,
      },
    ],
    members: [
      { lan_network_id: id, iface_name: "lan0", tagged: false, update_at: 1 },
    ],
  };
  const changes: string[] = [];
  const guest = "00000000-0000-4000-8000-000000000020";
  let stale = false;
  let membershipConflict = false;
  let assigned = false;
  let wanRemoved = false;
  const routeRequests: string[] = [];
  await page.route("**/api/v1/interfaces/all", (route) =>
    route.fulfill({
      json: {
        data: {
          unmanaged: [
            {
              status: {
                iface_name: "docker0",
                index: 42,
                mac: "02:00:00:00:00:42",
                dev_type: "ethernet",
                dev_kind: "bridge",
                dev_status: { t: "down" },
                carrier: false,
              },
            },
          ],
          managed: ifaces.map((name, i) => ({
            config: {
              name,
              zone_type: "lan",
              wifi_mode: "undefined",
              create_dev_type:
                i === 2
                  ? { t: "vlan", parent_iface_name: "lan1", vlan_id: 30 }
                  : { t: "no_need_to_create" },
            },
            status: {
              name,
              index: i + 2,
              mac: "02:00:00:00:00:0" + i,
              carrier: true,
              dev_type: "ethernet",
              dev_kind: i === 2 ? "vlan" : "unknow",
              dev_status: { t: "up" },
            },
          })),
        },
      },
    }),
  );
  await page.route("**/api/v1/services/**", async (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname.split("/services/")[1];
    let data: unknown = [];
    if (path === "lan-networks/topology") {
      expect(req.method()).toBe("GET");
      data = saved;
    } else if (path === "lan-networks" && req.method() === "POST") {
      const lan = { ...req.postDataJSON(), id: guest, update_at: 2 };
      saved.networks.push(lan);
      changes.push(path);
      data = lan;
    } else if (path.startsWith("lan-networks/ifaces/")) {
      const name = path.split("/").pop()!;
      const { versions, tagged_by_network } = req.postDataJSON();
      const previous = saved.members.filter((m) => m.iface_name === name);
      expect(versions).toEqual(
        Object.fromEntries(
          previous.map((m) => [m.lan_network_id, m.update_at]),
        ),
      );
      if (membershipConflict) {
        membershipConflict = false;
        previous[0].update_at = 4;
        return route.fulfill({
          status: 409,
          json: { error_id: "config.conflict" },
        });
      }
      saved.members = saved.members.filter((m) => m.iface_name !== name);
      for (const [lan_network_id, tagged] of Object.entries(
        tagged_by_network,
      )) {
        saved.members.push({
          iface_name: name,
          lan_network_id,
          tagged: !!tagged,
          update_at: 3,
        });
      }
      data = saved.members.filter((m) => m.iface_name === name);
      changes.push(path);
    } else if (path === "lan-networks/" + guest && req.method() === "DELETE") {
      saved.networks.pop();
      saved.members = saved.members.filter((m) => m.lan_network_id !== guest);
      changes.push(path);
    } else if (path === "lan-networks/" + id && stale) {
      return route.fulfill({
        status: 409,
        json: { error_id: "config.conflict" },
      });
    } else if (path === "lan-networks/" + id && req.method() === "PUT") {
      expect(req.postDataJSON().update_at).toBe(saved.networks[0].update_at);
      data = saved.networks[0] = { ...req.postDataJSON(), update_at: 7 };
      changes.push(path);
    } else if (path === "lan/networks")
      data = saved.networks.map((n) => ({
        ...n,
        vid: n.mode.t === "vlan_filtering" ? n.mode.vid : undefined,
        iface_name:
          n.mode.t === "interface" ? n.mode.iface_name : "ld_sw." + n.mode.vid,
      }));
    else if (path === "lan-networks/status")
      data = {
        pending: false,
        missing_ifaces: [],
        svis: [{ vid: 10, ifindex: 10, up: true }],
        ifaces: [
          {
            iface_name: "lan0",
            tc: true,
            xdp: false,
            up: true,
            xdp_fallback: "not_requested",
            routed_vids: [10],
          },
        ],
      };
    else if (path === "wan-links/orphan-wan" && req.method() === "DELETE")
      wanRemoved = true;
    else if (path === "wan-links" && !wanRemoved)
      data = [
        {
          id: "orphan-wan",
          name: "Old WAN",
          attach_iface_name: "wan9",
          session: { kind: { t: "ethernet" } },
        },
      ];
    else if (path === "lan/orphans" && !assigned)
      data = [
        { id: "orphan", kind: "dhcp_v4", enable: true, iface_name: "old-lan" },
      ];
    else if (path === "lan/orphans/orphan/" + id && req.method() === "PUT")
      assigned = true;
    else if (path === "lan/" + id || path === "lan/status" || path === "lan")
      routeRequests.push(path);
    else if (path === "dhcp_v4/status") data = { [id]: { t: "running" } };
    else if (path.endsWith("/status")) data = {};
    return route.fulfill({ json: { data } });
  });
  await page.setViewportSize({ width: 1660, height: 930 });
  await page.goto("/topology/physical");
  await expect(page.getByRole("tab", { name: "LAN Networks" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Create Bridge" })).toHaveCount(
    0,
  );
  await page.getByRole("button", { name: "Hide down" }).click();
  await expect(
    page.locator(".tree-name").filter({ hasText: "docker0" }),
  ).toBeVisible();
  await page.locator(".tree-name").filter({ hasText: "docker0" }).click();
  await expect(page.locator(".physical-detail-aside")).toContainText(
    "Managed by Docker",
  );
  const search = page.locator(".physical-search input");
  await search.fill("Office");
  await expect(
    page.locator(".nic-list .tree-name").filter({ hasText: /^lan0$/ }),
  ).toBeVisible();
  await expect(
    page.locator(".network-section .is-child .tree-name"),
  ).toHaveText("lan0");
  await expect(
    page.locator(".tree-name").filter({ hasText: /^lan1$/ }),
  ).toHaveCount(0);
  await search.clear();
  await page
    .locator(".tree-name")
    .filter({ hasText: /^lan0$/ })
    .first()
    .click();
  await expect(
    page
      .locator(".membership")
      .getByRole("button", { name: /DHCPv4.*Running/ }),
  ).toBeVisible();
  await page.locator(".lan-row").getByText("Office", { exact: true }).click();
  const app = page.locator("body");
  await expect(networkBranch(page, "Office").locator(".runtime")).toHaveCount(
    0,
  );
  const btn = (name: string) => app.getByRole("button", { name, exact: true });
  const apply = app
    .locator(".editor")
    .getByRole("button", { name: "Save LAN", exact: true });
  const confirm = () =>
    page.locator(".n-popconfirm").getByRole("button").last().click();
  const editor = app.locator(".editor");
  const edit = btn("Edit LAN");
  await expect(editor.locator(".lan-summary")).toContainText("VLAN network");
  const routing = editor
    .locator(".lan-summary dt", { hasText: "LAN routing" })
    .locator("+ dd");
  await expect(routing).toHaveText("Disabled");
  await expect(routing.locator("svg")).toBeVisible();
  await expect(editor.locator(".runtime")).toHaveCount(0);
  await expect(editor.locator("input")).toHaveCount(0);
  await expect(btn("Remove LAN")).toHaveCount(0);
  await edit.click();
  await expect(apply).toBeDisabled();
  await btn("Cancel").click();
  await expect(editor.locator(".lan-summary")).toBeVisible();
  await edit.click();
  await app.getByLabel("Network name").fill("Do not save");
  await btn("Discard").click();
  await confirm();
  await expect(editor.locator("strong").first()).toHaveText("Office");
  await expect(editor.locator("input")).toHaveCount(0);
  expect(changes).toEqual([]);
  const orphan = app.locator(".orphan-lan");
  for (const group of [orphan, app.locator(".orphan-wan")]) {
    await expect(group.locator(".tree-section__count")).toHaveText("1");
    await expect(
      group.locator(".tree-list .tree-row.is-readonly"),
    ).toBeVisible();
  }
  await expect(orphan).toContainText("Previously enabled");
  await expect(orphan.getByRole("button", { name: "Reassign" })).toBeDisabled();
  await orphan.locator(".n-select").click();
  await page
    .locator(".n-base-select-option")
    .getByText(/Office/)
    .click();
  await btn("Reassign").click();
  await expect(app.getByText("old-lan")).toBeHidden();
  expect(assigned).toBe(true);
  const orphanWan = app.locator(".orphan-wan");
  await orphanWan.getByRole("button", { name: "Delete Link" }).click();
  expect(wanRemoved).toBe(false);
  await confirm();
  await expect(orphanWan).toHaveCount(0);
  expect(wanRemoved).toBe(true);
  await page.getByRole("tab", { name: "Logical View" }).click();
  await page
    .locator(".logical-node__title")
    .filter({ hasText: "Office" })
    .first()
    .click();
  await expect(page.locator(".logical-canvas")).not.toContainText(
    /ld_sw|docker0|lan0|lan1/,
  );
  await page.getByRole("button", { name: "Manage LAN" }).click();
  await expect(page).toHaveURL(/topology\/physical/);
  await expect(app.locator(".editor strong").first()).toHaveText("Office");
  await page.getByRole("tab", { name: "Interface Management" }).click();
  await page
    .getByRole("button", { name: "Office · Native 10", exact: true })
    .first()
    .click();
  await expect(app.locator(".editor strong").first()).toHaveText("Office");
  await expect(
    app.getByRole("button", { name: /LAN Route|Static routes/ }),
  ).toHaveCount(0);
  await expect(app.getByRole("button", { name: /LAN IPv6/ })).toBeVisible();
  await btn("Add LAN").click();
  await expect(app.locator(".editor")).toContainText("Create VLAN network");
  await expect(app.locator(".editor")).toContainText("Priority (PCP)");
  const hint = page.getByText(/VLAN IDs separate networks/);
  await expect(hint).toBeHidden();
  await app.getByRole("button", { name: "Help for Network mode" }).hover();
  await expect(hint).toBeVisible();
  await app.getByRole("button", { name: "Help for Priority (PCP)" }).focus();
  await expect(page.getByText(/VLAN priority field/)).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByText(/VLAN priority field/)).toBeHidden();
  await app.getByLabel("Network name").fill("Guest");
  await expect(
    app.locator(".inventory").getByRole("button", { name: "Save LAN" }),
  ).toHaveCount(0);
  await expect(
    app
      .locator(".physical-detail-aside")
      .getByRole("button", { name: "Discard" }),
  ).toBeVisible();
  await expect(apply).toBeInViewport();
  const vid = app.getByLabel("VID", { exact: true });
  await vid.fill("30");
  await vid.blur();
  await expect(
    app.locator(".editor").getByText(/VID 30 is already used/),
  ).toBeVisible();
  await expect(apply).toBeDisabled();
  await vid.fill("10");
  await vid.blur();
  await expect(app.getByText(/VID 10 is already used by Office/)).toBeVisible();
  await expect(apply).toBeDisabled();
  await vid.fill("20");
  await vid.blur();
  await apply.click();
  await expect(apply).toBeHidden();
  expect(changes).toEqual(["lan-networks"]);
  await expect(routing).toHaveText("Enabled");
  await expect(routing.locator("svg")).toHaveCount(0);
  const pick = async (text: string) => {
    await page
      .locator(".n-base-select-option")
      .filter({ hasText: text })
      .last()
      .click();
  };
  const guestBranch = networkBranch(page, "Guest");
  await expect(guestBranch.locator(".is-child")).toHaveCount(0);
  await guestBranch.getByRole("button", { name: "Add interface" }).click();
  const memberDialog = app.locator(".member-dialog");
  await memberDialog.locator(".n-select").click();
  await pick("lan1.30");
  const modeHelp = memberDialog.getByRole("button", {
    name: "Help for Membership mode",
  });
  await modeHelp.hover();
  await expect(page.getByText(/Native carries untagged traffic/)).toBeVisible();
  await expect(page.getByText(/same VLAN ID/)).toBeVisible();
  await modeHelp.press("Escape");
  await expect(page.getByText(/Native carries untagged traffic/)).toBeHidden();
  await expect(memberDialog).toBeVisible();
  const nativeMode = memberDialog.getByRole("radio", { name: "Native" });
  const taggedMode = memberDialog.getByRole("radio", { name: "Tagged" });
  await expect(taggedMode).toBeDisabled();
  await memberDialog.getByText("Native", { exact: true }).hover();
  await expect(page.getByText(/For untagged traffic/)).toBeVisible();
  await memberDialog.getByText("Tagged", { exact: true }).hover();
  await expect(page.getByText("Native only", { exact: true })).toBeVisible();
  await expect(nativeMode).toBeChecked();
  await memberDialog.locator(".n-select").click();
  await pick("lan0");
  await expect(nativeMode).toBeDisabled();
  await memberDialog.getByText("Native", { exact: true }).hover();
  await expect(page.getByText(/already has a native network/)).toBeVisible();
  await memberDialog.getByText("Tagged", { exact: true }).hover();
  await expect(
    page.getByText(/Set VLAN 20 on the connected switch/),
  ).toBeVisible();
  await expect(taggedMode).toBeChecked();
  expect(changes).toHaveLength(1);
  await btn("Save").click();
  await expect.poll(() => changes.length).toBe(2);
  await expect(guestBranch.locator(".is-child")).toHaveCount(1);
  await expect(guestBranch.locator(".is-child")).toContainText("Tagged");
  await app
    .locator(".tree-name")
    .filter({ hasText: /^lan1$/ })
    .first()
    .click();
  await expect(app.locator(".membership")).toHaveCount(0);
  const networkDialog = app.locator(".network-dialog");
  await btn("Manage networks").click();
  await networkDialog
    .getByRole("button", { name: "Help for Native network" })
    .focus();
  await expect(page.getByText(/Native carries untagged traffic/)).toBeVisible();
  await networkDialog
    .getByRole("button", { name: "Help for Tagged networks" })
    .focus();
  await expect(page.getByText(/same VLAN ID/)).toBeVisible();
  await networkDialog.locator(".n-select").first().click();
  await pick("Guest");
  await btn("Cancel").click();
  expect(changes).toHaveLength(2);
  await btn("Manage networks").click();
  await networkDialog.locator(".n-select").first().click();
  await pick("Guest");
  await btn("Save").click();
  const membership = app.locator(".membership").filter({ hasText: "Guest" });
  await membership.getByRole("button", { name: /Guest/ }).click();
  await expect(app.locator(".editor strong").first()).toHaveText("Guest");
  await expect.poll(() => changes.length).toBe(3);
  expect(changes.slice(1)).toEqual([
    "lan-networks/ifaces/lan0",
    "lan-networks/ifaces/lan1",
  ]);
  expect(saved.members).toHaveLength(3);
  const lan1 = guestBranch.locator(".is-child").filter({ hasText: "lan1" });
  const action = async (label: string) => {
    await lan1.getByRole("button", { name: "Actions · lan1" }).click();
    await page.locator(".n-dropdown-option").filter({ hasText: label }).click();
  };
  const switchToTagged = async () => {
    await action("Change mode");
    await memberDialog.getByText("Tagged", { exact: true }).click();
    await btn("Save").click();
  };
  membershipConflict = true;
  await switchToTagged();
  await expect(memberDialog).toContainText("Memberships have changed");
  await expect(btn("Save")).toBeDisabled();
  await btn("Cancel").click();
  expect(changes).toHaveLength(3);
  await switchToTagged();
  await expect(lan1).toContainText("Tagged");
  expect(saved.members.find((m) => m.iface_name === "lan1")?.tagged).toBe(true);
  await action("Remove from LAN");
  await memberDialog.getByRole("button", { name: "Remove from LAN" }).click();
  await expect(lan1).toHaveCount(0);
  expect(saved.members.map((m) => m.iface_name)).toEqual(["lan0", "lan0"]);
  await edit.click();
  await btn("Remove LAN").click();
  await confirm();
  await expect(page.locator(".lan-row")).toHaveCount(1);
  expect(changes).toHaveLength(6);
  expect(changes[5]).toBe("lan-networks/" + guest);
  await page.locator(".lan-row").getByText("Office", { exact: true }).click();
  for (const [label, name, bridge] of [
    ["Create bridge", "office-br", true],
    ["Use existing interface", "docker0", false],
  ] as const) {
    await btn("Add LAN").click();
    await app.locator(".editor .n-select").click();
    await page
      .locator(".n-base-select-option")
      .getByText(label, { exact: true })
      .click();
    await expect(vid).toHaveCount(0);
    if (bridge) {
      const iface = app.getByLabel("Bridge name", { exact: true });
      await iface.fill("lan0");
      await expect(apply).toBeDisabled();
      await iface.fill("lan1");
      await expect(app.getByText(/Adapter lan1 already exists/)).toBeVisible();
      await expect(apply).toBeDisabled();
      await iface.fill(name);
    } else {
      const adapter = app.getByLabel("Linked adapter", { exact: true });
      await adapter.click();
      await expect(
        page.locator(".n-base-select-option").filter({ hasText: "lan0" }),
      ).toHaveClass(/disabled/);
      await adapter.fill("dock");
      await pick(name);
    }
    await apply.click();
    await expect(apply).toBeHidden();
    expect(saved.networks[1].mode).toEqual({
      t: "interface",
      iface_name: name,
      create_bridge: bridge,
    });
    if (bridge) {
      await networkBranch(page, name)
        .getByRole("button", { name: "Add interface" })
        .click();
      await memberDialog.locator(".n-select").click();
      await expect(
        page.locator(".n-base-select-option").filter({ hasText: "lan0" }),
      ).toHaveClass(/disabled/);
      await page.keyboard.press("Escape");
      await btn("Cancel").click();
    } else {
      await expect(
        networkBranch(page, name).getByRole("button", {
          name: "Add interface",
        }),
      ).toHaveCount(0);
    }
    await edit.click();
    await btn("Remove LAN").click();
    await confirm();
    await expect(page.locator(".lan-row")).toHaveCount(1);
    expect(saved.networks).toHaveLength(1);
    await page.locator(".lan-row").getByText("Office", { exact: true }).click();
  }
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(edit).toBeInViewport();
  await expect(apply).toBeHidden();
  await expect(
    app.getByRole("button", { name: /DHCPv4.*Running/ }),
  ).toBeVisible();
  await edit.click();
  await expect(app.getByLabel("Network name")).toBeInViewport();
  await app.getByLabel("Network name").fill("Work");
  await apply.click();
  await expect(edit).toBeVisible();
  await expect(editor.locator("strong").first()).toHaveText("Work");
  await expect(editor.locator("input")).toHaveCount(0);
  expect(changes[changes.length - 1]).toBe("lan-networks/" + id);
  stale = true;
  await edit.click();
  await app.getByLabel("Network name").fill("Keep edits");
  await expect(apply).toBeInViewport();
  await apply.click();
  await expect(app.getByText(/LAN has changed/)).toBeVisible();
  await expect(app.getByLabel("Network name")).toHaveValue("Keep edits");
  await expect(apply).toBeDisabled();
  expect(routeRequests).toEqual([]);
});

test("logical view keeps clients with their LAN across viewport changes", async ({
  page,
}) => {
  const network = {
    id: "office",
    name: "Office",
    mode: { t: "vlan_filtering", vid: 10 },
  };
  const client = {
    entry_id: "client",
    iface_name: "ld_sw.10",
    ipv4: { ip: "192.168.10.7", source: "lease" },
    ipv6_addrs: [{ ip: "fd00::7", source: "slaac" }],
    online: true,
    arp_presence: [],
    last_active: 1000,
  };
  const services: Record<string, unknown> = {
    "lan-networks/topology": { networks: [network], members: [] },
    "lan-networks/status": {
      svis: [{ vid: 10, ifindex: 10, up: true }],
      ifaces: [],
      missing_ifaces: [],
    },
    "lan/networks": [{ ...network, iface_name: "ld_sw.10", vid: 10 }],
    lan_devices: [client],
  };
  await page.route("**/api/v1/services/**", (route) => {
    const path = new URL(route.request().url()).pathname.split("/services/")[1];
    return route.fulfill({
      json: { data: services[path] ?? (path.endsWith("/status") ? {} : []) },
    });
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/topology/logical");
  const list = page.locator(".logical-list");
  const device = list.getByRole("button", { name: /192\.168\.10\.7/ });
  await expect(device).toContainText("Office");
  await expect(list).not.toContainText("ld_sw");
  await device.click();
  const drawer = page.locator(".logical-canvas .logical-side-panel");
  await expect(drawer).toContainText("fd00::7");
  await expect(drawer).not.toContainText("ld_sw");
  await drawer.getByRole("button", { name: "Close" }).click();
  await page.setViewportSize({ width: 1440, height: 900 });
  const card = page.locator(".logical-flow .is-lan_client");
  await expect(card).toBeInViewport();
  await card.click();
  await expect(page.locator(".logical-side-panel")).toContainText("fd00::7");
  await expect
    .poll(() =>
      card.evaluate((el) => {
        const panel = document
          .querySelector(".logical-side-panel")!
          .getBoundingClientRect();
        const card = el.getBoundingClientRect();
        return (
          card.right <= panel.left ||
          card.top >= panel.bottom ||
          card.bottom <= panel.top
        );
      }),
    )
    .toBe(true);
  await expect(card).toBeInViewport({ ratio: 0.999 });
});

async function linkExistingBridge(page: Page, name: string) {
  await page.getByRole("button", { name: "Add LAN", exact: true }).click();
  const editor = page.locator(".physical-detail-aside .editor");
  await editor.locator(".n-select").click();
  const pick = (text: string) =>
    page
      .locator(".n-base-select-option")
      .getByText(text, { exact: true })
      .click();
  await pick("Use existing interface");
  await editor.getByLabel("Linked adapter", { exact: true }).click();
  await pick(name);
  await editor.getByLabel("Network name").fill(name);
}

test("docker0 can host LAN IPv6 without handing its bridge or ports to Landscape", async ({
  page,
}) => {
  const id = "00000000-0000-4000-8000-000000000042";
  const topology: LanTopology = { networks: [], members: [] };
  const writes: string[] = [];
  let enabled = false;
  const unmanaged = ["docker0", "veth0", "eth0"].map((iface_name, i) => ({
    status: {
      iface_name,
      index: 42 + i,
      mac: "02:00:00:00:00:0" + i,
      dev_type: "ethernet",
      dev_kind: ["bridge", "veth", "unknow"][i],
      controller_id: i === 1 ? 42 : undefined,
      dev_status: { t: "up" },
      carrier: true,
    },
  }));
  await page.route("**/api/v1/interfaces/all", (route) =>
    route.fulfill({ json: { data: { managed: [], unmanaged } } }),
  );
  await page.route("**/api/v1/services/**", (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname.split("/services/")[1];
    if (req.method() !== "GET") writes.push(path);
    let data: unknown = path.endsWith("/status") ? {} : [];
    if (path === "lan-networks/topology") data = topology;
    if (path === "lan-networks/status")
      data = { pending: false, missing_ifaces: [], svis: [], ifaces: [] };
    if (path === "lan-networks" && req.method() === "POST") {
      const network = { ...req.postDataJSON(), id, update_at: 1 };
      topology.networks.push(network);
      data = network;
    }
    if (path === "lan/networks")
      data = topology.networks.map((n) => ({ ...n, iface_name: "docker0" }));
    if (path === "lan_ipv6/status" && topology.networks.length)
      data = { [id]: { t: enabled ? "running" : "disabled" } };
    if (path === "lan_ipv6/" + id)
      data = {
        lan_network_id: id,
        enable: false,
        config: { mode: "slaac", ra_flag: {}, prefix_groups: [] },
      };
    if (path === "lan_ipv6/" + id && req.method() === "PUT") {
      expect(req.postDataJSON()).toMatchObject({
        lan_network_id: id,
        enable: true,
      });
      enabled = true;
    }
    return route.fulfill({ json: { data } });
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/topology/physical");
  const panel = page.locator(".physical-detail-aside");
  const select = (name: string) =>
    page
      .locator(".tree-name")
      .filter({ hasText: new RegExp("^" + name + "$") })
      .first()
      .click();
  const create = page.getByRole("button", { name: "Create LAN network" });
  await select("docker0");
  await expect(panel).toContainText("Managed by Docker");
  await expect(create).toHaveCount(0);
  const unlinked = page
    .locator(".tree-row")
    .filter({ hasText: "docker0" })
    .first();
  await unlinked.getByRole("button", { name: "Manage", exact: true }).click();
  await expect(page.locator(".n-modal")).toContainText(
    "Docker still creates and removes the bridge",
  );
  await page
    .locator(".n-modal")
    .getByRole("button", { name: "Cancel" })
    .click();
  await linkExistingBridge(page, "docker0");
  await expect(panel).toContainText("Use existing interface");
  await expect(panel.locator(".linked-iface .n-select")).toContainText(
    "docker0",
  );
  await panel.getByRole("button", { name: "Enter manually" }).click();
  const adapter = panel.getByLabel("Linked adapter");
  await adapter.fill("veth0");
  await expect(page.getByRole("button", { name: "Save LAN" })).toBeDisabled();
  await adapter.fill("docker0");
  await panel.getByRole("button", { name: "Select from list" }).click();
  await panel.getByLabel("Network name").fill("Containers");
  expect(writes).toEqual([]);
  await page.getByRole("button", { name: "Save LAN" }).click();
  await expect(panel.getByRole("button", { name: "Edit LAN" })).toBeVisible();
  expect(topology.networks[0].mode).toEqual({
    t: "interface",
    iface_name: "docker0",
    create_bridge: false,
  });
  await expect(
    panel.getByRole("button", { name: "Add interface" }),
  ).toHaveCount(0);
  const group = page.locator(".network-section");
  await expect(group.locator(".tree-branch")).toHaveCount(1);
  const docker = group.locator(".lan-row");
  await expect(docker).toContainText("docker0");
  await expect(docker).toContainText("Managed by Docker");
  await expect(
    docker.getByRole("button", { name: "Manage", exact: true }),
  ).toHaveCount(0);
  await panel.getByRole("button", { name: "Manage", exact: true }).click();
  const modal = page.locator(".n-modal");
  await expect(modal.getByText("Device management")).toHaveCount(0);
  await expect(modal.getByText(/will remain in the LAN zone/)).toBeVisible();
  await modal.getByRole("button", { name: "Cancel" }).click();
  await expect(modal).toHaveCount(0);
  await expect(panel).not.toContainText("veth0");
  await expect(group.locator(".is-child")).toContainText("veth0");
  await expect(
    group.locator(".is-child").getByRole("button", { name: /Actions/ }),
  ).toHaveCount(0);
  const toggle = docker.locator(".tree-toggle");
  await toggle.click();
  await expect(group.locator(".is-child")).toHaveCount(0);
  await toggle.click();
  await expect(group.locator(".is-child")).toContainText("veth0");
  const search = page.locator(".physical-search input");
  for (const query of ["veth0", "Containers", "docker0"]) {
    await search.fill(query);
    await expect(docker.locator(".tree-name")).toHaveText("Containers");
  }
  await search.clear();
  await select("Containers");
  await expect(panel.locator(".editor strong").first()).toHaveText(
    "Containers",
  );
  await expect(create).toHaveCount(0);
  await panel.getByRole("button", { name: /LAN IPv6.*Disabled/ }).click();
  const dialog = page.getByRole("dialog");
  // The switch is mounted before the configuration loads after the opening animation.
  await expect(dialog.locator(".mode-settings-grid")).toBeVisible();
  const enable = dialog.getByRole("switch", { name: "Enable", exact: true });
  await enable.click();
  await expect(enable).toBeChecked();
  await dialog.getByRole("button", { name: "Update", exact: true }).click();
  await expect(
    panel.getByRole("button", { name: /LAN IPv6.*Running/ }),
  ).toBeVisible();
  expect(writes).toEqual(["lan-networks", "lan_ipv6/" + id]);
  await select("veth0");
  await expect(panel).toContainText("docker0");
  await expect(panel.getByTestId("topology-detach-controller")).toHaveCount(0);
  await select("eth0");
  await expect(panel.getByTestId("topology-attach-controller")).toHaveCount(0);
});

test("keeps interface adoption separate from linking br-1 to a LAN", async ({
  page,
}) => {
  const id = "00000000-0000-4000-8000-000000000043";
  // Display names do not reserve interfaces. This LAN owns br-3, leaving br-2 free.
  const topology: LanTopology = {
    networks: [
      {
        id: "00000000-0000-4000-8000-000000000044",
        name: "br-2",
        mode: { t: "interface", iface_name: "br-3", create_bridge: true },
        update_at: 1,
      },
    ],
    members: [],
  };
  const writes: string[] = [];
  const unmanaged = ["eth0", "br-1", "br-2", "br-3", "veth123"].map(
    (iface_name, i) => ({
      status: {
        iface_name,
        index: i + 2,
        mac: i === 1 ? "02:00:00:00:00:01" : undefined,
        dev_type: "ethernet",
        dev_kind: i === 0 ? "unknow" : i === 4 ? "veth" : "bridge",
        controller_id: i === 4 ? 5 : undefined,
        dev_status: { t: "up" },
        carrier: true,
      },
    }),
  );
  const managed = {
    status: unmanaged[0].status,
    config: {
      name: "eth0",
      zone_type: "undefined",
      create_dev_type: { t: "no_need_to_create" },
    },
  };
  let adopted = false;
  await page.route("**/api/v1/interfaces/**", (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname.split("/interfaces/")[1];
    if (req.method() !== "GET") writes.push(path);
    if (path === "manage/eth0" && req.method() === "POST") {
      expect(req.postDataJSON()).toEqual({
        zone: "undefined",
        lifecycle: "external",
      });
      adopted = true;
    }
    if (path === "manage/eth0" && req.method() === "DELETE") adopted = false;
    const data =
      path === "all"
        ? {
            managed: adopted ? [managed] : [],
            unmanaged: adopted ? unmanaged.slice(1) : unmanaged,
          }
        : null;
    return route.fulfill({ json: { data } });
  });
  await page.route("**/api/v1/services/**", (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname.split("/services/")[1];
    if (req.method() !== "GET") writes.push(path);
    let data: unknown = path.endsWith("/status") ? {} : [];
    if (path === "lan-networks/topology") data = topology;
    if (path === "lan-networks/status")
      data = {
        pending: false,
        missing_ifaces: unmanaged.some((d) => d.status.iface_name === "br-1")
          ? []
          : ["br-1"],
        svis: [],
        ifaces: [],
      };
    if (path === "lan-networks" && req.method() === "POST") {
      const network = { ...req.postDataJSON(), id, update_at: 1 };
      topology.networks.push(network);
      data = network;
    }
    if (path === "lan/networks")
      data = topology.networks.map((n) => ({
        ...n,
        iface_name: n.mode.t === "interface" ? n.mode.iface_name : undefined,
      }));
    if (path === "dhcp_v4/status") data = { [id]: { t: "running" } };
    if (path === "lan_ipv6/status") data = { [id]: { t: "disabled" } };
    return route.fulfill({ json: { data } });
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/topology/physical");
  const panel = page.locator(".physical-detail-aside");
  const row = (name: string) =>
    page.locator(".tree-row:not(.lan-row)").filter({
      has: page
        .locator(".tree-name")
        .filter({ hasText: new RegExp("^" + name + "$") }),
    });
  const manage = { name: "Manage", exact: true };
  const create = { name: "Create LAN network" };
  const nic = row("eth0");
  const bridge = row("br-1");
  const group = page.locator(".network-section");
  await expect(group.getByRole("heading")).toHaveText("LAN Networks & Bridges");
  await expect(group.locator(".tree-branch")).toHaveCount(3);
  const owned = group.locator(".lan-row").filter({ hasText: "br-3" });
  await expect(owned.locator(".tree-name")).toHaveText("br-2");
  await expect(owned).toContainText("Managed bridge");
  await expect(owned.getByRole("button", create)).toHaveCount(0);
  await owned.locator(".tree-name").click();
  await expect(panel.locator(".editor strong").first()).toHaveText("br-2");
  await expect(panel.locator(".lan-summary")).toContainText("br-3");
  await expect(panel.locator(".editor input")).toHaveCount(0);
  await expect(
    owned.getByRole("button", { name: "Add interface" }),
  ).toBeVisible();
  await expect(panel).toContainText("Managed bridge");
  await expect(panel).toContainText("External ports (veth123)");
  await expect(
    panel.getByRole("button", { name: "Add interface" }),
  ).toHaveCount(0);
  await expect(
    group
      .locator(".is-child")
      .filter({ hasText: "veth123" })
      .getByRole("button", { name: /Actions/ }),
  ).toHaveCount(0);
  await expect(
    page.locator(".tree-name").filter({ hasText: "veth123" }),
  ).toHaveCount(1);
  await panel.getByRole("button", { name: "Edit LAN" }).click();
  await expect(panel.getByLabel("Bridge name")).toHaveValue("br-3");
  await expect(
    panel.getByRole("button", { name: "Remove LAN" }),
  ).toBeDisabled();
  await nic.locator(".tree-name").click();
  await expect(nic.getByRole("button", create)).toHaveCount(0);
  await expect(panel.getByRole("button", create)).toHaveCount(0);
  await nic.getByRole("button", manage).click();
  const modal = page.locator(".n-modal");
  await expect(modal.getByText("Device management")).toHaveCount(0);
  expect(writes).toHaveLength(0);
  await modal.getByRole("button", { name: "Confirm management" }).click();
  await expect(nic.getByRole("button", manage)).toHaveCount(0);
  await expect(owned.getByRole("button", manage)).toHaveCount(0);
  await bridge.getByRole("button", manage).click();
  await expect(modal.getByText("Device management")).toBeVisible();
  await modal
    .getByRole("button", { name: "Help for Device management" })
    .hover();
  await expect(page.getByText(/Choose who creates and restores/)).toBeVisible();
  await modal
    .getByText("Landscape manages the device", { exact: true })
    .click();
  await modal.getByRole("button", { name: "Cancel" }).click();
  await expect(modal).toHaveCount(0);
  await bridge.locator(".tree-name").click();
  await expect(page.getByRole("button", create)).toHaveCount(0);
  await linkExistingBridge(page, "br-1");
  await expect(panel.getByLabel("Network name")).toHaveValue("br-1");
  await expect(panel).toContainText("Use existing interface");
  await expect(panel.locator(".linked-iface .n-select")).toContainText("br-1");
  expect(writes).toEqual(["manage/eth0"]);
  await page.getByRole("button", { name: "Save LAN" }).click();
  await expect(page.locator(".lan-row")).toHaveCount(2);
  expect(topology.networks[1]).toMatchObject({
    name: "br-1",
    mode: { t: "interface", iface_name: "br-1", create_bridge: false },
  });
  await expect(bridge).toHaveCount(0);
  await expect(group.locator(".tree-branch")).toHaveCount(3);
  await expect(row("br-2").getByRole("button", create)).toHaveCount(0);
  const merged = group.locator(".lan-row").filter({ hasText: "br-1" });
  await expect(merged.getByText("br-1", { exact: true })).toHaveCount(1);
  await expect(merged.getByRole("button", create)).toHaveCount(0);
  await nic.locator(".tree-name").click();
  const search = page.locator(".physical-search input");
  await search.fill("02:00:00:00:00:01");
  await expect(group.locator(".tree-branch")).toHaveCount(1);
  await merged.locator(".tree-name").click();
  await expect(panel.getByRole("button", create)).toHaveCount(0);
  await expect(panel.locator(".editor strong").first()).toHaveText("br-1");
  await expect(panel).toContainText("02:00:00:00:00:01");
  await expect(panel).toContainText("Use existing interface");
  await expect(
    panel.getByRole("button", { name: /DHCPv4.*Running/ }),
  ).toBeVisible();
  await expect(
    panel.getByRole("button", { name: /LAN IPv6.*Disabled/ }),
  ).toBeVisible();
  await panel.getByRole("button", { name: "View interface" }).click();
  await expect(panel.locator(".topology-detail")).toBeVisible();
  await merged.locator(".tree-name").click();
  await expect(panel.locator(".lan-summary")).toContainText("br-1");
  await expect(merged).not.toHaveClass(/is-missing/);
  unmanaged.splice(1, 1);
  await page.reload();
  await expect(merged).toHaveClass(/is-missing/);
  await expect(merged).toContainText("Not present");
  await merged.locator(".tree-name").click();
  await expect(panel.locator(".lan-summary")).toContainText("br-1");
  await expect(panel).toContainText("Not present");
  await expect(panel).not.toContainText("Not bridged");
  await expect(page.getByText(/Waiting for interfaces/)).toHaveCount(0);
  expect(writes).toEqual(["manage/eth0", "lan-networks"]);
  await nic.getByRole("button", { name: "Stop managing" }).click();
  await modal.getByRole("button", { name: "Stop managing" }).click();
  await expect(nic.getByRole("button", manage)).toBeVisible();
  expect(writes).toEqual(["manage/eth0", "lan-networks", "manage/eth0"]);
});

test("large topologies open at readable scale and support wheel zoom and fit to view", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const networks = Array.from({ length: 14 }, (_, i) => ({
    id: `lan-${i}`,
    name: `LAN ${i}`,
    mode: { t: "vlan_filtering", vid: i + 10 },
  }));
  const svis = networks.map(({ mode }) => ({
    vid: mode.vid,
    ifindex: mode.vid,
    up: true,
  }));
  await page.route("**/api/v1/services/lan-networks/topology", (route) =>
    route.fulfill({ json: { data: { networks, members: [] } } }),
  );
  await page.route("**/api/v1/services/lan-networks/status", (route) =>
    route.fulfill({ json: { data: { svis, ifaces: [], missing_ifaces: [] } } }),
  );

  for (const path of ["/", "/topology/logical"]) {
    await page.goto(path);
    const map = page.locator(".logical-flow");
    const router = map.locator(".is-router");
    const lans = map.locator(".is-lan_network");
    const zoom = () =>
      router.evaluate(
        (node) =>
          node.getBoundingClientRect().width /
          (node as HTMLElement).offsetWidth,
      );
    await expect(lans).toHaveCount(networks.length);
    await router.hover();
    await expect(router).toBeInViewport({ ratio: 0.99 });
    await expect(lans.first()).not.toBeInViewport();
    const initialZoom = await zoom();
    expect(initialZoom).toBeGreaterThanOrEqual(0.89);

    await page.mouse.wheel(0, -200);
    await expect.poll(zoom).toBeGreaterThan(initialZoom + 0.1);
    await page.mouse.wheel(0, 400);
    await expect.poll(zoom).toBeLessThan(initialZoom - 0.1);

    await page.getByRole("button", { name: "Fit to view" }).click();
    await expect(lans.first()).toBeInViewport({ ratio: 0.99 });
    await expect(lans.last()).toBeInViewport({ ratio: 0.99 });
  }
});

test("dashboard opens local details before navigating to a LAN or filtered IP allocation", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const network = {
    id: "office",
    name: "Office",
    mode: { t: "vlan_filtering", vid: 10 },
  };
  const services: Record<string, unknown> = {
    "lan-networks/topology": { networks: [network], members: [] },
    "lan-networks/status": {
      svis: [{ vid: 10, ifindex: 10, up: true }],
      ifaces: [],
      missing_ifaces: [],
    },
    "lan/networks": [{ ...network, iface_name: "ld_sw.10", vid: 10 }],
    "routing/status": {
      ipv4_wan: [],
      ipv6_wan: [],
      ipv4_lan: [
        {
          owner: "office",
          info: {
            iface_name: "ld_sw.10",
            iface_ip: "192.168.10.1",
            prefix: 24,
            ifindex: 10,
          },
        },
      ],
      ipv6_lan: [],
    },
    "wan-links": [
      {
        id: "wan",
        name: "Fiber",
        attach_iface_name: "wan0",
        session: { kind: { t: "ethernet" } },
      },
    ],
    lan_devices: Array.from({ length: 10 }, (_, index) => ({
      entry_id: "device-" + index,
      hostname: "Office PC " + index,
      device_id: index === 7 ? "registered" : undefined,
      mac: index === 7 ? "02:00:00:00:00:07" : undefined,
      iface_name: index === 7 ? undefined : index === 0 ? "other" : "ld_sw.10",
      online: index !== 7,
      ipv6_addrs: [],
      arp_presence: [],
      last_active: index === 7 ? 0 : 1000,
    })),
  };
  await page.route("**/api/v1/devices/all", (route) =>
    route.fulfill({
      json: {
        data: [
          {
            id: "registered",
            name: "Office PC 7",
            fake_name: "Blue Moon",
            icon: { t: "preset", name: "desktop" },
            show_in_topology: true,
            mac: "02:00:00:00:00:07",
            lan_network_id: "office",
            tag_ids: [],
          },
        ],
      },
    }),
  );
  await page.route("**/api/v1/services/**", (route) => {
    const path = new URL(route.request().url()).pathname.split("/services/")[1];
    return route.fulfill({
      json: { data: services[path] ?? (path.endsWith("/status") ? {} : []) },
    });
  });
  await page.goto("/");
  const map = page.locator(".logical-flow");
  const toolbar = page.locator(".logical-toolbar");
  const clients = toolbar.getByRole("button", { name: "Show all devices" });
  await expect(clients).toHaveAttribute("aria-pressed", "false");
  const lan = map.locator(".is-lan_network");
  await expect(lan).toContainText("VLAN 10");
  await expect(lan).toContainText("192.168.10.1/24");
  await expect(lan).not.toContainText("ld_sw");
  await expect(lan).toContainText("8/9 online");
  await expect(map.locator(".is-lan_clients")).toHaveCount(0);
  const pinned = map.locator(".is-lan_client");
  await expect(pinned).toHaveCount(1);
  await expect(pinned).toContainText("Office PC 7");
  const privacy = page
    .getByRole("banner")
    .getByRole("button", { name: "Privacy Mode" });
  await privacy.click();
  await expect(pinned).toContainText("Blue Moon");
  await privacy.click();
  const icon = await pinned
    .locator(".logical-node__icon svg")
    .evaluate((el) => el.innerHTML);
  await expect(pinned).toHaveClass(/is-offline/);
  const bounds = (await map.boundingBox())!;
  const tools = (await toolbar.boundingBox())!;
  expect(tools.y - bounds.y).toBeCloseTo(12, 0);
  expect(tools.x - bounds.x).toBeCloseTo(12, 0);
  await lan.click();
  const panel = page.locator(".logical-side-panel");
  await expect(panel).toContainText("VLAN network");
  await expect(panel.getByRole("button", { name: "Manage LAN" })).toBeVisible();
  await expect(page).toHaveURL("/");
  await expect(map).toHaveJSProperty("clientWidth", bounds.width - 2);
  await map.locator(".is-router").click();
  await expect(panel).toContainText("Active Connections");
  await expect(panel).toContainText("8/9 online");
  await expect(panel.locator(".logical-detail__footer")).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(panel).toHaveCount(0);
  await clients.click();
  const group = map.locator(".is-lan_clients");
  const offline = group.getByRole("button", { name: "Office PC 7" });
  await expect(offline).toHaveClass(/is-offline/);
  expect(await offline.locator("svg").evaluate((el) => el.innerHTML)).toBe(
    icon,
  );
  await expect(offline).toHaveText("");
  await offline.click();
  await expect(panel).toContainText("Offline");
  await expect(panel.locator("h3")).toHaveText("Office PC 7");
  await privacy.click();
  await expect(group.getByRole("button", { name: "Blue Moon" })).toBeVisible();
  await expect(panel.locator("h3")).toHaveText("Blue Moon");
  await expect(panel).not.toContainText("Office PC 7");
  await expect(panel).not.toContainText("02:00:00:00:00:07");
  await privacy.click();
  await expect(page).toHaveURL("/");
  await panel.getByRole("button", { name: "Open IP Allocation" }).click();
  await expect(page.locator("tr.highlighted")).toContainText("Office PC 7");
  await expect(page).toHaveURL("/network/lan-devices?device_id=registered");
  await page.goto("/");
  await expect(clients).toHaveAttribute("aria-pressed", "true");
  await clients.click();
  await expect(pinned).toHaveCount(1);
  await page.goto("/topology/logical");
  await expect(clients).toHaveCount(0);
  await expect(
    toolbar.getByRole("button", { name: "Clients" }),
  ).toHaveAttribute("aria-pressed", "true");
  await group.locator(".logical-node__header").click();
  await privacy.click();
  await expect(panel).toContainText("Blue Moon");
  await expect(panel).not.toContainText("Office PC");
  await privacy.click();
  await panel.getByRole("button", { name: "Open IP Allocation" }).click();
  await expect(page.locator(".device-table tbody tr")).toHaveCount(8);
  await expect(page.locator(".device-table")).not.toContainText("Office PC 7");
  await page.locator(".device-filters .n-select").nth(1).click();
  await page
    .locator(".n-base-select-option")
    .getByText("All", { exact: true })
    .click();
  await expect(page.locator(".device-table tbody tr")).toHaveCount(9);
  await expect(
    page.locator(".device-table tbody tr").filter({ hasText: "Office PC 7" }),
  ).toContainText("Offline");
  await expect(page.locator(".device-table")).not.toContainText("Office PC 0");
});

for (const moved of [false, true]) {
  test(`clears a saved attachment for a ${moved ? "moved" : "missing"} bridge port`, async ({
    page,
  }) => {
    const port = moved ? "eth-moved" : "eth-off";
    const live = (
      iface_name: string,
      index: number,
      controller_id?: number,
    ) => ({
      iface_name,
      index,
      controller_id,
      dev_kind: controller_id ? "unknow" : "bridge",
      dev_type: "ethernet",
      dev_status: { t: "up" },
      carrier: true,
    });
    let attached = true;
    await page.route("**/api/v1/interfaces/**", (route) => {
      const req = route.request();
      const path = new URL(req.url()).pathname.split("/interfaces/")[1];
      if (path === "controller") {
        expect(req.postDataJSON()).toEqual({
          link_name: port,
          link_ifindex: moved ? 4 : 0,
          clear_saved_controller: "br-own",
          master_name: null,
          master_ifindex: null,
        });
        attached = false;
        return route.fulfill({ json: { data: null } });
      }
      const data =
        path === "all"
          ? {
              managed: [
                {
                  config: {
                    name: "br-own",
                    zone_type: "undefined",
                    lifecycle: "landscape",
                    create_dev_type: { t: "bridge" },
                    enable_in_boot: true,
                  },
                  status: live("br-own", 2),
                },
                {
                  config: {
                    name: port,
                    zone_type: "undefined",
                    lifecycle: "external",
                    controller_name: attached ? "br-own" : null,
                    create_dev_type: { t: "no_need_to_create" },
                    enable_in_boot: true,
                  },
                  status: moved ? live(port, 4, 3) : null,
                },
              ],
              unmanaged: moved ? [{ status: live("br-other", 3) }] : [],
            }
          : [];
      return route.fulfill({ json: { data } });
    });
    await page.route("**/api/v1/services/**", (route) => {
      const path = new URL(route.request().url()).pathname.split(
        "/services/",
      )[1];
      let data: unknown = path.endsWith("/status") ? {} : [];
      if (path === "lan-networks/topology")
        data = { networks: [], members: [] };
      if (path === "lan-networks/status")
        data = { pending: false, missing_ifaces: [], svis: [], ifaces: [] };
      return route.fulfill({ json: { data } });
    });
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/topology/physical");
    const panel = page.locator(".physical-detail-aside");
    const select = (name: string) =>
      page
        .locator(".tree-name")
        .filter({ hasText: new RegExp("^" + name + "$") })
        .first()
        .click();
    await select("br-own");
    await expect(
      panel.getByText("Landscape manages the device", { exact: true }),
    ).toHaveCount(1);
    await select(port);
    const clear = panel.getByTestId("topology-clear-controller");
    await expect(clear).toHaveText("Clear saved attachment");
    await expect(
      panel.getByText("Configuration only", { exact: true }),
    ).toHaveCount(0);
    await expect(panel.getByTestId("topology-detach-controller")).toHaveCount(
      0,
    );
    await expect(panel.getByText("br-own", { exact: true })).toBeVisible();
    if (moved) {
      await expect(
        panel.getByText("The port will stay attached to br-other."),
      ).toBeVisible();
    } else {
      await expect(panel.locator(".topology-detail__title")).toHaveText(port);
    }
    await clear.click();
    await expect(clear).toHaveCount(0);
    expect(attached).toBe(false);
    if (moved) {
      await expect(panel.getByText("br-other", { exact: true })).toBeVisible();
      await expect(panel.getByTestId("topology-detach-controller")).toHaveCount(
        0,
      );
    }
  });
}

test("LAN forwarding follows the actual hook and the selected VID", async ({
  page,
}) => {
  const names = ["lan0", "lan1", "lan1.40", "br0", "br1", "lan2", "lan3"];
  const managed = names.map((name, index) => ({
    config: {
      name,
      zone_type: "lan",
      wifi_mode: "undefined",
      create_dev_type:
        name === "lan1.40"
          ? { t: "vlan", parent_iface_name: "lan1", vlan_id: 40 }
          : { t: "no_need_to_create" },
    },
    status: {
      iface_name: name,
      index: index + 2,
      dev_type: "ethernet",
      carrier: true,
      dev_status: { t: "up" },
      dev_kind: name.startsWith("br")
        ? "bridge"
        : name === "lan1.40"
          ? "vlan"
          : "unknow",
    },
  }));
  const topology: LanTopology = {
    networks: [
      ...[10, 20].map((vid) => ({
        id: "v" + vid,
        name: "VLAN " + vid,
        enable_routing: true,
        mode: { t: "vlan_filtering" as const, vid },
      })),
      ...["br0", "br1", "lan1.40", "lan2"].map((iface_name) => ({
        id: iface_name,
        name: "Network " + iface_name,
        enable_routing: true,
        mode: {
          t: "interface" as const,
          iface_name,
          create_bridge: iface_name === "br0",
        },
      })),
    ],
    members: [
      { lan_network_id: "v10", iface_name: "lan0", tagged: false },
      { lan_network_id: "v20", iface_name: "lan0", tagged: true },
      { lan_network_id: "v10", iface_name: "lan1", tagged: true },
      { lan_network_id: "br0", iface_name: "lan3", tagged: false },
    ],
  };
  const ifaces = names.map((iface_name, index) => ({
    iface_name,
    ifindex: index + 2,
    up: true,
    tc: true,
    routed_vids: index < 2 ? [10] : [],
    xdp: iface_name === "lan0" || iface_name === "lan2",
    xdp_fallback: iface_name === "lan1" ? "not_requested" : "attach_failed",
  }));
  await page.route("**/api/v1/interfaces/all", (route) =>
    route.fulfill({ json: { data: { managed, unmanaged: [] } } }),
  );
  await page.route("**/api/v1/services/**", (route) => {
    const path = new URL(route.request().url()).pathname.split("/services/")[1];
    const data =
      path === "lan-networks/topology"
        ? topology
        : path === "lan-networks/status"
          ? {
              pending: false,
              svis: [],
              missing_ifaces: [],
              unsupported_ifaces: ["tun0"],
              ifaces,
            }
          : path.endsWith("/status")
            ? {}
            : [];
    return route.fulfill({ json: { data } });
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/topology/physical");
  await expect(page.locator(".lan-status")).toContainText(
    "The LAN on tun0 is unavailable",
  );
  const open = (name: string) =>
    page.locator(".lan-row").getByText(name, { exact: true }).click();
  const editor = page.locator(".editor");
  const summary = editor.locator(".lan-summary");
  const office = networkBranch(page, "VLAN 10");
  const guest = networkBranch(page, "VLAN 20");
  const shared = office.locator(".is-child").filter({ hasText: "lan0" });
  await expect(office.locator(".is-child .tree-name")).toHaveText([
    "lan0",
    "lan1",
  ]);
  await expect(office.locator(".is-child").first()).toContainText("Native");
  await expect(guest.locator(".is-child")).toContainText("Tagged");
  await guest.getByText("Tagged", { exact: true }).hover();
  await expect(page.getByText(/same VLAN ID/)).toBeVisible();
  await expect(
    networkBranch(page, "Network br0").locator(".is-child .tree-name"),
  ).toHaveText("lan3");
  await expect(
    networkBranch(page, "Network br0").locator(".is-child"),
  ).not.toContainText("Native");
  await expect(
    networkBranch(page, "Network lan2").locator(".is-child"),
  ).toHaveCount(0);
  const toggle = office.locator(".tree-toggle");
  await toggle.click();
  await expect(toggle).toHaveAttribute("aria-expanded", "false");
  await expect(office.locator(".is-child")).toHaveCount(0);
  await guest.getByRole("button", { name: "lan0", exact: true }).press("Enter");
  await expect(page.locator(".topology-detail__title")).toContainText("lan0");
  await toggle.click();
  await expect(office.locator(".is-child")).toHaveCount(2);
  await open("VLAN 10");
  await expect(summary.locator(".runtime")).toHaveCount(0);
  await expect(shared.locator(".runtime .n-tag")).toHaveText(["TC", "XDP"]);
  await expect(
    office
      .locator(".is-child")
      .filter({ hasText: "lan1" })
      .locator(".runtime .n-tag"),
  ).toHaveText(["TC"]);
  await office.getByRole("button", { name: "Help for XDP" }).hover();
  await expect(
    page.getByText("XDP not enabled for this interface"),
  ).toBeVisible();
  await open("VLAN 20");
  await expect(guest.locator(".is-child")).toContainText(
    "Forwarding inactive for VID 20",
  );
  await expect(guest.locator(".runtime .n-tag")).toHaveCount(0);
  await expect(editor).not.toContainText("lan0");
  await shared.getByRole("button", { name: "lan0", exact: true }).click();
  const memberships = page.locator(".membership");
  await expect(
    memberships.filter({ hasText: "VID 10" }).locator(".runtime .n-tag"),
  ).toHaveText(["TC", "XDP"]);
  await expect(memberships.filter({ hasText: "VID 20" })).toContainText(
    "Forwarding inactive for VID 20",
  );
  for (const name of ["br0", "br1", "lan1.40"]) {
    await open("Network " + name);
    await expect(summary.locator(".runtime .n-tag")).toHaveText(["TC"]);
    await expect(
      editor.getByRole("button", { name: "Help for XDP" }),
    ).toHaveCount(0);
    await expect(
      networkBranch(page, "Network " + name).locator(".runtime"),
    ).toHaveCount(0);
    if (name === "br0") {
      await expect(editor).not.toContainText("lan3");
      const port = networkBranch(page, "Network br0").locator(".is-child");
      await port.getByRole("button", { name: "Actions · lan3" }).click();
      await expect(
        page.getByText("Remove from LAN", { exact: true }),
      ).toBeVisible();
      await expect(page.getByText("Change mode", { exact: true })).toHaveCount(
        0,
      );
      await page.keyboard.press("Escape");
    }
  }
  await open("Network lan2");
  await expect(summary.locator(".runtime .n-tag")).toHaveText(["TC", "XDP"]);
});
