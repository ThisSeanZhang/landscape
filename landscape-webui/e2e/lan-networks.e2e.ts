import { expect, test } from "./fixtures";
import type { LanTopology } from "@landscape-router/types/api/schemas";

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
  let assigned = false;
  const routeRequests: string[] = [];
  await page.route("**/api/v1/interfaces/all", (route) =>
    route.fulfill({
      json: {
        data: {
          unmanaged: [],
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
      expect(versions).toEqual(name === "lan0" ? { [id]: 1 } : {});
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
  await page.locator(".lan-row").filter({ hasText: "Office" }).click();
  const app = page.locator("body");
  await expect(
    app.getByText("XDP not enabled for this interface"),
  ).toBeVisible();
  const btn = (name: string) => app.getByRole("button", { name, exact: true });
  const apply = btn("Save LAN");
  const confirm = () =>
    page.locator(".n-popconfirm").getByRole("button").last().click();
  await app.locator(".n-select").first().click();
  await page
    .locator(".n-base-select-option")
    .getByText(/Office/)
    .click();
  await btn("Reassign").click();
  await expect(app.getByText("old-lan")).toBeHidden();
  expect(assigned).toBe(true);
  await page.getByRole("tab", { name: "Logical View" }).click();
  await page
    .locator(".logical-node__title")
    .filter({ hasText: "Office" })
    .first()
    .click();
  await page.getByRole("button", { name: "Manage LAN" }).click();
  await expect(page).toHaveURL(/topology\/physical/);
  await expect(app.getByLabel("Network name")).toHaveValue("Office");
  await page.getByRole("tab", { name: "Interface Management" }).click();
  await page
    .getByRole("button", { name: "Native 10", exact: true })
    .first()
    .click();
  await expect(app.getByLabel("Network name")).toHaveValue("Office");
  await expect(
    app.getByRole("button", { name: /LAN Route|Static routes/ }),
  ).toHaveCount(0);
  await expect(app.getByRole("button", { name: /LAN IPv6/ })).toBeVisible();
  await btn("Add LAN").click();
  await app.getByLabel("Network name").fill("Guest");
  const vid = app.getByLabel("VID", { exact: true });
  await vid.fill("30");
  await vid.blur();
  await expect(app.getByText(/VID 30 is already used/)).toBeVisible();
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
  const primary = app.locator(".iface").filter({ hasText: "lan0" });
  await expect(
    primary.getByText("Native", { exact: true }).locator(".."),
  ).toHaveClass(/disabled/);
  await primary.getByText("Tagged", { exact: true }).click();
  await expect(
    app
      .locator(".iface")
      .filter({ hasText: "lan1.30" })
      .getByText("Tagged", { exact: true })
      .locator(".."),
  ).toHaveClass(/disabled/);
  await expect.poll(() => changes.length).toBe(2);
  await app
    .locator(".tree-name")
    .filter({ hasText: /^lan1$/ })
    .first()
    .click();
  const membership = app.locator(".membership").filter({ hasText: "Guest" });
  await membership.getByText("Native", { exact: true }).click();
  await membership.getByRole("button", { name: /Guest/ }).click();
  await expect(app.getByLabel("Network name")).toHaveValue("Guest");

  await expect.poll(() => changes.length).toBe(3);
  expect(changes.slice(1)).toEqual([
    "lan-networks/ifaces/lan0",
    "lan-networks/ifaces/lan1",
  ]);
  expect(saved.members).toHaveLength(3);
  await btn("Remove LAN").click();
  await confirm();
  await expect.poll(() => changes.length).toBe(4);
  expect(changes[3]).toBe("lan-networks/" + guest);
  await page.locator(".lan-row").filter({ hasText: "Office" }).click();
  for (const [label, name, bridge] of [
    ["Managed bridge", "office-br", true],
    ["Use existing interface", "docker0", false],
  ] as const) {
    await btn("Add LAN").click();
    await app.locator(".editor .n-select").click();
    await page
      .locator(".n-base-select-option")
      .getByText(label, { exact: true })
      .click();
    await expect(vid).toHaveCount(0);
    const iface = app.getByLabel("Interface name", { exact: true });
    await iface.fill("lan0");
    await expect(apply).toBeDisabled();
    await iface.fill(name);
    await apply.click();
    await expect(apply).toBeHidden();
    expect(saved.networks[1].mode).toEqual({
      t: "interface",
      iface_name: name,
      create_bridge: bridge,
    });
    if (bridge) {
      await expect(
        app
          .locator(".iface")
          .filter({ hasText: "lan0" })
          .getByText("Native", { exact: true })
          .locator(".."),
      ).toHaveClass(/disabled/);
    } else {
      await expect(app.locator(".editor .iface")).toHaveCount(0);
    }
    await btn("Remove LAN").click();
    await confirm();
    await expect.poll(() => saved.networks.length).toBe(1);
    await page.locator(".lan-row").filter({ hasText: "Office" }).click();
  }
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(app.getByLabel("Network name")).toBeInViewport();
  await expect(apply).toBeHidden();
  await expect(
    app.getByRole("button", { name: /DHCPv4.*Running/ }),
  ).toBeVisible();
  stale = true;
  await app.getByLabel("Network name").fill("Keep edits");
  await expect(apply).toBeInViewport();
  await apply.click();
  await expect(app.getByText(/LAN has changed/)).toBeVisible();
  await expect(app.getByLabel("Network name")).toHaveValue("Keep edits");
  await expect(apply).toBeDisabled();
  expect(routeRequests).toEqual([]);
});
