import { expect, test } from "./fixtures";
import type {
  LanTopologySnapshot,
  ReplaceLanTopology,
} from "@landscape-router/types/api/schemas";

test("edits LAN membership as a draft and applies a single topology", async ({
  page,
}) => {
  const id = "00000000-0000-4000-8000-000000000010";
  const ifaces = ["lan0", "lan1", "lan1.30"];
  let saved: LanTopologySnapshot = {
    revision: "a",
    topology: {
      networks: [{ id, vid: 10, name: "Office", pcp: 0 }],
      members: [{ lan_network_id: id, iface_name: "lan0", tagged: false }],
    },
  };
  const changes: ReplaceLanTopology[] = [];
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
      if (req.method() === "PUT") {
        if (stale)
          return route.fulfill({
            status: 409,
            json: { error_id: "config.conflict" },
          });
        const change = req.postDataJSON() as ReplaceLanTopology;
        changes.push(change);
        saved = { revision: String(changes.length), topology: change.topology };
      }
      data = saved;
    } else if (path === "lan/networks")
      data = saved.topology.networks.map((n) => ({
        ...n,
        iface_name: "ld_sw." + n.vid,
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
        { id: "orphan", kind: "route", enable: true, iface_name: "old-lan" },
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
  const apply = btn("Apply changes");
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
  await vid.fill("20");
  await vid.blur();
  const primary = app.locator(".iface").filter({ hasText: "lan0" });
  await primary.getByText("Native", { exact: true }).click();
  await expect(app.getByText(/only one native/)).toBeVisible();
  await primary.getByText("Tagged", { exact: true }).click();
  await expect(
    app
      .locator(".iface")
      .filter({ hasText: "lan1.30" })
      .getByText("Tagged", { exact: true })
      .locator(".."),
  ).toHaveClass(/disabled/);
  // Editing from the interface panel uses the very same unsaved LAN draft.
  await app
    .locator(".tree-name")
    .filter({ hasText: /^lan1$/ })
    .first()
    .click();
  const membership = app.locator(".membership").filter({ hasText: "Guest" });
  await membership.getByText("Native", { exact: true }).click();
  await membership.getByRole("button", { name: /Guest/ }).click();
  await expect(app.getByLabel("Network name")).toHaveValue("Guest");

  await btn("Validate").click();
  await expect(page.getByText("The topology is valid")).toBeVisible();
  expect(changes).toHaveLength(0);
  await apply.click();
  await confirm();
  await expect(app.getByText("Unsaved changes")).toBeHidden();
  expect(changes).toHaveLength(1);
  const guest = changes[0].topology.networks[1];
  expect(guest.name).toBe("Guest");
  expect(changes[0].topology.members[1]).toMatchObject({
    lan_network_id: guest.id,
    iface_name: "lan0",
    tagged: true,
  });
  expect(changes[0].topology.members[2]).toMatchObject({
    lan_network_id: guest.id,
    iface_name: "lan1",
    tagged: false,
  });
  await btn("Remove LAN").click();
  await confirm();
  await apply.click();
  await confirm();
  await expect.poll(() => changes.length).toBe(2);
  expect(changes[1].delete_ids).toEqual([guest.id]);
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
  await confirm();
  await expect(app.getByText(/topology has changed/)).toBeVisible();
  await expect(app.getByLabel("Network name")).toHaveValue("Keep edits");
  await expect(apply).toBeDisabled();
  expect(routeRequests).toEqual([]);
});
