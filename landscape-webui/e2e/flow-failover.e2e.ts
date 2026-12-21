import type { ApiFlowConfig } from "@landscape-router/types/api/schemas";
import { expect, test } from "./fixtures";

test("failover reuses weights as priorities without changing target order", async ({
  page,
}) => {
  const links = ["Fiber", "Mobile"].map((name, i) => ({
    id: `00000000-0000-4000-8000-00000000000${i + 1}`,
    attach_iface_name: "wan" + i,
    name,
    session: { kind: { t: "ethernet" } },
  }));
  const targets = links.map((link, i) => ({
    target: { t: "interface" as const, link_id: link.id },
    weight: i === 0 ? 10 : 20,
  }));
  let flow: ApiFlowConfig = {
    id: "00000000-0000-4000-8000-000000000005",
    flow_id: 5,
    name: "Office",
    remark: "",
    enable: true,
    flow_match_rules: [],
    flow_targets: targets,
    balance_mode: { t: "dst_ip" },
  };
  await page.route("**/api/v1/services/wan-links", (route) =>
    route.fulfill({ json: { data: links } }),
  );
  await page.route("**/api/v1/docker/containers", (route) =>
    route.fulfill({ json: { data: [] } }),
  );
  await page.route("**/api/v1/flow/rules", (route) =>
    route.fulfill({ json: { data: [flow] } }),
  );
  await page.route("**/api/v1/flow/rules/" + flow.id, (route) => {
    if (route.request().method() === "PUT")
      flow = route.request().postDataJSON();
    return route.fulfill({ json: { data: flow } });
  });
  await page.goto("/flow");
  await expect(page.getByRole("link", { name: "Fiber" })).toHaveAttribute(
    "href",
    "/topology/physical?link=" + links[0].id,
  );
  const edit = page.getByRole("button", { name: "Edit", exact: true });
  await edit.click();
  await expect(page.getByPlaceholder("Weight", { exact: true })).toHaveCount(2);
  const help = page
    .getByText("Multi-Egress Load Balance Mode", { exact: true })
    .getByRole("button");
  const hcHint = page.getByText(
    /Exits without health checks count as available/,
  );
  await help.hover();
  await expect(page.getByText(/Per-Destination: traffic/)).toBeVisible();
  await expect(hcHint).toBeHidden();
  const priority = page.getByPlaceholder("Priority", { exact: true });
  await page.getByText("Failover", { exact: true }).click();
  await help.hover();
  await expect(hcHint).toBeVisible();
  await expect(
    page.getByText(/IPv4 and IPv6 fail over independently/),
  ).toBeVisible();
  await expect(page.getByText(/Per-Destination: traffic/)).toBeHidden();
  await expect(priority.first()).toHaveValue("10");
  await expect(priority.last()).toHaveValue("20");
  await page.getByText("Per-Connection", { exact: true }).click();
  await expect(priority).toHaveCount(0);
  await page.getByText("Failover", { exact: true }).click();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByText("· Priority 20", { exact: true })).toBeVisible();
  expect(flow.balance_mode).toEqual({ t: "failover" });
  expect(flow.flow_targets).toEqual(targets);
  await edit.click();
  await expect(priority.first()).toHaveValue("10");
  await expect(priority.last()).toHaveValue("20");
});
