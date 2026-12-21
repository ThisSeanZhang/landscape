import { expect, test } from "./fixtures";

test("DNS upstream clipboard copies settings and keeps the destination version", async ({
  page,
}) => {
  await page.addInitScript(() => {
    let text = "";
    Object.defineProperty(navigator, "clipboard", {
      value: {
        writeText: async (value: string) => {
          text = value;
        },
        readText: async () => text,
      },
    });
  });
  const settings = {
    name: "Source",
    remark: "copied",
    ips: ["192.0.2.1"],
    mode: { t: "plaintext" },
    port: null,
    enable_ip_validation: false,
  };
  const source = { ...settings, id: "source", update_at: 10 };
  const target = { ...settings, name: "Target", id: "target", update_at: 20 };
  const base = "**/api/v1/dns/upstreams";
  await page.route(base, (route) =>
    route.fulfill({ json: { data: [source, target] } }),
  );
  for (const row of [source, target]) {
    await page.route(base + "/" + row.id, (route) =>
      route.fulfill({ json: { data: row } }),
    );
  }
  await page.goto("/dns/upstream");
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  const edit = button("Edit");
  const remark = page.getByPlaceholder("Used to differentiate");
  await edit.first().click();
  await expect(remark).toBeVisible();
  await button("Copy").click();
  const copied = await page.evaluate(async () =>
    JSON.parse(await navigator.clipboard.readText()),
  );
  expect(copied).toEqual(settings);
  await button("Cancel").click();
  await expect(remark).toBeHidden();

  // Older clients put the entire object on the clipboard.
  await page.evaluate(
    (row) => navigator.clipboard.writeText(JSON.stringify(row)),
    source,
  );
  for (const editing of [false, true]) {
    await (editing ? edit.last() : button("Create")).click();
    await expect(remark).toBeVisible();
    await button("Paste").click();
    const request = page.waitForRequest(
      (req) =>
        req.method() === (editing ? "PUT" : "POST") &&
        req.url().endsWith("/dns/upstreams" + (editing ? "/target" : "")),
    );
    await button("Save").click();
    expect((await request).postDataJSON()).toEqual(
      editing
        ? { ...settings, id: target.id, update_at: target.update_at }
        : settings,
    );
    await expect(remark).toBeHidden();
  }
});

for (const [path, api, fields] of [
  [
    "/flow",
    "flow/rules",
    {
      flow_id: 5,
      flow_match_rules: [],
      flow_targets: [],
      balance_mode: { t: "dst_ip" },
    },
  ],
  ["/firewall-nat/firewall", "firewall/blacklists", { source: [] }],
] as const) {
  test(
    api + " keeps the draft when the edited record was deleted",
    async ({ page }) => {
      const base = "**/api/v1/" + api;
      const row = {
        id: "office",
        name: "Office",
        remark: "",
        enable: true,
        update_at: 4,
        ...fields,
      };
      let removed = false;
      let reads = 0;
      await page.route(base, (route) => {
        reads++;
        return route.fulfill({ json: { data: removed ? [] : [row] } });
      });
      await page.route(base + "/office", (route) => {
        if (route.request().method() === "GET")
          return route.fulfill({ json: { data: row } });
        expect(route.request().method()).toBe("PUT");
        removed = true;
        return route.fulfill({
          status: 404,
          json: { message: "Rule no longer exists" },
        });
      });
      await page.goto(path);
      await page.getByRole("button", { name: "Edit", exact: true }).click();
      const dialog = page.getByRole("dialog");
      const name =
        path === "/flow"
          ? dialog.getByPlaceholder("the remark is shown")
          : dialog.getByRole("textbox").first();
      await expect(name).toHaveValue("Office");
      await name.fill("My draft");
      await dialog.getByRole("button", { name: "Save", exact: true }).click();
      await expect(page.getByText("Rule no longer exists")).toBeVisible();
      await expect(name).toHaveValue("My draft");
      expect(reads).toBe(1);
    },
  );
}
