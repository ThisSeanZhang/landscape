import { expect, test } from "./fixtures";

test("restart releases the old image and reopening Images refreshes usage", async ({
  page,
}) => {
  const app = { id: "app", name: "demo" };
  let inUse = true;
  let imageRequests = 0;
  for (const [path, data] of Object.entries({
    "system/info/capabilities": ["container"],
    "container/containers": [
      {
        container: {
          id: app.id,
          enable: true,
          config: { name: app.name, image: "demo:latest" },
        },
        runtime: { status: "running" },
      },
    ],
    "container/images/tasks": [],
    "container/networks": [],
    "container/registries": [],
  })) {
    await page.route("**/api/v1/" + path, (route) =>
      route.fulfill({ json: { data } }),
    );
  }
  await page.route("**/api/v1/container/images", (route) => {
    imageRequests++;
    return route.fulfill({
      json: {
        data: [
          { id: "sha256:old", references: [], used_by: inUse ? [app] : [] },
        ],
      },
    });
  });
  await page.route("**/api/v1/container/containers/app/restart", (route) => {
    inUse = false;
    return route.fulfill({ json: { data: { status: "running" } } });
  });

  await page.goto("/container");
  const images = page.getByText("Images (1)", { exact: true });
  await expect(images).toBeVisible();
  const before = imageRequests;
  await page.getByRole("button", { name: "Restart", exact: true }).click();
  await expect.poll(() => imageRequests).toBeGreaterThan(before);
  await images.click();
  const remove = page
    .getByRole("row")
    .filter({ hasText: "sha256:old" })
    .getByRole("button", { name: "Delete" });
  await expect(remove).toBeEnabled();
  await page.getByText("Containers (1)", { exact: true }).click();
  inUse = true;
  await images.click();
  await expect(remove).toBeDisabled();
});
