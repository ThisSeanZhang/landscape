import { expect, test } from "@playwright/test";

for (const format of ["json", "yaml"]) {
  test(`renders the public OpenAPI ${format.toUpperCase()} document`, async ({
    page,
  }) => {
    const title = `Landscape ${format} test`;
    const body =
      format === "json"
        ? JSON.stringify({
            openapi: "3.1.0",
            info: { title, version: "1.0.0" },
            paths: {},
          })
        : `openapi: 3.1.0
info:
  title: ${title}
  version: 1.0.0
paths: {}
`;
    await page.route(`**/api/openapi.${format}`, (route) =>
      route.fulfill({
        contentType: `application/${format}`,
        headers: {
          "Content-Disposition": `attachment; filename="openapi.${format}"`,
        },
        body,
      }),
    );

    await page.goto(format === "json" ? "/docs/" : "/docs/?format=yaml");
    await expect(page.getByRole("heading", { name: title })).toBeVisible();
    await expect(
      page.getByRole("link", { name: "Powered by Scalar" }),
    ).toBeHidden();
    await page.getByRole("button", { name: "Set dark mode" }).click();
    await expect(page.locator("body")).toHaveClass(/dark-mode/);
    const links = page.getByRole("navigation", { name: "Landscape API" });
    const sidebar = page.getByRole("complementary", { name: /sidebar/i });
    const home = sidebar.getByRole("link", { name: "Router home" });
    await expect(home).toBeInViewport();
    const footer = await home.boundingBox();
    expect(footer!.y).toBeGreaterThan(page.viewportSize()!.height - 65);
    await expect(home).toHaveAttribute("href", "/");
    await expect(links.getByText("Download OpenAPI spec")).toBeVisible();
    const quickStart = await links
      .getByRole("button", { name: "Quick start" })
      .boundingBox();
    const sdk = await links
      .getByRole("button", { name: "TypeScript SDK" })
      .boundingBox();
    expect(quickStart!.y).toEqual(sdk!.y);
    for (const extension of ["json", "yaml"]) {
      const name = `Download the OpenAPI specification as ${extension.toUpperCase()}`;
      const link = links.getByRole("link", { name });
      await expect(link).toHaveAttribute("title", name);
      await expect(link).toHaveAttribute("href", `/api/openapi.${extension}`);
      await expect(link).toHaveAttribute("download", "");
      const download = await link.boundingBox();
      expect(
        Math.abs(
          download!.y + download!.height / 2 - (sdk!.y + sdk!.height / 2),
        ),
      ).toBeLessThan(2);
    }
  });
}

test("featured clients switch the request example and keep More available", async ({
  page,
  baseURL,
}) => {
  const external: string[] = [];
  await page.route("**/*", (route) => {
    const url = new URL(route.request().url());
    if (url.origin === baseURL) return route.continue();
    external.push(url.href);
    return route.abort();
  });
  await page.route("**/api/openapi.json", (route) =>
    route.fulfill({
      json: {
        openapi: "3.1.0",
        info: { title: "Landscape API", version: "1.0.0" },
        paths: {
          "/api/v1/system/info": {
            get: {
              summary: "System info",
              responses: { "200": { description: "OK" } },
            },
          },
        },
      },
    }),
  );
  await page.goto("/docs/");
  const clients = page.getByRole("tablist", { name: "Client Libraries" });
  const tabs = clients.getByRole("tab");
  const examples = {
    Shell: "curl ",
    Python: "requests.get(",
    JavaScript: "fetch(",
    Rust: "reqwest::Client",
    Go: "http.NewRequest",
  };
  await expect(tabs).toHaveText(Object.keys(examples));
  await expect(tabs.first()).toHaveAttribute("aria-selected", "true");
  for (const [name, snippet] of Object.entries(examples)) {
    await clients.getByRole("tab", { name }).click();
    const example = page.locator("pre:visible");
    await expect(example).toContainText(snippet);
    await expect(example).toContainText(`${baseURL}/api/v1/system/info`);
  }
  await page.getByRole("button", { name: /Select from all clients/ }).click();
  await expect(page.getByText("Guzzle", { exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByText("Developer Tools", { exact: true })).toHaveCount(
    0,
  );
  await page.route("/api/v1/system/info", (route) =>
    route.fulfill({ json: { data: { name: "Local router" } } }),
  );
  await page
    .getByRole("button", { name: /Test Request/ })
    .first()
    .click();
  const request = page.waitForRequest(`${baseURL}/api/v1/system/info`);
  await page.getByRole("button", { name: /^Send/ }).first().click();
  expect((await request).method()).toBe("GET");
  expect(external).toEqual([]);
});

test.describe("mobile API docs", () => {
  test.use({ locale: "zh-CN", viewport: { width: 320, height: 640 } });

  test("keeps the home link available while scrolling", async ({ page }) => {
    await page.route("**/api/openapi.json", (route) =>
      route.fulfill({
        json: {
          openapi: "3.1.0",
          info: {
            title: "Landscape API",
            version: "1.0.0",
            description: "API details. ".repeat(500),
          },
          paths: {},
        },
      }),
    );
    await page.route("/", (route) =>
      route.fulfill({ body: "Home", contentType: "text/html" }),
    );
    await page.goto("/docs/");
    await expect(
      page.getByRole("heading", { name: "Landscape API" }),
    ).toBeVisible();
    await expect(page.getByText("客户端库", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "快速入门" }).click();
    await expect(page.locator("#quick-start")).toContainText("data.token");
    await page.getByRole("button", { name: "TypeScript SDK" }).click();
    await expect(page.locator("#sdk")).toContainText(
      "npm install @landscape-router/types axios",
    );
    await expect(page.locator("#sdk")).toContainText("loginHandler");
    await expect(page.locator("#sdk")).toContainText("getBasicSysInfo()");
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBe(320);
    await page.evaluate(() => window.scrollTo(0, 500));
    await expect
      .poll(() => page.evaluate(() => window.scrollY))
      .toBeGreaterThan(0);
    const home = page.getByRole("link", { name: "返回路由器主页" });
    await expect(home).toBeInViewport({ ratio: 1 });
    const links = page.getByRole("navigation", { name: "Landscape API" });
    await expect(links.getByText("下载 OpenAPI 文档")).toBeInViewport({
      ratio: 1,
    });
    for (const type of ["JSON", "YAML"]) {
      const name = `下载 ${type} 格式的 OpenAPI 文档`;
      await expect(links.getByRole("link", { name })).toBeInViewport({
        ratio: 1,
      });
    }
    await page.getByRole("button", { name: "快速入门" }).click();
    await expect(page.locator("#quick-start")).toBeInViewport({ ratio: 1 });
    await home.click();
    await expect(page).toHaveURL("/");
  });
});
