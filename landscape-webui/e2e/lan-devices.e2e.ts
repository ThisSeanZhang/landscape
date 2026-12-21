/// <reference types="node" />
import type {
  DeviceTag,
  LanDeviceView,
  EnrolledDevice,
} from "@landscape-router/types/api/schemas";
import type { Page } from "@playwright/test";
import { expect, test } from "./fixtures";

async function showAllDevices(page: Page) {
  const status = page.locator(".device-filters .n-select").nth(1);
  await expect(status).toHaveText("Online");
  await status.click();
  await page
    .locator(".n-base-select-option")
    .getByText("All", { exact: true })
    .click();
}

test("refreshes an empty LAN device list and shows the new DHCP lease", async ({
  page,
}) => {
  const now = Date.now();
  const device = {
    entry_id: "lan0/02:00:00:00:00:42",
    mac: "02:00:00:00:00:42",
    hostname: "test-client",
    iface_name: "lan0",
    ipv4: { ip: "192.0.2.42", source: "lease" },
    dhcp_lease: { ip: "192.0.2.42", last_request: now, expires: now + 600_000 },
    ipv6_addrs: [],
    arp_presence: Array<boolean>(24).fill(false),
    last_active: now,
    online: true,
  } satisfies LanDeviceView;
  let devices: LanDeviceView[] = [];
  const endpoint = "**/api/v1/services/lan_devices";
  await page.route(endpoint, (route) =>
    route.fulfill({ json: { data: devices } }),
  );
  await page.route("**/api/v1/devices/all", (route) =>
    route.fulfill({ json: { data: [] } }),
  );
  await page.route("**/api/v1/devices/tags", (route) =>
    route.fulfill({ json: { data: [] } }),
  );

  await page.goto("/network/lan-devices");
  const refresh = page.getByRole("button", { name: "Refresh", exact: true });
  const emptyResponse = page.waitForResponse(endpoint);
  await refresh.click();
  await emptyResponse;
  await expect(page.getByText("No LAN devices observed yet")).toBeVisible();

  devices = [
    device,
    {
      entry_id: "device-without-mac",
      hostname: "ip-only-client",
      online: false,
      last_active: now,
      ipv6_addrs: [],
      arp_presence: [],
    },
  ];
  await refresh.click();
  const row = page
    .getByRole("row")
    .filter({ has: page.getByText(device.mac, { exact: true }) });
  await expect(row.getByText(device.ipv4.ip, { exact: true })).toBeVisible();
  await expect(row.getByText("DHCP", { exact: true })).toBeVisible();
  await expect(row.getByText(device.iface_name, { exact: true })).toBeVisible();
  await expect(row.getByRole("button")).toBeEnabled();
  const ipOnlyRow = page.getByRole("row").filter({ hasText: "ip-only-client" });
  await expect(ipOnlyRow).toHaveCount(0);
  await showAllDevices(page);
  await expect(ipOnlyRow.getByRole("button")).toBeDisabled();
  await expect(page.getByText("No LAN devices observed yet")).toBeHidden();

  await page.setViewportSize({ width: 390, height: 844 });
  const name = page.getByRole("button", { name: device.hostname, exact: true });
  await expect(name).toBeInViewport();
  await expect(page.getByText(device.mac, { exact: true })).toBeHidden();
  await name.click();
  await expect(page.getByText(device.mac, { exact: true })).toBeVisible();
  await expect(page).toHaveURL("/network/lan-devices");
  await expect(
    page.getByRole("button", { name: "Add Device Binding" }).first(),
  ).toBeEnabled();
  await page.locator(".device-filters .n-select").first().click();
  await page
    .locator(".n-base-select-option")
    .getByText("lan0", { exact: true })
    .click();
  await page.locator(".device-filters .n-select").nth(1).click();
  await page
    .locator(".n-base-select-option")
    .getByText("Offline", { exact: true })
    .click();
  await expect(page.getByText("No devices match these filters")).toBeVisible();
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(name).toBeVisible();
});

test("IP allocation aligns device names and combines tags with interface and status", async ({
  page,
}) => {
  const devices = [
    {
      entry_id: "a",
      device_id: "nas",
      hostname: "NAS",
      iface_name: "lan0",
      online: true,
    },
    {
      entry_id: "b",
      mac: "02:00:00:00:00:02",
      hostname: "Office printer",
      iface_name: "lan1",
      online: false,
    },
    { entry_id: "c", hostname: "Guest", iface_name: "lan1", online: true },
  ].map((device) => ({
    ...device,
    last_active: 0,
    arp_presence: [],
    ipv6_addrs: [],
  })) satisfies LanDeviceView[];
  const bindings: EnrolledDevice[] = [
    {
      id: "nas",
      name: "NAS",
      mac: "02:00:00:00:00:01",
      tag_ids: ["storage", "office"],
    },
    {
      id: "printer",
      name: "Printer",
      mac: "02:00:00:00:00:02",
      tag_ids: ["office"],
    },
  ];
  let tags = ["office", "storage"].map((id) => ({
    id,
    name: id.toUpperCase(),
    color: "#2080f0",
    update_at: 1,
  }));
  for (const [endpoint, data] of [
    ["devices/all", bindings],
    ["services/lan_devices", devices],
    ["services/lan/networks", []],
  ] as const) {
    await page.route("**/api/v1/" + endpoint, (route) =>
      route.fulfill({ json: { data } }),
    );
  }
  await page.route("**/api/v1/devices/tags", (route) =>
    route.fulfill({ json: { data: tags } }),
  );
  await page.goto("/network/lan-devices");
  const refresh = page.getByRole("button", { name: "Refresh", exact: true });
  await refresh.click();
  const rows = page.locator(".device-identity");
  await expect(rows).toHaveText(["NAS", "Guest"]);
  await showAllDevices(page);
  await expect(rows).toHaveText(["NAS", "Office printer", "Guest"]);
  await expect(rows.nth(0).locator(".n-icon")).toBeVisible();
  await expect(rows.nth(1).locator(".n-icon")).toBeVisible();
  await expect(rows.nth(2).locator(".n-icon")).toHaveCount(0);
  const enrolled = page.getByRole("link", { name: "Enrolled" });
  await expect(enrolled.nth(0)).toHaveAttribute("href", "/mac-binding?id=nas");
  await expect(enrolled.nth(1)).toHaveAttribute(
    "href",
    "/mac-binding?id=printer",
  );
  const positions = await rows.evaluateAll((items) =>
    items.map((item) => item.lastElementChild!.getBoundingClientRect().x),
  );
  expect(positions[1]).toEqual(positions[0]);
  expect(positions[2]).toEqual(positions[0]);
  const choose = async (index: number, text: string) => {
    await page.locator(".device-filters .n-select").nth(index).click();
    await page
      .locator(".n-base-select-option")
      .getByText(text, { exact: true })
      .click();
  };
  await choose(2, "OFFICE");
  await expect(rows).toHaveText(["NAS", "Office printer"]);
  await choose(0, "lan1");
  await expect(rows).toHaveText(["Office printer"]);
  await choose(1, "Online");
  await expect(page.getByText("No devices match these filters")).toBeVisible();
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(rows).toHaveCount(3);
  await page.setViewportSize({ width: 320, height: 720 });
  await choose(2, "STORAGE");
  await expect(rows).toHaveText(["NAS"]);
  tags = tags.filter((tag) => tag.id !== "storage");
  await refresh.click();
  await expect(rows).toHaveCount(3);
});

test("editing a binding saves its icon and dashboard marker and can reset both", async ({
  page,
}) => {
  let binding: EnrolledDevice = {
    id: "nas",
    name: "NAS",
    mac: "02:00:00:00:00:01",
    tag_ids: [],
    show_in_topology: false,
  };
  await page.route("**/api/v1/services/lan/networks", (route) =>
    route.fulfill({ json: { data: [] } }),
  );
  await page.route("**/api/v1/devices/all", (route) =>
    route.fulfill({ json: { data: [binding] } }),
  );
  await page.route("**/api/v1/devices/tags", (route) =>
    route.fulfill({ json: { data: [] } }),
  );
  await page.route("**/api/v1/devices/nas", (route) => {
    if (route.request().method() === "PUT")
      binding = route.request().postDataJSON();
    return route.fulfill({ json: { data: binding } });
  });
  await page.goto("/mac-binding");
  const card = page.locator(".n-card").filter({ hasText: "NAS" }).first();
  const label = "Show on dashboard topology";
  const marker = card.getByRole("img", { name: label });
  await expect(card).toBeVisible();
  await expect(marker).toHaveCount(0);
  for (const visible of [true, false]) {
    await card.getByRole("button", { name: "Edit Device Binding" }).click();
    const checkbox = page.getByRole("checkbox", { name: label });
    await expect(checkbox).toBeChecked({ checked: !visible });
    await page.getByRole("button", { name: "Choose device icon" }).click();
    const icons = page.getByRole("group", { name: "Choose device icon" });
    await expect(
      icons.getByRole("button", { name: visible ? "Generic" : "NAS" }),
    ).toHaveAttribute("aria-pressed", "true");
    await icons
      .getByRole("button", { name: visible ? "NAS" : "Generic" })
      .click();
    await checkbox.click();
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await expect(checkbox).toHaveCount(0);
    expect(binding.show_in_topology).toBe(visible);
    expect(binding.icon).toEqual({
      t: "preset",
      name: visible ? "nas" : "generic",
    });
    await expect(card.locator(".binding-icon")).toHaveAttribute(
      "title",
      visible ? "NAS" : "Generic",
    );
    await expect(marker).toHaveCount(visible ? 1 : 0);
  }
});

test("device cards stay the same height for long metadata and missing values", async ({
  page,
}) => {
  const devices = [
    { id: "empty", name: "Phone", mac: "02:00:00:00:00:01", tag_ids: [] },
    {
      id: "full",
      name: "Office workstation ".repeat(10),
      mac: "02:00:00:00:00:02",
      icon: { t: "preset", name: "desktop" },
      show_in_topology: true,
      ipv4: "192.0.2.1",
      ipv6: "::1234:5678:abcd:1234",
      tag_ids: [
        "office",
        "admin",
        "a long descriptive label",
        "local",
        "backup",
        "storage",
      ],
      remark: "Long note ".repeat(30),
    },
  ];
  await page.route("**/api/v1/services/lan/networks", (route) =>
    route.fulfill({ json: { data: [] } }),
  );
  await page.route("**/api/v1/devices/all", (route) =>
    route.fulfill({ json: { data: devices } }),
  );
  await page.route("**/api/v1/devices/tags", (route) =>
    route.fulfill({
      json: {
        data: devices[1].tag_ids.map((id) => ({
          id,
          name: id,
          color: "#123abc",
          update_at: 1,
        })),
      },
    }),
  );
  await page.goto("/mac-binding");
  const cards = page.locator(".binding-card");
  await expect(cards.last().locator(".more-tags")).toHaveText("+2");
  await expect(cards).toHaveCount(2);
  const full = cards.last();
  await expect(full.locator(".device-tag")).toHaveCount(4);
  await expect(cards.first().locator(".binding-icon")).toHaveAttribute(
    "title",
    "Generic",
  );
  for (const width of [1440, 320]) {
    await page.setViewportSize({ width, height: 850 });
    await expect(async () => {
      const sizes = await cards.evaluateAll((elements) =>
        elements.map((el) => ({
          height: el.clientHeight,
          overflow:
            el.scrollHeight > el.clientHeight ||
            el.scrollWidth > el.clientWidth,
        })),
      );
      expect(sizes[0].height).toBeGreaterThan(0);
      expect(sizes[1].height).toBe(sizes[0].height);
      expect(sizes.every((size) => !size.overflow)).toBe(true);
      const remark = (await full.locator(".remark").boundingBox())!;
      const tags = (await full.locator(".tags").boundingBox())!;
      expect(tags.y).toBeGreaterThanOrEqual(remark.y + remark.height);
      expect(tags.width).toBeGreaterThan(remark.width);
      const tagRows = await full
        .locator(".device-tag")
        .evaluateAll((items) =>
          items.map((item) => item.getBoundingClientRect().top),
        );
      expect(new Set(tagRows).size).toBe(1);
    }).toPass({ timeout: 3000 });
    await full.locator(".more-tags").click();
    await expect(page.locator(".extra-tags .device-tag")).toHaveText([
      "backup",
      "storage",
    ]);
    await full.locator(".more-tags").click();
    await expect(page.locator(".extra-tags")).toBeHidden();
  }
});

test("creates confirmed tags immediately, retains them on cancel and saves only IDs", async ({
  page,
}) => {
  const bindings: EnrolledDevice[] = [
    { id: "nas", name: "NAS", mac: "02:00:00:00:00:01", tag_ids: [] },
    { id: "pc", name: "PC", mac: "02:00:00:00:00:02", tag_ids: [] },
  ];
  let tags: DeviceTag[] = [];
  let saved: EnrolledDevice | undefined;
  await page.route("**/api/v1/services/lan/networks", (route) =>
    route.fulfill({ json: { data: [] } }),
  );
  await page.route("**/api/v1/devices/all", (route) =>
    route.fulfill({ json: { data: bindings } }),
  );
  await page.route("**/api/v1/devices/tags", (route) => {
    if (route.request().method() === "POST") {
      const tag = {
        ...route.request().postDataJSON(),
        id: tags.length ? "two" : "one",
        update_at: 1,
      };
      tags.push(tag);
      return route.fulfill({ json: { data: tag } });
    }
    return route.fulfill({ json: { data: tags } });
  });
  await page.route("**/api/v1/devices/tags/one", (route) => {
    if (route.request().method() === "DELETE") {
      tags = tags.filter((tag) => tag.id !== "one");
      bindings[0].tag_ids = bindings[0].tag_ids.filter((id) => id !== "one");
      return route.fulfill({ json: { data: null } });
    }
    tags[0] = route.request().postDataJSON();
    return route.fulfill({ json: { data: tags[0] } });
  });
  await page.route("**/api/v1/devices/nas", (route) => {
    if (route.request().method() === "PUT") {
      saved = route.request().postDataJSON();
      bindings[0] = saved!;
    }
    return route.fulfill({ json: { data: bindings[0] } });
  });

  await page.goto("/mac-binding");
  const manage = page.getByRole("button", { name: "Manage tags" });
  await manage.click();
  const manager = page.locator(".tag-manager");
  const name = manager.getByPlaceholder("Tag name");
  await name.fill(" IoT ");
  await manager.getByLabel("Tag color").fill("#336699");
  await manager.getByRole("button", { name: "Add tag" }).click();
  await expect(manager.locator(".tag-row")).toContainText("IoT");
  expect(tags[0].color).toBe("#336699");
  await name.fill("iot");
  await expect(manager.getByRole("alert")).toHaveText(
    "Tag name already exists",
  );
  await page.keyboard.press("Escape");
  await expect(manager).toHaveCount(0);

  const cards = page.locator(".binding-card");
  const picker = page.locator(".device-tag-picker");
  for (const save of [false, true]) {
    await cards
      .first()
      .getByRole("button", { name: "Edit Device Binding" })
      .click();
    await expect(page.getByPlaceholder("e.g. My phone")).toHaveValue("NAS");
    await picker.click();
    await page.keyboard.type("iot");
    await page
      .locator(".n-base-select-option")
      .getByText("IoT", { exact: true })
      .click();
    await page.keyboard.type(" IOT ");
    await expect(page.getByText("Tag already selected")).toBeVisible();
    await page.keyboard.press("Control+a");
    await page.keyboard.type("Office");
    if (!save) {
      await expect(page.getByText("Create “Office”")).toBeVisible();
      expect(tags).toHaveLength(1);
      await page.keyboard.press("Enter");
    } else {
      await page
        .locator(".n-base-select-option")
        .getByText("Office", { exact: true })
        .click();
    }
    await expect(picker).toContainText("Office");
    expect(tags.map((tag) => tag.name)).toEqual(["IoT", "Office"]);
    expect(saved).toBeUndefined();
    await page
      .getByRole("button", { name: save ? "Save" : "Cancel", exact: true })
      .click();
    await expect(picker).toHaveCount(0);
    if (!save) {
      expect(tags).toHaveLength(2);
      await expect(cards.first()).not.toContainText("Office");
      expect(saved).toBeUndefined();
    }
  }
  expect(saved).toMatchObject({ tag_ids: ["one", "two"] });
  expect(saved).not.toHaveProperty("new_tags");
  await expect(cards.first()).toContainText("Office");
  await page.locator(".tag-filter").click();
  await page
    .locator(".n-base-select-option")
    .getByText("IoT", { exact: true })
    .click();
  await expect(cards).toHaveCount(1);
  await manage.click();
  const row = manager.locator(".tag-row").filter({ hasText: /IoT|Home/ });
  await expect(row).toContainText("1 device");
  await row.getByRole("button", { name: "Edit" }).click();
  await name.fill("Home");
  await manager.getByRole("button", { name: "Save" }).click();
  await expect(cards.first()).toContainText("Home");
  await row.getByRole("button", { name: "Delete" }).click();
  await page
    .locator(".n-popconfirm")
    .getByRole("button", { name: "Delete" })
    .click();
  await expect(cards).toHaveCount(2);
  await expect(cards.first()).not.toContainText("Home");
  await expect(cards.first()).toContainText("Office");
});

async function openIconEditorFixture(page: Page) {
  const binding: EnrolledDevice = {
    id: "printer",
    name: "Printer",
    mac: "02:00:00:00:00:02",
    tag_ids: [],
    icon: { t: "preset", name: "printer" },
  };
  const mock = { binding, writes: 0 };
  for (const endpoint of ["services/lan/networks", "devices/tags"]) {
    await page.route("**/api/v1/" + endpoint, (route) =>
      route.fulfill({ json: { data: [] } }),
    );
  }
  await page.route("**/api/v1/devices/all", (route) =>
    route.fulfill({ json: { data: [mock.binding] } }),
  );
  await page.route("**/api/v1/devices/printer", (route) => {
    if (route.request().method() === "PUT") {
      mock.binding = route.request().postDataJSON();
      mock.writes++;
    }
    return route.fulfill({ json: { data: mock.binding } });
  });
  await page.goto("/mac-binding");
  return mock;
}

test("rasterizes uploads locally, keeps cancelled edits local and restores a preset", async ({
  page,
}) => {
  const mock = await openIconEditorFixture(page);
  const card = page.locator(".binding-card");
  const picker = page.getByRole("button", { name: "Choose device icon" });
  const edit = async () => {
    await card.getByRole("button", { name: "Edit Device Binding" }).click();
    await expect(page.getByPlaceholder("e.g. My phone")).toHaveValue("Printer");
    await picker.click();
  };
  const save = async () => {
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await expect(picker).toHaveCount(0);
  };
  await edit();
  await page.getByText("Upload", { exact: true }).click();
  const paste = page.getByPlaceholder("Or paste image Base64 or a data URL");
  await paste.fill("invalid!");
  await page.getByRole("button", { name: "Use pasted image" }).click();
  await expect(page.getByText(/Could not read the image/)).toBeVisible();
  const svg = Buffer.from(
    '<svg xmlns="http://www.w3.org/2000/svg" width="80" height="40"><rect width="80" height="40" fill="red"/><rect x="40" width="40" height="40" fill="blue"/></svg>',
  );
  await paste.fill("data:image/svg+xml;base64," + svg.toString("base64"));
  await page.getByRole("button", { name: "Use pasted image" }).click();
  const cropper = page.locator(".icon-cropper");
  const preview = cropper.locator(".crop-area");
  const confirm = cropper.getByRole("button", { name: "Use icon" });
  await expect(preview).toBeVisible();
  await expect(picker.locator("img")).toHaveCount(0);
  await confirm.click();
  await expect(picker.locator("img")).toHaveAttribute(
    "src",
    /^data:image\/png;base64,iVBOR/,
  );
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(picker).toHaveCount(0);
  expect(mock.writes).toBe(0);
  await expect(card.locator(".binding-icon img")).toHaveCount(0);
  const privacy = page
    .getByRole("banner")
    .getByRole("button", { name: "Privacy Mode" });
  const icon = card.locator(".binding-icon");
  await expect(icon).toHaveAttribute("title", "Printer");
  const printer = await icon.locator("svg").innerHTML();
  await privacy.click();
  await expect(privacy).toHaveAttribute("aria-pressed", "true");
  await expect(icon).toHaveAttribute("title", "Generic");
  await edit();
  const generic = page.getByRole("button", { name: "Generic", exact: true });
  expect(await icon.locator("svg").innerHTML()).toBe(
    await generic.locator("svg").innerHTML(),
  );
  expect(await picker.locator("svg").first().innerHTML()).toBe(printer);
  await page.getByText("Upload", { exact: true }).click();
  await page.locator(".icon-upload input[type=file]").setInputFiles({
    name: "printer.svg",
    mimeType: "image/svg+xml",
    buffer: svg,
  });
  await cropper.getByRole("button", { name: "Cancel" }).click();
  await expect(picker.locator("img")).toHaveCount(0);
  await picker.click();
  await page.getByText("Upload", { exact: true }).click();
  await paste.evaluate((element, source) => {
    const clipboardData = new DataTransfer();
    clipboardData.items.add(
      new File([source], "pasted.svg", { type: "image/svg+xml" }),
    );
    element.dispatchEvent(
      new ClipboardEvent("paste", {
        bubbles: true,
        cancelable: true,
        clipboardData,
      }),
    );
  }, svg.toString());
  const zoom = cropper.getByRole("slider");
  const samples = cropper.locator(".samples canvas");
  await expect(samples).toHaveCount(2);
  await expect(samples.first()).toHaveCSS("width", "22px");
  await expect(samples.last()).toHaveCSS("width", "48px");
  await preview.hover();
  await page.mouse.wheel(0, -100);
  await expect(zoom).not.toHaveValue("100");
  await page.mouse.wheel(0, 1000);
  await expect(zoom).toHaveValue("100");
  await zoom.press("End");
  await expect(zoom).toHaveValue("500");
  await cropper.getByRole("button", { name: "Reset" }).click();
  await expect(zoom).toHaveValue("100");
  await zoom.press("End");
  const box = (await preview.boundingBox())!;
  await page.mouse.move(box.x + box.width * 0.25, box.y + box.height * 0.5);
  await page.mouse.down();
  await page.mouse.move(box.x + box.width * 0.8, box.y + box.height * 0.5, {
    steps: 5,
  });
  await page.mouse.up();
  for (const sample of await samples.all()) {
    const pixel = await sample.evaluate((canvas: HTMLCanvasElement) => [
      ...canvas
        .getContext("2d")!
        .getImageData(canvas.width - 4, canvas.height / 2, 1, 1).data,
    ]);
    expect(pixel).toEqual([255, 0, 0, 255]);
  }
  await confirm.click();
  await expect(picker.locator("img")).toBeVisible();
  expect(mock.writes).toBe(0);
  await save();
  expect(mock.binding.icon).toMatchObject({
    t: "uploaded",
    png_base64: expect.stringMatching(/^iVBOR/),
  });
  await expect(icon).toHaveAttribute("title", "Generic");
  await expect(icon.locator("svg")).toBeVisible();
  await expect(icon.locator("img")).toHaveCount(0);
  await privacy.click();
  await expect(icon).toHaveAttribute("title", "Custom icon");
  await expect(card.locator(".binding-icon img")).toHaveJSProperty(
    "naturalWidth",
    128,
  );
  const rightPixel = await card
    .locator(".binding-icon img")
    .evaluate((img: HTMLImageElement) => {
      const ctx = document.createElement("canvas").getContext("2d")!;
      ctx.drawImage(img, 0, 0);
      return [...ctx.getImageData(110, 64, 1, 1).data];
    });
  expect(rightPixel).toEqual([255, 0, 0, 255]);
  await privacy.click();
  await expect(icon.locator("img")).toHaveCount(0);
  expect(mock.writes).toBe(1);
  await edit();
  await expect(picker.locator("img")).toBeVisible();
  await expect(page.locator(".icon-upload img")).toBeVisible();
  await page.getByText("Presets", { exact: true }).click();
  await generic.click();
  await save();
  expect(mock.binding.icon).toEqual({ t: "preset", name: "generic" });
  await expect(card.locator(".binding-icon img")).toHaveCount(0);
});

test("device saves wait for tag creation and lock the form during IP validation", async ({
  page,
}) => {
  const device = {
    id: "nas",
    name: "NAS",
    mac: "02:00:00:00:00:01",
    tag_ids: [],
    update_at: 3,
    lan_network_id: "lan1",
    ipv4: "192.0.2.10",
  };
  const base = "**/api/v1/devices/";
  let finishTag!: () => void;
  const tagPending = new Promise<void>((resolve) => {
    finishTag = resolve;
  });
  let finishValidation!: () => void;
  const validationPending = new Promise<void>((resolve) => {
    finishValidation = resolve;
  });
  let saving = false;
  const writes: EnrolledDevice[] = [];
  await page.route("**/api/v1/services/lan/networks", (route) =>
    route.fulfill({
      json: { data: [{ id: "lan1", name: "Home", iface_name: "eth0" }] },
    }),
  );
  await page.route(base + "all", (route) =>
    route.fulfill({ json: { data: [device] } }),
  );
  await page.route(base + "nas", (route) => {
    if (route.request().method() === "PUT")
      writes.push(route.request().postDataJSON());
    return route.fulfill({ json: { data: device } });
  });
  await page.route(base + "tags", async (route) => {
    if (route.request().method() === "GET")
      return route.fulfill({ json: { data: [] } });
    await tagPending;
    return route.fulfill({
      json: {
        data: { id: "office", name: "Office", color: "#2080f0", update_at: 4 },
      },
    });
  });
  await page.route(base + "validate_ip", async (route) => {
    if (saving) await validationPending;
    return route.fulfill({ json: { data: true } });
  });
  await page.goto("/mac-binding");
  await page.getByRole("button", { name: "Edit Device Binding" }).click();
  const name = page.getByPlaceholder("e.g. My phone");
  await expect(name).toHaveValue("NAS");
  await name.fill("New NAS");
  const save = page.getByRole("button", { name: /Save$/ });
  const picker = page.locator(".device-tag-picker");
  await picker.click();
  await page.keyboard.type("Office");
  const creating = page.waitForRequest(base + "tags");
  await page.keyboard.press("Enter");
  await creating;
  await expect(save).toBeDisabled();
  finishTag();
  await expect(picker).toContainText("Office");
  await expect(save).toBeEnabled();
  saving = true;
  const validating = page.waitForRequest(base + "validate_ip");
  await save.click();
  await validating;
  await expect(name).toBeDisabled();
  await expect(picker.locator("input").first()).toBeDisabled();
  await expect(save).toBeDisabled();
  expect(writes).toHaveLength(0);
  finishValidation();
  await expect(picker).toBeHidden();
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ name: "New NAS", tag_ids: ["office"] });
});

test("draws a transparent device icon and only writes it on device save", async ({
  page,
}) => {
  await page.setViewportSize({ width: 360, height: 760 });
  const mock = await openIconEditorFixture(page);
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  await button("Edit Device Binding").click();
  const picker = button("Choose device icon");
  const dialog = page.locator(".icon-painter");
  const area = dialog.locator(".draw-area");
  const confirm = button("Use icon");
  const open = async () => {
    await picker.click();
    await expect(button("Draw")).toBeInViewport({ ratio: 1 });
    await button("Draw").click();
    await expect(confirm).toBeDisabled();
    await area.hover();
  };
  await open();
  await area.click();
  await expect(confirm).toBeEnabled();
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(picker.locator("img")).toHaveCount(0);

  await open();
  await dialog.locator('input[type="color"]').fill("#ff0000");
  const { x, y, width } = (await area.boundingBox())!;
  const center = { x: x + width / 2, y: y + width / 2 };
  await page.mouse.move(x + width / 4, center.y);
  await page.mouse.down();
  await page.mouse.move(x + width * 0.75, center.y, { steps: 5 });
  await page.mouse.up();
  const pixel = () =>
    area.evaluate((c: HTMLCanvasElement) => [
      ...c.getContext("2d")!.getImageData(c.width / 2, c.height / 2, 1, 1).data,
    ]);
  expect(await pixel()).toEqual([255, 0, 0, 255]);
  await button("Eraser").click();
  await dialog.getByRole("slider").press("End");
  await page.mouse.click(center.x, center.y);
  expect(await pixel()).toEqual([0, 0, 0, 0]);
  await button("Undo").click();
  expect(await pixel()).toEqual([255, 0, 0, 255]);
  await button("Redo").click();
  expect(await pixel()).toEqual([0, 0, 0, 0]);
  await button("Clear").click();
  await expect(confirm).toBeDisabled();
  await button("Undo").click();
  await expect(confirm).toBeEnabled();
  await confirm.click();
  await expect(picker.locator("img")).toBeVisible();
  expect(mock.writes).toBe(0);
  await button("Save").click();
  const image = page.locator(".binding-icon img");
  await expect(image).toHaveJSProperty("naturalWidth", 128);
  expect(mock.writes).toBe(1);
  expect(mock.binding.icon).toMatchObject({
    t: "uploaded",
    png_base64: expect.stringMatching(/^iVBOR/),
  });
  const pixels = await image.evaluate((img: HTMLImageElement) => {
    const ctx = document.createElement("canvas").getContext("2d")!;
    ctx.drawImage(img, 0, 0);
    return [38, 64].map((x) => [...ctx.getImageData(x, 64, 1, 1).data]);
  });
  expect(pixels).toEqual([
    [255, 0, 0, 255],
    [0, 0, 0, 0],
  ]);
});

test("IP allocation sorts by numeric addresses and searches every IPv6 address", async ({
  page,
}) => {
  const devices = [
    {
      hostname: "Ten",
      ipv4: { ip: "192.0.2.10", source: "lease" },
      ipv6_addrs: [
        { ip: "fe80::ab", source: "link_local" },
        { ip: "2001:db8::2", source: "static" },
      ],
    },
    { hostname: "None", ipv6_addrs: [] },
    {
      hostname: "Two",
      ipv4: { ip: "192.0.2.2", source: "arp" },
      ipv6_addrs: [{ ip: "2001:db8::10", source: "slaac" }],
    },
  ].map((d, i) => ({
    ...d,
    entry_id: String(i),
    online: i !== 1,
    iface_name: "lan0",
    last_active: 0,
    arp_presence: [],
  }));
  for (const [path, data] of Object.entries({
    "services/lan_devices": devices,
    "services/lan/networks": [],
    "devices/all": [],
    "devices/tags": [],
  }))
    await page.route("**/api/v1/" + path, (r) => r.fulfill({ json: { data } }));
  const path = "/network/lan-devices?iface=lan0&entry=2";
  await page.goto(path);
  await expect(page.locator("tr[data-route-focus]")).toContainText("Two");
  const names = page.locator(".device-identity");
  const v4 = page.getByRole("button", { name: "IPv4", exact: true });
  const v6 = page.getByRole("button", { name: "IPv6", exact: true });
  const search = page.getByPlaceholder("Search IPv4 or IPv6");
  await expect(names).toHaveText(["Ten", "Two"]);
  await showAllDevices(page);
  await expect(names).toHaveText(["Ten", "None", "Two"]);
  await v4.click();
  await expect(names).toHaveText(["Two", "Ten", "None"]);
  await expect(page.locator("th[aria-sort=ascending]")).toHaveText("IPv4");
  await v4.click();
  await expect(names).toHaveText(["Ten", "Two", "None"]);
  await v4.click();
  await expect(names).toHaveText(["Ten", "None", "Two"]);
  await v6.click();
  await expect(names).toHaveText(["Ten", "Two", "None"]);
  await v6.click();
  await expect(names).toHaveText(["Two", "Ten", "None"]);
  await search.fill("192.0.2.2");
  await expect(names).toHaveText(["Two"]);
  await search.fill("  FE80::AB ");
  await expect(names).toHaveText(["Ten"]);
  await expect(page.locator("tbody")).toContainText("fe80::ab");
  await search.fill("2001:0db8:0000:0000:0000:0000:0000:0010");
  await expect(names).toHaveText(["Two"]);
  await search.fill("192.0.2.");
  await expect(names).toHaveText(["Two", "Ten"]);
  await search.fill("no ip");
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(names).toHaveText(["Two", "Ten", "None"]);
  await expect(search).toHaveValue("");
  await page.setViewportSize({ width: 320, height: 720 });
  await v6.click();
  await v6.click();
  await expect(names).toHaveText(["Ten", "Two", "None"]);
  await expect(page.getByText("2001:db8::2", { exact: true })).toBeVisible();
  await search.fill("fe80:");
  await expect(names).toHaveText(["Ten"]);
  await expect(page).toHaveURL(path);
  await expect(page.getByText(/fe80::ab/)).toBeVisible();
  const toolbar = page.locator(".device-toolbar");
  expect(
    await toolbar.evaluate((el) => el.scrollWidth <= el.clientWidth),
  ).toBeTruthy();
});
