import { describe, expect, it, vi } from "vitest";
import { createPinia, setActivePinia } from "pinia";
import { useDashboardStore } from "@/stores/app/dashboard";
import {
  createWidget,
  defaults,
  parseLayout,
  profileForWidth,
  place,
  type Widget,
} from "./layout";

import {
  getDashboardLayout,
  saveDashboardLayout,
  resetDashboardLayout,
} from "@landscape-router/types/api/dashboard/dashboard";

vi.mock("@landscape-router/types/api/dashboard/dashboard", () => ({
  getDashboardLayout: vi.fn(),
  saveDashboardLayout: vi.fn(),
  resetDashboardLayout: vi.fn(),
}));
const snapshot = (widgets: Widget[]) => ({
  version: 1,
  widgets,
  updated_at: 42,
});

describe("dashboard layout", () => {
  it.each([4, 6, 12, 16, 24] as const)(
    "fits defaults without overlapping on %i columns",
    (columns) => {
      const widgets = defaults(columns);
      expect(widgets).toHaveLength(5);
      expect(parseLayout(snapshot(widgets), columns)).toEqual(widgets);
      expect(widgets[widgets.length - 1]?.w).toEqual(columns);
    },
  );

  it("uses a free slot before extending the grid", () => {
    const items = defaults(12).filter((i) => i.type !== "cpu");
    expect(place(items, createWidget("cpu", 12, "new"), 12)).toMatchObject({
      x: 3,
      y: 0,
    });
  });

  it("keeps unknown widgets and intentional empty layouts, rejects invalid snapshots", () => {
    const item = createWidget("custom", 12, "test");
    expect(parseLayout(snapshot([item]), 12)).toEqual([item]);
    expect(parseLayout(snapshot([]), 12)).toEqual([]);
    expect(parseLayout({ ...snapshot([]), version: 2 }, 12)).toBeNull();
    expect(
      parseLayout(snapshot([item, { ...item, id: "other" }]), 12),
    ).toBeNull();
    expect(parseLayout(snapshot([{ ...item, x: 10 }]), 12)).toBeNull();
    expect(parseLayout(snapshot([{ ...item, h: -1 }]), 12)).toBeNull();
    expect(parseLayout(snapshot([item, { ...item, x: 4 }]), 12)).toBeNull();
  });

  it("undo and cancel preserve the original and a new edit clears redo", async () => {
    setActivePinia(createPinia());
    const dashboard = useDashboardStore();
    vi.mocked(getDashboardLayout).mockResolvedValueOnce({});
    await dashboard.open("desktop");
    dashboard.edit();
    dashboard.change([]);
    dashboard.undo();
    expect(dashboard.canRedo).toBe(true);
    dashboard.redo();
    expect(dashboard.items).toEqual([]);
    dashboard.undo();
    dashboard.change(defaults(12).slice(1));
    expect(dashboard.canRedo).toBe(false);
    dashboard.cancel();
    expect(dashboard.items).toEqual(defaults(12));
    expect(dashboard.dirty).toBe(false);
  });

  it("chooses a profile from usable width", () => {
    expect([360, 900, 1808, 2448, 3728].map(profileForWidth)).toEqual([
      "mobile",
      "tablet",
      "desktop",
      "large",
      "ultrawide",
    ]);
  });

  it("only enables editing after loading the active profile", async () => {
    setActivePinia(createPinia());
    const dashboard = useDashboardStore();
    dashboard.edit();
    expect(dashboard.editing).toBe(false);
    let release!: () => void;
    vi.mocked(getDashboardLayout)
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            release = () => resolve({ layout: snapshot([]) });
          }),
      )
      .mockResolvedValueOnce({});
    const first = dashboard.open("desktop");
    expect(dashboard.canEdit).toBe(false);
    await dashboard.open("large");
    release();
    await first;
    expect(dashboard.columns).toBe(16);
    expect(dashboard.layout).toBeNull();
    expect(dashboard.loading).toBe(false);
    expect(dashboard.canEdit).toBe(true);
    dashboard.close();
    expect(dashboard.canEdit).toBe(false);
  });

  it("keeps failed edits, saves an empty layout and resets only the loaded profile", async () => {
    setActivePinia(createPinia());
    const dashboard = useDashboardStore();
    vi.mocked(getDashboardLayout).mockResolvedValueOnce({});
    await dashboard.open("ultrawide");
    dashboard.edit();
    dashboard.change([]);
    await dashboard.open("mobile");
    vi.mocked(saveDashboardLayout)
      .mockRejectedValueOnce(new Error("offline"))
      .mockResolvedValueOnce(snapshot([]));
    await expect(dashboard.save()).rejects.toThrow("offline");
    expect(dashboard.editing).toBe(true);
    expect(dashboard.dirty).toBe(true);
    expect(dashboard.items).toEqual([]);
    await dashboard.save();
    expect(saveDashboardLayout).toHaveBeenLastCalledWith(
      "ultrawide",
      { version: 1, widgets: [], updated_at: 0 },
      expect.anything(),
    );
    dashboard.edit();
    dashboard.change(null);
    await dashboard.save();
    expect(resetDashboardLayout).toHaveBeenCalledWith(
      "ultrawide",
      { updated_at: 42 },
      expect.anything(),
    );
    expect(dashboard.items).toEqual(defaults(24));
  });

  it("protects unreadable layouts from accidental overwrites", async () => {
    setActivePinia(createPinia());
    const dashboard = useDashboardStore();
    vi.mocked(getDashboardLayout)
      .mockRejectedValueOnce(new Error("offline"))
      .mockResolvedValueOnce({ layout: { ...snapshot([]), version: 2 } })
      .mockResolvedValueOnce({});
    for (const _ of [1, 2]) {
      await dashboard.open("mobile");
      dashboard.edit();
      expect(dashboard.editing).toBe(false);
      expect(dashboard.loadFailed).toBe(true);
    }
    await dashboard.open("mobile");
    expect(dashboard.canEdit).toBe(true);
  });
});
