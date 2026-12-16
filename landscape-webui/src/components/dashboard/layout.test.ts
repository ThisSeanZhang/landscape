import { describe, expect, it } from "vitest";
import { createPinia, setActivePinia } from "pinia";
import { useDashboardStore } from "@/stores/app/dashboard";
import {
  createWidget,
  defaults,
  parseLayout,
  place,
  type Widget,
} from "./layout";

const serialize = (widgets: Widget[]) =>
  JSON.stringify({ version: 1, widgets });

describe("dashboard layout", () => {
  it.each([4, 6, 12] as const)(
    "fits defaults without overlapping on %i columns",
    (columns) => {
      const widgets = defaults(columns);
      expect(widgets).toHaveLength(5);
      expect(parseLayout(serialize(widgets), columns)).toEqual(widgets);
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
    expect(parseLayout(serialize([item]), 12)).toEqual([item]);
    expect(parseLayout(serialize([]), 12)).toEqual([]);
    expect(parseLayout("invalid", 12)).toBeNull();
    expect(
      parseLayout(serialize([item, { ...item, id: "other" }]), 12),
    ).toBeNull();
    expect(parseLayout(serialize([{ ...item, x: 10 }]), 12)).toBeNull();
    expect(parseLayout(serialize([{ ...item, h: -1 }]), 12)).toBeNull();
    expect(parseLayout(serialize([item, { ...item, x: 4 }]), 12)).toBeNull();
  });

  it("undo and cancel preserve the original and a new edit clears redo", () => {
    setActivePinia(createPinia());
    const dashboard = useDashboardStore();
    dashboard.edit();
    dashboard.change([]);
    dashboard.undo();
    expect(dashboard.canRedo).toBe(true);
    dashboard.redo();
    expect(dashboard.items).toEqual([]);
    dashboard.undo();
    dashboard.change(defaults(12).slice(1));
    expect(dashboard.canRedo).toBe(false);
    dashboard.finish();
    expect(dashboard.items).toEqual(defaults(12));
    expect(dashboard.dirty).toBe(false);
  });
});
