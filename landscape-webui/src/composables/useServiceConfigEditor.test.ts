import { ref } from "vue";
import { expect, it, vi } from "vitest";
import { useServiceConfigEditor } from "./useServiceConfigEditor";

const missing = { error_id: "service.config_not_found" } as const;
const record = { iface_name: "wan0", enable: true, update_at: 1 };

function editor() {
  const show = ref(true);
  const read = vi.fn(async (_key: string) => record);
  const create = vi.fn(async (_config: typeof record) => {});
  const update = vi.fn(async (_key: string, _config: typeof record) => {});
  const form = useServiceConfigEditor(
    show,
    read,
    create,
    update,
    missing.error_id,
  );
  return { show, read, create, update, ...form };
}

it("creates on an explicit missing configuration even with a populated key", async () => {
  const form = editor();
  form.read.mockRejectedValueOnce(missing);
  expect(await form.load("wan0")).toEqual({ config: undefined });
  expect(await form.save(record)).toBe(true);
  expect(form.create).toHaveBeenCalledWith(record);
  expect(form.update).not.toHaveBeenCalled();
  expect(await form.save(record)).toBe(false);
});

it("keeps the fetched key and never retries a failed update as a create", async () => {
  const form = editor();
  await form.load("wan0");
  form.update.mockRejectedValueOnce(missing);
  const changed = { ...record, iface_name: "wan1" };
  expect(await form.save(changed)).toBe(false);
  expect(form.ready.value).toBe(true);
  expect(form.update).toHaveBeenCalledWith("wan0", changed);
  expect(form.create).not.toHaveBeenCalled();
});

it("blocks writes on unexpected errors and superseded requests", async () => {
  const form = editor();
  const failure = { error_id: "network_failure" };
  form.read.mockRejectedValueOnce(failure);
  await expect(form.load("wan0")).rejects.toEqual(failure);
  expect(await form.save(record)).toBe(false);
  const pending = form.load("wan0");
  form.show.value = false;
  form.show.value = true;
  expect(await pending).toBeUndefined();
  expect(form.ready.value).toBe(false);
  expect(await form.save(record)).toBe(false);
  expect(form.create).not.toHaveBeenCalled();
  expect(form.update).not.toHaveBeenCalled();
});
