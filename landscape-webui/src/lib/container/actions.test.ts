import { expect, it } from "vitest";
import { ref } from "vue";
import type { ContainerInspect } from "@landscape-router/types/api/schemas";
import {
  containerDisplayName,
  useInspection,
  usePullCredentials,
  mountSizeMiB,
  mountSizeBytes,
} from "./actions";

it("ignores obsolete inspections and invalidates a pending reset on selection change", async () => {
  const show = ref(true);
  const id = ref("a");
  const pending: ((value: ContainerInspect) => void)[] = [];
  const inspect = useInspection(
    show,
    () => id.value,
    () => new Promise((resolve) => pending.push(resolve)),
  );
  const result = (id: string) =>
    ({
      container: { id, config: { name: id } },
      runtime: { status: "running" },
    }) as ContainerInspect;
  id.value = "b";
  pending[1](result("b"));
  await Promise.resolve();
  inspect.confirmReset(true);
  pending[0](result("a"));
  await Promise.resolve();
  expect(inspect.data.value?.container.id).toBe("b");
  expect(inspect.confirmation.value).toEqual({
    id: "b",
    name: "b",
    restart: true,
  });
  id.value = "c";
  expect(inspect.data.value).toBeNull();
  expect(inspect.confirmation.value).toBeNull();
  expect(inspect.canReset.value).toBe(false);
  show.value = false;
  pending[2](result("c"));
  await Promise.resolve();
  expect(inspect.canReset.value).toBe(false);
});

it("discards pull credentials on cancellation and changes of source or target", () => {
  const show = ref(true),
    source = ref("auto"),
    target = ref("app");
  const { pullUsername, pullPassword } = usePullCredentials([
    show,
    source,
    target,
  ]);
  for (const change of [
    () => (source.value = "direct"),
    () => (target.value = "registry.example.com/app"),
    () => (show.value = false),
  ]) {
    pullUsername.value = "bot";
    pullPassword.value = "secret";
    change();
    expect([pullUsername.value, pullPassword.value]).toEqual(["", ""]);
  }
});

it("keeps original mount bytes until an input changes", () => {
  for (const bytes of [4096, 1234567, 16777217]) {
    expect(mountSizeBytes(mountSizeMiB(bytes), bytes)).toBe(bytes);
    expect(mountSizeBytes(3, bytes)).toBe(3 * 1024 * 1024);
    expect(mountSizeBytes(null, bytes)).toBeUndefined();
  }
});

it("prefers non-empty display_name over technical container name", () => {
  expect(
    containerDisplayName({
      display_name: "  透明代理  ",
      config: { name: "mi" },
    }),
  ).toBe("透明代理");
  expect(
    containerDisplayName({
      display_name: "   ",
      config: { name: "mi" },
    }),
  ).toBe("mi");
  expect(containerDisplayName({ config: { name: "mi" } })).toBe("mi");
});
