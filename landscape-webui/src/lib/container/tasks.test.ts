import { createPinia, setActivePinia } from "pinia";
import { afterEach, expect, it, vi } from "vitest";
import { list_container_image_tasks } from "@/api/container/native";
import useContainerImgTask from "@/stores/container/container_img_task";
import type { ContainerImageTask } from "@landscape-router/types/api/schemas";

vi.mock("@/api/container/native", () => ({
  list_container_image_tasks: vi.fn(),
}));
vi.mock("@/lib/common", () => ({ LANDSCAPE_TOKEN_KEY: "token" }));

class Socket extends EventTarget {
  static OPEN = 1;
  static CONNECTING = 0;
  static instances: Socket[] = [];
  readyState = 0;
  constructor() {
    super();
    Socket.instances.push(this);
  }
  open() {
    this.readyState = 1;
    this.dispatchEvent(new Event("open"));
  }
  close() {
    this.readyState = 3;
    this.dispatchEvent(new Event("close"));
  }
  sendEvent(data: object) {
    this.dispatchEvent(
      new MessageEvent("message", {
        data: JSON.stringify({
          task_id: "a",
          image_name: "app",
          id: "layer",
          ...data,
        }),
      }),
    );
  }
}
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.resetAllMocks();
  Socket.instances = [];
});

it("merges live progress, resyncs missed completions and cancels reconnects", async () => {
  vi.useFakeTimers();
  vi.stubGlobal("window", {
    location: { protocol: "https:", host: "example.com" },
  });
  vi.stubGlobal("localStorage", { getItem: () => null });
  vi.stubGlobal("WebSocket", Socket);
  setActivePinia(createPinia());
  const store = useContainerImgTask();
  const complete = vi.fn();
  store.SET_ON_TASK_COMPLETE(complete);
  store.SET_ACTIVE(true);
  const task: ContainerImageTask = {
    id: "a",
    image_name: "app",
    complete: false,
    cancelled: false,
    layers: { layer: { id: "layer", current: 1 } },
  };
  const list = vi.mocked(list_container_image_tasks);
  list.mockResolvedValue([task]);
  store.CONNECT();
  const first = Socket.instances[0];
  first.open();
  first.sendEvent({ current: 7 });
  await vi.advanceTimersByTimeAsync(0);
  expect(store.tasks[0].layers.layer.current).toBe(7);
  const sync = store.INIT();
  first.sendEvent({ task_id: "b", complete: true, cancelled: true });
  first.sendEvent({ task_id: "c", complete: true, error: "failed" });
  await sync;
  expect(store.tasks.find((t) => t.id === "b")?.cancelled).toBe(true);
  expect(store.tasks.find((t) => t.id === "c")?.error).toBe("failed");
  first.close();
  await vi.advanceTimersByTimeAsync(500);
  list.mockResolvedValueOnce([{ ...task, complete: true, digest: "digest" }]);
  Socket.instances[1].open();
  await vi.advanceTimersByTimeAsync(0);
  expect(complete).toHaveBeenCalledWith("a");
  await store.INIT();
  expect(store.tasks[0].digest).toBe("digest");
  Socket.instances[1].close();
  store.DISCONNECT();
  await vi.advanceTimersByTimeAsync(60000);
  expect(Socket.instances).toHaveLength(2);
});
