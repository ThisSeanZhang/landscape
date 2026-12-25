import { list_container_image_tasks } from "@/api/container/native";
import { LANDSCAPE_TOKEN_KEY } from "@/lib/common";
import type {
  ContainerImageEvent,
  ContainerImageTask,
} from "@landscape-router/types/api/schemas";
import { defineStore } from "pinia";
import { ref, shallowRef } from "vue";
import { taskState } from "@/lib/container/image";

export const useContainerImgTask = defineStore("container-img-task", () => {
  const socket = shallowRef<WebSocket | undefined>(undefined);
  const tasks = ref<ContainerImageTask[]>([]);
  const page_active = ref(false);
  let reconnect: ReturnType<typeof setTimeout> | undefined;
  let delay = 500;
  let pending: Map<string, Set<string>> | undefined;
  let onTaskCompleteCb: ((taskId: string) => void) | undefined;

  function SET_ON_TASK_COMPLETE(cb?: (taskId: string) => void) {
    onTaskCompleteCb = cb;
  }

  function applyEvent(data: ContainerImageEvent) {
    let task = tasks.value.find((item) => item.id === data.task_id);
    if (task && taskState(task) !== "running") return;
    if (pending) {
      const updates = pending.get(data.task_id) ?? new Set<string>();
      updates.add(data.id);
      pending.set(data.task_id, updates);
    }
    if (!task) {
      task = {
        id: data.task_id,
        image_name: data.image_name,
        complete: false,
        cancelled: false,
        layers: {},
      };
      tasks.value.unshift(task);
      task = tasks.value[0];
    }

    if (data.id && !data.complete) {
      task.layers[data.id] = {
        id: data.id,
        current: data.current,
        total: data.total,
      };
    }

    if (data.cancelled) {
      task.cancelled = true;
    }

    if (data.error) {
      task.error = data.error;
    }

    if (data.complete) {
      task.complete = true;
      if (data.id && !data.error && !data.cancelled) {
        task.digest = data.id;
      }
      onTaskCompleteCb?.(data.task_id);
    }
  }

  function CONNECT() {
    if (!page_active.value || reconnect !== undefined) return;
    if (
      socket.value &&
      (socket.value.readyState === WebSocket.OPEN ||
        socket.value.readyState === WebSocket.CONNECTING)
    ) {
      return;
    }

    const token = localStorage.getItem(LANDSCAPE_TOKEN_KEY) ?? "";
    const protocol = window.location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(
      `${protocol}://${window.location.host}/api/ws/container/tasks?token=${encodeURIComponent(token)}`,
    );
    socket.value = ws;

    ws.addEventListener("open", () => {
      if (socket.value !== ws) return;
      delay = 500;
      void INIT().catch((e) =>
        console.error("Failed to sync container image tasks", e),
      );
    });
    ws.addEventListener("message", (event) => {
      if (socket.value !== ws) return;
      try {
        const data = JSON.parse(event.data) as ContainerImageEvent;
        applyEvent(data);
      } catch (e) {
        console.error("Failed to parse container image task event", e);
      }
    });

    ws.addEventListener("close", () => {
      if (socket.value !== ws) return;
      socket.value = undefined;
      if (!page_active.value) return;
      reconnect = setTimeout(() => {
        reconnect = undefined;
        CONNECT();
      }, delay);
      delay = Math.min(delay * 2, 30000);
    });
  }

  async function INIT() {
    CONNECT();
    // Only the most recent request may publish. Preserve events received
    // during that request, including tasks missing from the response.
    const changed = new Map<string, Set<string>>();
    pending = changed;
    try {
      const snapshot = await list_container_image_tasks();
      if (pending !== changed) return;
      const local = new Map(tasks.value.map((t) => [t.id, t]));
      let newlyCompletedTaskId: string | undefined;
      const merged = snapshot.map((row) => {
        const current = local.get(row.id);
        local.delete(row.id);
        if (!current) {
          if (
            taskState(row) === "complete" &&
            newlyCompletedTaskId === undefined
          ) {
            newlyCompletedTaskId = row.id;
          }
          return row;
        }
        if (taskState(current) !== "running") return current;
        if (taskState(row) !== "running") {
          newlyCompletedTaskId = row.id;
        }
        const updates = changed.get(row.id);
        if (!updates) return row;
        const layers = { ...row.layers };
        for (const id of updates) {
          if (current.layers[id]) layers[id] = current.layers[id];
        }
        return { ...row, layers };
      });
      tasks.value = [
        ...Array.from(local.values()).filter((t) => changed.has(t.id)),
        ...merged,
      ];
      if (newlyCompletedTaskId !== undefined) {
        onTaskCompleteCb?.(newlyCompletedTaskId);
      }
    } finally {
      if (pending === changed) pending = undefined;
    }
  }

  function DISCONNECT() {
    pending = undefined;
    clearTimeout(reconnect);
    reconnect = undefined;
    delay = 500;
    const ws = socket.value;
    socket.value = undefined;
    ws?.close();
  }

  function SET_ACTIVE(active: boolean) {
    page_active.value = active;
  }

  return {
    tasks,
    INIT,
    CONNECT,
    DISCONNECT,
    SET_ACTIVE,
    SET_ON_TASK_COMPLETE,
  };
});

export default useContainerImgTask;
