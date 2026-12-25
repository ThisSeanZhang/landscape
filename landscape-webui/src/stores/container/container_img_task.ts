import { list_container_image_tasks } from "@/api/container/native";
import { LANDSCAPE_TOKEN_KEY } from "@/lib/common";
import type {
  ContainerImageEvent,
  ContainerImageTask,
} from "@landscape-router/types/api/schemas";
import { defineStore } from "pinia";
import { ref } from "vue";

export const useContainerImgTask = defineStore("container-img-task", () => {
  const socket = ref<WebSocket | undefined>(undefined);
  const tasks = ref<ContainerImageTask[]>([]);
  const page_active = ref(false);
  let onTaskCompleteCb: ((taskId: string) => void) | undefined;

  function SET_ON_TASK_COMPLETE(cb?: (taskId: string) => void) {
    onTaskCompleteCb = cb;
  }

  function applyEvent(data: ContainerImageEvent) {
    let task = tasks.value.find((item) => item.id === data.task_id);
    if (!task) {
      task = {
        id: data.task_id,
        image_name: data.image_name,
        complete: false,
        cancelled: false,
        layers: {},
      };
      tasks.value = [task, ...tasks.value];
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
    if (!page_active.value) return;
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

    ws.addEventListener("message", (event) => {
      try {
        const data = JSON.parse(event.data) as ContainerImageEvent;
        applyEvent(data);
      } catch (e) {
        console.error("Failed to parse container image task event", e);
      }
    });

    ws.addEventListener("close", () => {
      if (socket.value === ws) {
        socket.value = undefined;
      }
    });
  }

  async function INIT() {
    tasks.value = await list_container_image_tasks();
  }

  function DISCONNECT() {
    if (socket.value) {
      socket.value.close();
      socket.value = undefined;
    }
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
