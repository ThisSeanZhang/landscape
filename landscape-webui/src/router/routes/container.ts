import type { RouteRecordRaw } from "vue-router";
import Container from "@/views/container/Container.vue";
import Docker from "@/views/container/Docker.vue";

export const containerRoutes: RouteRecordRaw[] = [
  {
    path: "/docker",
    name: "routes.docker",
    component: Docker,
  },
  {
    path: "/container",
    name: "routes.container",
    component: Container,
    meta: { capability: "container" },
  },
];
