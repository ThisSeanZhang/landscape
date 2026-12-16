import type { RouteRecordRaw } from "vue-router";
import About from "@/views/system/About.vue";
import Config from "@/views/system/Config.vue";

export const systemRoutes: RouteRecordRaw[] = [
  {
    path: "/config",
    name: "routes.config",
    component: Config,
  },
  {
    path: "/about",
    name: "routes.about",
    component: About,
  },
];
