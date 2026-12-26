import {
  createRouter,
  createWebHistory,
  type RouteRecordRaw,
} from "vue-router";
import MainLayout from "@/layouts/MainLayout.vue";
import Dashboard from "@/views/Dashboard.vue";
import Login from "@/views/Login.vue";
import NotFound from "@/views/error/NotFound.vue";
import Unavailable from "@/views/error/Unavailable.vue";
import { capabilityGuard, passwordChangeGuard } from "./guards";
import { networkRoutes } from "./routes/network";
import { firewallRoutes } from "./routes/firewall";
import { dnsRoutes } from "./routes/dns";
import { geoRoutes } from "./routes/geo";
import { domainRoutes } from "./routes/domain";
import { gatewayRoutes } from "./routes/gateway";
import { containerRoutes } from "./routes/container";
import { metricRoutes } from "./routes/metric";
import { systemRoutes } from "./routes/system";

const routes: RouteRecordRaw[] = [
  {
    path: "/",
    name: "MainLayout",
    component: MainLayout,
    children: [
      {
        path: "/",
        name: "routes.dashboard",
        component: Dashboard,
      },
      ...networkRoutes,
      ...firewallRoutes,
      ...dnsRoutes,
      ...geoRoutes,
      ...domainRoutes,
      ...gatewayRoutes,
      ...containerRoutes,
      ...metricRoutes,
      ...systemRoutes,
      {
        path: "/unavailable",
        name: "routes.unavailable",
        component: Unavailable,
      },
      {
        path: "/:pathMatch(.*)*",
        name: "NotFound",
        component: NotFound,
      },
    ],
  },
  {
    path: "/login",
    name: "Login",
    component: Login,
  },
];

const router = createRouter({ history: createWebHistory(), routes });
router.beforeEach(passwordChangeGuard);
router.beforeEach(capabilityGuard);

export default router;
