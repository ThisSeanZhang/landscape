import { h, type Component } from "vue";
import type { DeviceIconPreset } from "@landscape-router/types/api/schemas";
import {
  ContainerIcon,
  DevicesIcon,
  LaptopIcon,
  LayersIcon,
  RouterIcon,
  WifiIcon,
} from "@/icons";

// Match the 24px stroke icons used by the rest of the topology.
function outline(path: string) {
  return () =>
    h(
      "svg",
      {
        viewBox: "0 0 24 24",
        width: "1em",
        height: "1em",
        fill: "none",
        stroke: "currentColor",
        "stroke-width": 1.8,
        "stroke-linecap": "round",
        "stroke-linejoin": "round",
        "aria-hidden": true,
        focusable: false,
      },
      [h("path", { d: path })],
    );
}

const icons = {
  generic: DevicesIcon,
  desktop: outline(
    "M4 3h16q2 0 2 2v10q0 2-2 2H4q-2 0-2-2V5q0-2 2-2ZM12 17v4m-5 0h10",
  ),
  laptop: LaptopIcon,
  smartphone: outline(
    "M8 2h8q2 0 2 2v16q0 2-2 2H8q-2 0-2-2V4q0-2 2-2Zm3 16.5h2",
  ),
  tablet: outline("M4 4h16q2 0 2 2v12q0 2-2 2H4q-2 0-2-2V6q0-2 2-2Zm14.5 7v2"),
  router: RouterIcon,
  switch: outline(
    "M4 7h16q2 0 2 2v7q0 2-2 2H4q-2 0-2-2V9q0-2 2-2Zm1.5 4h2v3h-2Zm5.5 0h2v3h-2Zm5.5 0h2v3h-2Z",
  ),
  access_point: WifiIcon,
  server: outline(
    "M4 3h16q2 0 2 2v3q0 2-2 2H4q-2 0-2-2V5q0-2 2-2Zm0 11h16q2 0 2 2v3q0 2-2 2H4q-2 0-2-2v-3q0-2 2-2ZM6 6.5h.1M6 17.5h.1M15 6.5h3M15 17.5h3",
  ),
  nas: outline(
    "M5 3h14q2 0 2 2v14q0 2-2 2H5q-2 0-2-2V5q0-2 2-2ZM12 3v18M7.5 7v6m9-6v6m-9 4h.1m8.9 0h.1",
  ),
  virtual_machine: LayersIcon,
  container: ContainerIcon,
  tv: outline("M4 7h16q2 0 2 2v10q0 2-2 2H4q-2 0-2-2V9q0-2 2-2Zm4-5 4 5 4-5"),
  speaker: outline(
    "M7 2h10q2 0 2 2v16q0 2-2 2H7q-2 0-2-2V4q0-2 2-2Zm5 4h.1M16 14a4 4 0 1 1-8 0 4 4 0 1 1 8 0Z",
  ),
  camera: outline(
    "M20 10a8 8 0 1 1-16 0 8 8 0 1 1 16 0Zm-5 0a3 3 0 1 1-6 0 3 3 0 1 1 6 0Zm-3 8v4m-5 0h10",
  ),
  appliance: outline(
    "M6 2h12q2 0 2 2v16q0 2-2 2H6q-2 0-2-2V4q0-2 2-2ZM4 10h16M8 6v1m0 6v3",
  ),
  printer: outline(
    "M6 8V3h12v5M6 17H4q-2 0-2-2v-5q0-2 2-2h16q2 0 2 2v5q0 2-2 2h-2M6 14h12v7H6Zm11-3h1",
  ),
  gamepad: outline(
    "M8 6h8q4 0 5 6l1 5q0 4-4 2l-3-3H9l-3 3q-4 2-4-2l1-5q1-6 5-6Zm0 3v4m-2-2h4m5 1h.1M18 10h.1",
  ),
} satisfies Record<DeviceIconPreset, Component>;

export const deviceIconOptions = Object.keys(icons) as DeviceIconPreset[];

export function presetIcon(icon?: DeviceIconPreset): Component {
  return icon && deviceIconOptions.includes(icon) ? icons[icon] : icons.generic;
}
