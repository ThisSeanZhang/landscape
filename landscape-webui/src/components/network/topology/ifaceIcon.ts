import {
  DockerIcon,
  EthernetIcon,
  GlobeIcon,
  LayersIcon,
  TopologyIcon,
  WifiIcon,
} from "@/icons";
import type { Component } from "vue";

export interface IfaceIconTraits {
  docker?: boolean;
  wifi?: boolean;
  bridge?: boolean;
  vlan?: boolean;
  wan?: boolean;
}

/**
 * Shared interface -> icon mapping so the logical and physical topology
 * views render the same icon for the same kind of interface.
 */
export function ifaceIcon(traits: IfaceIconTraits): Component {
  if (traits.docker) return DockerIcon;
  if (traits.wifi) return WifiIcon;
  if (traits.bridge) return TopologyIcon;
  if (traits.vlan) return LayersIcon;
  if (traits.wan) return GlobeIcon;
  return EthernetIcon;
}
