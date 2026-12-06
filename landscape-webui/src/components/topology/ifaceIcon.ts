import { Layers, Network3, NetworkPublic, Wifi } from "@vicons/carbon";
import { Ethernet } from "@vicons/fa";
import { BrandDocker } from "@vicons/tabler";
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
  if (traits.docker) return BrandDocker;
  if (traits.wifi) return Wifi;
  if (traits.bridge) return Network3;
  if (traits.vlan) return Layers;
  if (traits.wan) return NetworkPublic;
  return Ethernet;
}
