import type {
  FirewallBlacklistSource,
  WanIPRuleSource,
} from "@landscape-router/types/api/schemas";

type IpSource = FirewallBlacklistSource | WanIPRuleSource;

export function hasUnsupportedGeoIpOptions(source: IpSource): boolean {
  return (
    source.t === "geo_key" &&
    (source.inverse === true || source.attribute_key != null)
  );
}

export function clearGeoIpOptions(sources: IpSource[]) {
  for (const source of sources) {
    if (source.t === "geo_key" && hasUnsupportedGeoIpOptions(source)) {
      source.inverse = false;
      source.attribute_key = null;
    }
  }
}
