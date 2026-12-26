// Keep these names and the UTF-8 byte limit in sync with AdguardKey and
// geo_snapshot::MAX_KEY_BYTES. The suffixes are all ASCII.
export const MAX_GEO_KEY_BYTES = 4096;
const encoder = new TextEncoder();

export function adguardKeys(input?: string | null) {
  // Rust str::trim uses Unicode White_Space and to_ascii_uppercase only
  // changes a-z. Unicode uppercasing would turn e.g. Straße into STRASSE.
  const base =
    input
      ?.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "")
      .replace(/[a-z]/g, (letter) => letter.toUpperCase()) || "ADGUARD";
  const bytes = encoder.encode(base).length;
  const skipped: string[] = [];
  function derived(suffix: string) {
    if (bytes + suffix.length <= MAX_GEO_KEY_BYTES) return base + suffix;
    skipped.push(suffix);
    return null;
  }
  return {
    base: bytes <= MAX_GEO_KEY_BYTES ? base : null,
    exact: derived("-EXACT"),
    wildcard: derived("-WILDCARD"),
    regex: derived("-REGEX"),
    allow: derived("-ALLOW"),
    skipped,
  };
}
