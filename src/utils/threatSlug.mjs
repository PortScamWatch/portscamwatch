/**
 * Deterministic primary-indicator selection and URL slug helpers shared
 * across the React app (`ThreatFeedTable`) and build-time SEO page generator.
 */

function stripDefang(raw) {
  return String(raw ?? '')
    .trim()
    .replace(/\[\.\]|\(\.\)/g, '.');
}

function isSha256Hex(raw) {
  return /^[a-f0-9]{64}$/i.test(stripDefang(raw).replace(/\s+/g, ''));
}

function isPrimaryPayloadIndicator(raw) {
  const cleaned = stripDefang(raw);
  return (
    /\.(?:exe|apk)$/i.test(cleaned) ||
    /^(?:com|org|net|io)\.[a-z0-9._-]+$/i.test(cleaned)
  );
}

/**
 * Selects the marquee normalized indicator for an advisory, preferring `.exe`
 * executables or Android package names over secondary hashes or support URLs.
 */
export function selectPrimaryIndicator(threat) {
  const rawList = Array.isArray(threat?.indicators) ? threat.indicators : [];
  const displayList = Array.isArray(threat?.displayIndicators) ? threat.displayIndicators : [];
  const candidates = (rawList.length > 0 ? rawList : displayList)
    .map((item) => stripDefang(item))
    .filter(Boolean);

  const nonHash = candidates.filter((c) => !isSha256Hex(c));
  const preferred = nonHash.find((c) => isPrimaryPayloadIndicator(c));
  if (preferred) return preferred;
  if (nonHash.length > 0) return nonHash[0];
  if (candidates.length > 0) return candidates[0];
  return String(threat?.id ?? 'advisory').trim() || 'advisory';
}

/**
 * Finds the human-facing display string matching the primary indicator, plus
 * a clean search-friendly label (defanged `[.]` markers removed for `<title>`).
 */
export function resolvePrimaryIndicatorLabels(threat) {
  const primary = selectPrimaryIndicator(threat);
  const lowerPrimary = primary.toLowerCase();
  const displayList = Array.isArray(threat?.displayIndicators) ? threat.displayIndicators : [];

  const matchedDisplay =
    displayList.find((d) => stripDefang(d).toLowerCase() === lowerPrimary) || primary;
  const searchLabel = stripDefang(matchedDisplay);

  return {
    normalized: lowerPrimary,
    display: matchedDisplay,
    searchLabel,
  };
}

/**
 * Converts an indicator or ID into a deterministic lowercase hyphenated URL slug.
 */
export function toUrlSlug(raw) {
  return stripDefang(raw)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .replace(/-{2,}/g, '-')
    .slice(0, 80);
}

/**
 * Builds a collision-free Map<threatId, slug> preserving array order so React
 * components and build-time static SEO generators always resolve identical URLs.
 */
export function buildThreatSlugMap(threats) {
  const map = new Map();
  const used = new Set();

  for (const threat of threats || []) {
    const primary = selectPrimaryIndicator(threat);
    const base = toUrlSlug(primary) || toUrlSlug(threat?.id) || 'advisory';
    let slug = base;
    let suffix = 2;

    while (used.has(slug)) {
      slug = `${base.slice(0, 74)}-${suffix}`;
      suffix += 1;
    }

    used.add(slug);
    if (threat?.id) {
      map.set(threat.id, slug);
    }
  }

  return map;
}
