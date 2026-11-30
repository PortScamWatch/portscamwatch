import { extractDomainParts, isKnownEstablishedDomain } from './rdap';
import { normalizeIndicator } from '../utils/normalizeInput';
import type {
  LookupResult,
  RdapDomainInfo,
  TelemetryData,
  TelemetrySighting,
  ThreatEntry,
  TriageOutcomeKey,
  TriageQuestion,
} from '../types/data';

export { normalizeIndicator };

function isDescriptiveProse(rawTarget: string): boolean {
  const wordCount = rawTarget.trim().split(/\s+/).length;
  return (
    wordCount >= 4 &&
    !rawTarget.includes('\\') &&
    !/\.(exe|dll|zip|apk|txt|ps1|bat|msi|js|lnk)$/i.test(rawTarget)
  );
}

function isBoundaryMatch(haystack: string, needle: string): boolean {
  const idx = haystack.indexOf(needle);
  if (idx === -1) return false;
  const before = idx > 0 ? haystack[idx - 1] : '';
  const afterIdx = idx + needle.length;
  const after = afterIdx < haystack.length ? haystack[afterIdx] : '';

  const validBefore = before === '' || !/[a-z0-9-]/i.test(before);
  const validAfter = after === '' || !/[a-z0-9-]/i.test(after);
  return validBefore && validAfter;
}

function isIndicatorMatch(
  normalizedQuery: string,
  rawTarget: string,
  queryIsDomain: boolean,
): boolean {
  const normalizedTarget = normalizeIndicator(rawTarget);
  if (!normalizedQuery || !normalizedTarget) return false;

  if (normalizedQuery === normalizedTarget) {
    return true;
  }

  if (isDescriptiveProse(rawTarget)) {
    return false;
  }

  if (normalizedTarget.length >= 5 && isBoundaryMatch(normalizedQuery, normalizedTarget)) {
    return true;
  }

  // Only allow partial-query matching inside longer targets when the query is NOT a domain
  // (or at strict token boundaries), preventing e.g. rockstargames.com matching contact-rockstargames.com.
  if (!queryIsDomain && normalizedQuery.length >= 6 && isBoundaryMatch(normalizedTarget, normalizedQuery)) {
    return true;
  }

  return false;
}

export function countTrackedIocs(threats: ThreatEntry[]): number {
  const unique = new Set<string>();
  for (const entry of threats) {
    for (const ind of entry.indicators) {
      unique.add(normalizeIndicator(ind));
    }
    for (const art of entry.hostArtifacts) {
      unique.add(normalizeIndicator(art));
    }
  }
  return unique.size;
}

/**
 * Counts deduplicated vendor IOCs plus active phishing / high-risk telemetry sightings.
 */
export function countTrackedMaliciousIndicators(
  threats: ThreatEntry[],
  telemetry?: TelemetryData | null,
): number {
  const unique = new Set<string>();
  for (const entry of threats) {
    for (const ind of entry.indicators) {
      unique.add(normalizeIndicator(ind));
    }
    for (const art of entry.hostArtifacts) {
      unique.add(normalizeIndicator(art));
    }
  }
  if (telemetry?.recentSightings) {
    for (const sighting of telemetry.recentSightings) {
      if (
        sighting.isSuspicious ||
        sighting.source === 'openphish' ||
        sighting.source === 'phishing-db'
      ) {
        unique.add(normalizeIndicator(sighting.indicator));
      }
    }
  }
  return unique.size;
}

export function findTelemetryMatch(
  query: string,
  telemetry?: TelemetryData | null,
): TelemetrySighting | null {
  if (!telemetry?.recentSightings?.length) return null;
  const domainParts = extractDomainParts(query);
  const normalizedQuery = normalizeIndicator(query);
  const queryHost = domainParts?.hostname || '';
  const queryApex = domainParts?.registrableDomain || '';

  for (const sighting of telemetry.recentSightings) {
    const target = normalizeIndicator(sighting.indicator);
    if (!target) continue;
    if (queryHost) {
      if (
        queryHost === target ||
        queryHost.endsWith(`.${target}`) ||
        queryApex === target
      ) {
        return sighting;
      }
    } else if (normalizedQuery === target) {
      return sighting;
    }
  }
  return null;
}

/**
 * Evaluates a user-supplied URL, domain, filename, Windows path, or SHA-256 hash
 * against vendor advisories, optional live RDAP registration info, and live
 * unverified lookalike telemetry.
 */
export function lookupThreat(
  query: string,
  threats: ThreatEntry[],
  rdap: RdapDomainInfo | null = null,
  telemetry: TelemetryData | null = null,
): LookupResult {
  const normalizedQuery = normalizeIndicator(query);
  const domainParts = extractDomainParts(query);
  const knownEstablished = isKnownEstablishedDomain(domainParts);
  const rdapAgeDays = rdap?.status === 'ok' ? rdap.ageDays : null;
  const isNewlyRegisteredDomain = rdapAgeDays !== null && rdapAgeDays <= 90;

  if (normalizedQuery.length < 3) {
    return {
      tier: 'NOT_LISTED',
      verdictLabel: 'NOT FOUND IN VENDOR ADVISORIES',
      query,
      normalizedQuery,
      matches: [],
      telemetrySighting: null,
      rdap,
      isKnownEstablishedDomain: false,
      isNewlyRegisteredDomain: false,
    };
  }

  const matches = threats.filter((entry) => {
    const candidates = [...entry.indicators, ...entry.hostArtifacts];
    return candidates.some((candidate) =>
      isIndicatorMatch(normalizedQuery, candidate, domainParts !== null),
    );
  });

  if (matches.length > 0) {
    return {
      tier: 'CONFIRMED_THREAT',
      verdictLabel: 'MATCHED IN VENDOR ADVISORIES',
      query,
      normalizedQuery,
      matches,
      telemetrySighting: null,
      rdap,
      isKnownEstablishedDomain: knownEstablished,
      isNewlyRegisteredDomain,
    };
  }

  if (knownEstablished) {
    return {
      tier: 'ESTABLISHED_DOMAIN',
      verdictLabel: 'ESTABLISHED DOMAIN — NOT IN THREAT LISTS',
      query,
      normalizedQuery,
      matches: [],
      telemetrySighting: null,
      rdap,
      isKnownEstablishedDomain: true,
      isNewlyRegisteredDomain: false,
    };
  }

  const telemetrySighting = findTelemetryMatch(query, telemetry);
  if (telemetrySighting) {
    return {
      tier: 'UNVERIFIED_LOOKALIKE',
      verdictLabel: 'NEWLY MINTED LOOKALIKE / UNVERIFIED SIGHTING',
      query,
      normalizedQuery,
      matches: [],
      telemetrySighting,
      rdap,
      isKnownEstablishedDomain: false,
      isNewlyRegisteredDomain,
    };
  }

  const isAgedEstablishedViaRdap = rdapAgeDays !== null && rdapAgeDays > 365;

  if (isAgedEstablishedViaRdap) {
    return {
      tier: 'ESTABLISHED_DOMAIN',
      verdictLabel: 'ESTABLISHED DOMAIN — NOT IN THREAT LISTS',
      query,
      normalizedQuery,
      matches: [],
      telemetrySighting: null,
      rdap,
      isKnownEstablishedDomain: false,
      isNewlyRegisteredDomain: false,
    };
  }

  return {
    tier: 'NOT_LISTED',
    verdictLabel: 'NOT FOUND IN VENDOR ADVISORIES',
    query,
    normalizedQuery,
    matches: [],
    telemetrySighting: null,
    rdap,
    isKnownEstablishedDomain: false,
    isNewlyRegisteredDomain,
  };
}

const SEVERITY_RANK: Record<TriageOutcomeKey, number> = {
  UNVERIFIED_CAUTION: 0,
  UNVERIFIED_HIGH_RISK: 0,
  HIGH_EXPOSURE: 1,
  CRITICAL_INFECTED: 2,
};

/**
 * Computes the highest severity outcome triggered by the triage questions.
 * Defaults to UNVERIFIED_CAUTION if all answers are No or unanswered.
 */
export function computeTriageOutcomeKey(
  questions: TriageQuestion[],
  answers: Record<string, boolean | null>,
): TriageOutcomeKey {
  let highest: TriageOutcomeKey = 'UNVERIFIED_CAUTION';

  for (const question of questions) {
    if (answers[question.id] === true) {
      if (SEVERITY_RANK[question.yesTriggersSeverity] > SEVERITY_RANK[highest]) {
        highest = question.yesTriggersSeverity;
      }
    }
  }

  return highest;
}
