import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const TELEMETRY_PATH = path.join(ROOT_DIR, 'public/data/telemetry.json');

const CRTSH_TIMEOUT_MS = 20_000;
const URLSCAN_TIMEOUT_MS = 15_000;
const PHISH_TIMEOUT_MS = 15_000;
const DAY_MS = 86_400_000;

export const CRTSH_QUERIES = [
  'https://crt.sh/?q=%25gta6%25&output=json',
  'https://crt.sh/?q=%25gtavi%25&output=json',
];

export const URLSCAN_SEARCH_URL =
  'https://urlscan.io/api/v1/search/?q=' +
  encodeURIComponent('(domain:gta6* OR domain:gtavi* OR page.url:kapcha-gta6) AND date:>now-30d') +
  '&size=100';

export const OPENPHISH_FEED_URL = 'https://openphish.com/feed.txt';
export const PHISHING_DB_DOMAINS_URL =
  'https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt';

export const TELEMETRY_BENIGN_ALLOWLIST = new Set([
  'rockstargames.com',
  'take2games.com',
  'portscamwatch.com',
  'portwatch-vi.xyz',
  'github.com',
  'githubusercontent.com',
  'reddit.com',
  'youtube.com',
  'youtu.be',
  'fandom.com',
  'ign.com',
  'pcgamer.com',
  'google.com',
  'microsoft.com',
  'steampowered.com',
  'epicgames.com',
  'playstation.com',
  'xbox.com',
  'cloudflare.com',
]);

const SHARED_HOST_SUFFIXES = new Set([
  'pages.dev',
  'workers.dev',
  'netlify.app',
  'vercel.app',
  'github.io',
  'web.app',
  'firebaseapp.com',
  'cloudfront.net',
  'herokuapp.com',
  'blogspot.com',
]);

const TWO_LABEL_PUBLIC_SUFFIXES = new Set([
  'co.uk',
  'org.uk',
  'com.br',
  'com.au',
  'net.au',
  'co.jp',
  'co.nz',
  'co.in',
  'com.mx',
  'org.br',
]);

const LURE_PATH_REGEX =
  /(?:captcha|kapcha|download|install|recomp|crack|beta|cloud|launcher|keygen|setup|prebuild)/i;
const TOPIC_REGEX = /(?:gta6|gtavi|grandtheftautovi)/i;

function sleep(ms) {
  return ms > 0 ? new Promise((resolve) => setTimeout(resolve, ms)) : Promise.resolve();
}

export function cleanHostname(rawHost) {
  const host = String(rawHost ?? '')
    .trim()
    .toLowerCase()
    .replace(/^\*\./, '')
    .replace(/^www\./, '')
    .replace(/\.+$/, '');

  if (!host || host.length > 253) return null;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return null;
  if (!/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(host)) return null;
  return host;
}

export function toApexDomain(rawHost) {
  const host = cleanHostname(rawHost);
  if (!host) return null;
  const labels = host.split('.');
  if (labels.length <= 2) return host;

  const lastTwo = labels.slice(-2).join('.');
  if (SHARED_HOST_SUFFIXES.has(lastTwo) || TWO_LABEL_PUBLIC_SUFFIXES.has(lastTwo)) {
    return labels.slice(-3).join('.');
  }
  return lastTwo;
}

export function isBenignAllowlistedHost(rawHost) {
  const host = cleanHostname(rawHost);
  if (!host) return true;
  for (const safe of TELEMETRY_BENIGN_ALLOWLIST) {
    if (host === safe || host.endsWith(`.${safe}`)) {
      return true;
    }
  }
  return false;
}

export function defangHostOrUrl(rawValue) {
  const trimmed = String(rawValue ?? '').trim();
  if (!trimmed) return '';
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      const defangedHost = parsed.hostname.replace(/\./g, '[.]');
      return `${parsed.protocol}//${defangedHost}${parsed.pathname}${parsed.search}`.slice(0, 180);
    } catch {
      return trimmed.replace(/\./g, '[.]');
    }
  }
  return trimmed.replace(/\./g, '[.]');
}

async function fetchWithTimeout(url, timeoutMs, fetchImpl = fetch) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(url, {
      signal: controller.signal,
      headers: {
        'User-Agent': 'PortScamWatch-TelemetryScout/1.0 (+https://portscamwatch.com)',
        Accept: 'application/json, text/plain, */*',
      },
    });
  } finally {
    clearTimeout(timer);
  }
}

function parseTimestampMs(raw) {
  if (!raw) return null;
  const ms = Date.parse(String(raw));
  return Number.isFinite(ms) ? ms : null;
}

export async function collectCrtShTelemetry({
  fetchImpl = fetch,
  nowMs = Date.now(),
  politeDelayMs = 1200,
  urls = CRTSH_QUERIES,
} = {}) {
  const hosts7d = new Set();
  const hosts30d = new Set();
  const byHost = new Map();
  let okCount = 0;
  const errors = [];

  for (let i = 0; i < urls.length; i += 1) {
    if (i > 0 && politeDelayMs > 0) {
      await sleep(politeDelayMs);
    }
    const queryUrl = urls[i];
    try {
      const res = await fetchWithTimeout(queryUrl, CRTSH_TIMEOUT_MS, fetchImpl);
      if (!res.ok) {
        errors.push(`HTTP ${res.status}`);
        continue;
      }
      const payload = await res.json();
      if (!Array.isArray(payload)) {
        errors.push('Non-array JSON from crt.sh');
        continue;
      }
      okCount += 1;

      for (const row of payload) {
        const tsMs = parseTimestampMs(row?.not_before || row?.entry_timestamp);
        if (tsMs === null || tsMs < nowMs - 30 * DAY_MS) continue;
        const isoDate = new Date(tsMs).toISOString();

        const rawNames = [
          String(row?.common_name ?? ''),
          ...String(row?.name_value ?? '').split(/\r?\n/),
        ];

        for (const candidate of rawNames) {
          const apex = toApexDomain(candidate);
          if (!apex || isBenignAllowlistedHost(apex) || !TOPIC_REGEX.test(apex)) continue;

          hosts30d.add(apex);
          if (tsMs >= nowMs - 7 * DAY_MS) {
            hosts7d.add(apex);
          }

          const existing = byHost.get(apex);
          if (!existing || tsMs > existing.tsMs) {
            byHost.set(apex, {
              tsMs,
              display: defangHostOrUrl(apex),
              indicator: apex,
              source: 'crt.sh',
              firstSeen: isoDate,
              riskTag: 'Fresh SSL Cert (Unverified)',
              isSuspicious: false,
              referenceUrl: `https://crt.sh/?q=${encodeURIComponent(apex)}`,
            });
          }
        }
      }
    } catch (err) {
      errors.push(err instanceof Error ? err.message : String(err));
    }
  }

  if (okCount === 0) {
    return {
      ok: false,
      source: 'crt.sh',
      hosts7d: [],
      hosts30d: [],
      sightings: [],
      error: errors.join('; ') || 'crt.sh unavailable',
    };
  }

  const sightings = Array.from(byHost.values())
    .sort((a, b) => b.tsMs - a.tsMs)
    .slice(0, 15)
    .map(({ tsMs: _ts, ...rest }) => rest);

  return {
    ok: true,
    source: 'crt.sh',
    hosts7d: Array.from(hosts7d),
    hosts30d: Array.from(hosts30d),
    sightings,
    error: errors.length > 0 ? errors.join('; ') : null,
  };
}

export async function collectUrlscanTelemetry({
  fetchImpl = fetch,
  nowMs = Date.now(),
  url = URLSCAN_SEARCH_URL,
} = {}) {
  try {
    const res = await fetchWithTimeout(url, URLSCAN_TIMEOUT_MS, fetchImpl);
    if (!res.ok) {
      return {
        ok: false,
        source: 'urlscan.io',
        hosts7d: [],
        hosts30d: [],
        suspiciousHosts30d: [],
        sightings: [],
        error: `HTTP ${res.status}`,
      };
    }

    const payload = await res.json();
    if (!payload || !Array.isArray(payload.results)) {
      return {
        ok: false,
        source: 'urlscan.io',
        hosts7d: [],
        hosts30d: [],
        suspiciousHosts30d: [],
        sightings: [],
        error: 'Invalid urlscan JSON results',
      };
    }

    const hosts7d = new Set();
    const hosts30d = new Set();
    const suspiciousHosts30d = new Set();
    const byHost = new Map();

    for (const item of payload.results) {
      const rawHost =
        item?.page?.apexDomain ||
        item?.task?.apexDomain ||
        item?.page?.domain ||
        item?.task?.domain;
      const apex = toApexDomain(rawHost);
      const scannedUrl = String(item?.page?.url || item?.task?.url || '').trim();
      if (!apex || isBenignAllowlistedHost(apex)) continue;

      const isRelevant = TOPIC_REGEX.test(apex) || /kapcha-gta6/i.test(scannedUrl);
      if (!isRelevant) continue;

      const scanTsMs = parseTimestampMs(item?.task?.time) ?? nowMs;
      const tlsTsMs = parseTimestampMs(item?.page?.tlsValidFrom);
      const effectiveCertTsMs = tlsTsMs ?? scanTsMs;

      if (effectiveCertTsMs >= nowMs - 30 * DAY_MS) {
        hosts30d.add(apex);
        if (effectiveCertTsMs >= nowMs - 7 * DAY_MS) {
          hosts7d.add(apex);
        }
      }

      const overallMalicious = item?.verdicts?.overall?.malicious === true;
      const hasLurePath = LURE_PATH_REGEX.test(scannedUrl) || /kapcha-gta6/i.test(scannedUrl);
      const isSuspicious = overallMalicious || hasLurePath;

      if (isSuspicious && scanTsMs >= nowMs - 30 * DAY_MS) {
        suspiciousHosts30d.add(apex);
      }

      const uuid = item?.task?.uuid || item?._id;
      const permalink = uuid
        ? `https://urlscan.io/result/${encodeURIComponent(String(uuid))}/`
        : undefined;
      const riskTag = overallMalicious
        ? 'Confirmed Malicious (urlscan)'
        : hasLurePath
          ? 'High-Risk Lure Path'
          : 'Newly Scanned Lookalike';

      const prev = byHost.get(apex);
      if (!prev || (isSuspicious && !prev.isSuspicious) || scanTsMs > prev.tsMs) {
        byHost.set(apex, {
          tsMs: scanTsMs,
          display: defangHostOrUrl(apex),
          indicator: apex,
          source: 'urlscan.io',
          firstSeen: new Date(scanTsMs).toISOString(),
          riskTag,
          isSuspicious,
          ...(permalink ? { referenceUrl: permalink } : {}),
        });
      }
    }

    const sightings = Array.from(byHost.values())
      .sort((a, b) => Number(b.isSuspicious) - Number(a.isSuspicious) || b.tsMs - a.tsMs)
      .slice(0, 15)
      .map(({ tsMs: _ts, ...rest }) => rest);

    return {
      ok: true,
      source: 'urlscan.io',
      hosts7d: Array.from(hosts7d),
      hosts30d: Array.from(hosts30d),
      suspiciousHosts30d: Array.from(suspiciousHosts30d),
      sightings,
      error: null,
    };
  } catch (err) {
    return {
      ok: false,
      source: 'urlscan.io',
      hosts7d: [],
      hosts30d: [],
      suspiciousHosts30d: [],
      sightings: [],
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function collectPhishingTelemetry({
  fetchImpl = fetch,
  nowMs = Date.now(),
  openPhishUrl = OPENPHISH_FEED_URL,
  phishingDbUrl = PHISHING_DB_DOMAINS_URL,
} = {}) {
  const nowIso = new Date(nowMs).toISOString();
  const feeds = [
    { source: 'openphish', url: openPhishUrl, isUrlFeed: true },
    { source: 'phishing-db', url: phishingDbUrl, isUrlFeed: false },
  ];

  const sightings = [];
  const seenIndicators = new Set();
  let okCount = 0;
  const errors = [];

  for (const feed of feeds) {
    try {
      const res = await fetchWithTimeout(feed.url, PHISH_TIMEOUT_MS, fetchImpl);
      if (!res.ok) {
        errors.push(`${feed.source}: HTTP ${res.status}`);
        continue;
      }
      const text = await res.text();
      if (!text || text.trim().length === 0) {
        errors.push(`${feed.source}: empty feed`);
        continue;
      }
      okCount += 1;

      const lines = text.split(/\r?\n/);
      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#') || !TOPIC_REGEX.test(line)) continue;

        let rawHost = line;
        if (feed.isUrlFeed || /^https?:\/\//i.test(line)) {
          try {
            rawHost = new URL(line).hostname;
          } catch {
            continue;
          }
        }

        const apex = toApexDomain(rawHost);
        if (!apex || isBenignAllowlistedHost(apex) || seenIndicators.has(apex)) continue;
        seenIndicators.add(apex);

        sightings.push({
          display: defangHostOrUrl(feed.isUrlFeed ? line : apex),
          indicator: apex,
          source: feed.source,
          firstSeen: nowIso,
          riskTag: 'Active Phishing Feed',
          isSuspicious: true,
        });
      }
    } catch (err) {
      errors.push(`${feed.source}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  return {
    ok: okCount > 0,
    source: 'phishing-feeds',
    matchesCount: sightings.length,
    sightings: sightings.slice(0, 15),
    error: errors.length > 0 ? errors.join('; ') : null,
  };
}

function mergeSightings(lists, limit = 20) {
  const byIndicator = new Map();
  for (const item of lists) {
    if (!item?.indicator || isBenignAllowlistedHost(item.indicator)) continue;
    const key = String(item.indicator).toLowerCase();
    const existing = byIndicator.get(key);
    if (!existing) {
      byIndicator.set(key, item);
      continue;
    }
    const existingTs = parseTimestampMs(existing.firstSeen) ?? 0;
    const itemTs = parseTimestampMs(item.firstSeen) ?? 0;
    if ((item.isSuspicious && !existing.isSuspicious) || itemTs > existingTs) {
      byIndicator.set(key, item);
    }
  }

  return Array.from(byIndicator.values())
    .sort((a, b) => {
      const aPhish = a.source === 'openphish' || a.source === 'phishing-db' ? 1 : 0;
      const bPhish = b.source === 'openphish' || b.source === 'phishing-db' ? 1 : 0;
      if (bPhish !== aPhish) return bPhish - aPhish;
      const tsDiff = (parseTimestampMs(b.firstSeen) ?? 0) - (parseTimestampMs(a.firstSeen) ?? 0);
      if (tsDiff !== 0) return tsDiff;
      return String(a.indicator).localeCompare(String(b.indicator));
    })
    .slice(0, limit);
}

/**
 * Merges live telemetry results with previously cached `telemetry.json` data so
 * transient HTTP 429/502/503/timeout failures preserve valid cached telemetry.
 */
export function mergeTelemetryWithCache({
  previousData,
  crtResult,
  urlscanResult,
  phishingResult,
  nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
}) {
  const prev = previousData || {};
  const prevSightings = Array.isArray(prev.recentSightings) ? prev.recentSightings : [];

  const cachedCrtSightings = prevSightings.filter((s) => s.source === 'crt.sh');
  const cachedUrlscanSightings = prevSightings.filter((s) => s.source === 'urlscan.io');
  const cachedPhishSightings = prevSightings.filter(
    (s) => s.source === 'openphish' || s.source === 'phishing-db',
  );

  const crtSightings = crtResult.ok ? crtResult.sightings : cachedCrtSightings;
  const urlscanSightings = urlscanResult.ok ? urlscanResult.sightings : cachedUrlscanSightings;
  const phishSightings = phishingResult.ok ? phishingResult.sightings : cachedPhishSightings;

  let lookalikeDomains7d;
  let lookalikeDomains30d;
  if (crtResult.ok || urlscanResult.ok) {
    const fresh7d = new Set([...(crtResult.hosts7d || []), ...(urlscanResult.hosts7d || [])]);
    const fresh30d = new Set([...(crtResult.hosts30d || []), ...(urlscanResult.hosts30d || [])]);
    // Preserve previous counts if one primary cert/scan source degraded and returned 0
    lookalikeDomains7d =
      !crtResult.ok && !urlscanResult.ok
        ? prev.lookalikeDomains7d ?? 0
        : Math.max(fresh7d.size, !urlscanResult.ok ? prev.lookalikeDomains7d ?? 0 : 0);
    lookalikeDomains30d =
      !crtResult.ok && !urlscanResult.ok
        ? prev.lookalikeDomains30d ?? 0
        : Math.max(fresh30d.size, !urlscanResult.ok ? prev.lookalikeDomains30d ?? 0 : 0);
  } else {
    lookalikeDomains7d = prev.lookalikeDomains7d ?? 0;
    lookalikeDomains30d = prev.lookalikeDomains30d ?? 0;
  }

  const urlscanSuspicious30d = urlscanResult.ok
    ? (urlscanResult.suspiciousHosts30d || []).length
    : prev.urlscanSuspicious30d ?? 0;

  const activePhishingMatches = phishingResult.ok
    ? phishingResult.matchesCount
    : prev.activePhishingMatches ?? 0;

  const recentSightings = mergeSightings(
    [...phishSightings, ...urlscanSightings, ...crtSightings],
    20,
  );

  const prevStatus = prev.sourceStatus || {};
  const sourceStatus = {
    crtsh: crtResult.ok
      ? { status: 'ok', count: crtResult.hosts30d.length, fetchedAt: nowIso }
      : {
          status: 'cached',
          count: prevStatus.crtsh?.count ?? cachedCrtSightings.length,
          fetchedAt: prevStatus.crtsh?.fetchedAt || nowIso,
          ...(crtResult.error ? { error: crtResult.error } : {}),
        },
    urlscan: urlscanResult.ok
      ? { status: 'ok', count: urlscanResult.hosts30d.length, fetchedAt: nowIso }
      : {
          status: 'cached',
          count: prevStatus.urlscan?.count ?? cachedUrlscanSightings.length,
          fetchedAt: prevStatus.urlscan?.fetchedAt || nowIso,
          ...(urlscanResult.error ? { error: urlscanResult.error } : {}),
        },
    phishingFeeds: phishingResult.ok
      ? { status: 'ok', count: phishingResult.matchesCount, fetchedAt: nowIso }
      : {
          status: 'cached',
          count: prevStatus.phishingFeeds?.count ?? cachedPhishSightings.length,
          fetchedAt: prevStatus.phishingFeeds?.fetchedAt || nowIso,
          ...(phishingResult.error ? { error: phishingResult.error } : {}),
        },
  };

  return {
    updatedAt: nowIso,
    ...(typeof prev.threatWaveContext === 'string' && prev.threatWaveContext.trim()
      ? { threatWaveContext: prev.threatWaveContext.trim() }
      : {}),
    lookalikeDomains7d,
    lookalikeDomains30d,
    urlscanSuspicious30d,
    activePhishingMatches,
    recentSightings,
    sourceStatus,
  };
}

function stableComparablePayload(data) {
  if (!data) return '';
  const statusStates = Object.fromEntries(
    Object.entries(data.sourceStatus || {}).map(([k, v]) => [
      k,
      { status: v?.status, count: v?.count },
    ]),
  );
  return JSON.stringify({
    threatWaveContext: data.threatWaveContext || '',
    lookalikeDomains7d: data.lookalikeDomains7d,
    lookalikeDomains30d: data.lookalikeDomains30d,
    urlscanSuspicious30d: data.urlscanSuspicious30d,
    activePhishingMatches: data.activePhishingMatches,
    recentSightings: data.recentSightings,
    sourceStatus: statusStates,
  });
}

export function shouldWriteTelemetry(previousData, nextData) {
  if (!previousData) return true;
  return stableComparablePayload(previousData) !== stableComparablePayload(nextData);
}

async function main() {
  const isDryRun = process.argv.includes('--dry-run');
  let previousData = null;
  if (fs.existsSync(TELEMETRY_PATH)) {
    try {
      previousData = JSON.parse(fs.readFileSync(TELEMETRY_PATH, 'utf-8'));
    } catch {
      previousData = null;
    }
  }

  const nowMs = Date.now();
  const [crtResult, urlscanResult, phishingResult] = await Promise.all([
    collectCrtShTelemetry({ nowMs }),
    collectUrlscanTelemetry({ nowMs }),
    collectPhishingTelemetry({ nowMs }),
  ]);

  console.log(
    `[telemetry] crt.sh=${crtResult.ok ? 'ok' : `cached (${crtResult.error})`} | urlscan.io=${urlscanResult.ok ? `ok (${urlscanResult.hosts30d.length} hosts, ${urlscanResult.suspiciousHosts30d.length} suspicious)` : `cached (${urlscanResult.error})`} | phishing=${phishingResult.ok ? `ok (${phishingResult.matchesCount} matches)` : `cached (${phishingResult.error})`}`,
  );

  const nextData = mergeTelemetryWithCache({
    previousData,
    crtResult,
    urlscanResult,
    phishingResult,
    nowIso: new Date(nowMs).toISOString().replace(/\.\d{3}Z$/, 'Z'),
  });

  if (!shouldWriteTelemetry(previousData, nextData)) {
    console.log('[telemetry] No metric or sighting changes; leaving public/data/telemetry.json untouched.');
    return;
  }

  if (isDryRun) {
    console.log('[telemetry] --dry-run enabled: skipping disk write.');
    return;
  }

  fs.mkdirSync(path.dirname(TELEMETRY_PATH), { recursive: true });
  fs.writeFileSync(TELEMETRY_PATH, `${JSON.stringify(nextData, null, 2)}\n`, 'utf-8');
  console.log(
    `[telemetry] Wrote public/data/telemetry.json (7d=${nextData.lookalikeDomains7d}, 30d=${nextData.lookalikeDomains30d}, suspicious=${nextData.urlscanSuspicious30d}, phishing=${nextData.activePhishingMatches}, sightings=${nextData.recentSightings.length}).`,
  );
}

let isDirectRun = false;
try {
  isDirectRun =
    Boolean(process.argv[1]) &&
    pathToFileURL(fs.realpathSync(process.argv[1])).href === import.meta.url;
} catch {
  isDirectRun = false;
}

if (isDirectRun) {
  main().catch((err) => {
    console.error('[telemetry] Fatal error:', err);
    process.exit(1);
  });
}
