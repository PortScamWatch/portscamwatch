import { describe, expect, it } from 'vitest';
import {
  collectCrtShTelemetry,
  collectPhishingTelemetry,
  collectUrlscanTelemetry,
  defangHostOrUrl,
  isBenignAllowlistedHost,
  mergeTelemetryWithCache,
  shouldWriteTelemetry,
  toApexDomain,
} from './update-telemetry.mjs';

const NOW_MS = Date.parse('2026-11-30T00:00:00Z');

describe('live telemetry scout (crt.sh, urlscan.io, open phishing feeds)', () => {
  it('filters benign allowlisted hosts and preserves shared-host subdomains', () => {
    expect(toApexDomain('*.sub.gta6scam.xyz')).toBe('gta6scam.xyz');
    expect(toApexDomain('gta6download.pages.dev')).toBe('gta6download.pages.dev');

    for (const benign of [
      'rockstargames.com',
      'support.rockstargames.com',
      'take2games.com',
      'portscamwatch.com',
      'portwatch-vi.xyz',
      'github.com',
      'reddit.com',
      'youtube.com',
      'fandom.com',
      'ign.com',
      'pcgamer.com',
    ]) {
      expect(isBenignAllowlistedHost(benign)).toBe(true);
    }

    expect(isBenignAllowlistedHost('gta6pc.app')).toBe(false);
    expect(defangHostOrUrl('https://gtavi-play.cfd/kapcha-gta6/?flow=1')).toBe(
      'https://gtavi-play[.]cfd/kapcha-gta6/?flow=1',
    );
  });

  it('parses crt.sh CT responses cleanly, deduplicates apex hosts, and respects 7d/30d cutoffs', async () => {
    const mockFetch = async () =>
      new Response(
        JSON.stringify([
          {
            common_name: '*.gta6scam.xyz',
            name_value: '*.gta6scam.xyz\ngta6scam.xyz\nrockstargames.com',
            not_before: '2026-11-28T10:00:00',
          },
          {
            common_name: 'gtavileak.top',
            name_value: 'gtavileak.top',
            not_before: '2026-11-12T08:00:00',
          },
          {
            common_name: 'gta6ancient.com',
            name_value: 'gta6ancient.com',
            not_before: '2025-01-01T00:00:00',
          },
          {
            common_name: 'portwatch-vi.xyz',
            name_value: 'portwatch-vi.xyz',
            not_before: '2026-11-29T00:00:00',
          },
        ]),
        { status: 200 },
      );

    const res = await collectCrtShTelemetry({
      fetchImpl: mockFetch,
      nowMs: NOW_MS,
      politeDelayMs: 0,
    });

    expect(res.ok).toBe(true);
    expect(res.hosts7d).toEqual(['gta6scam.xyz']);
    expect(res.hosts30d.sort()).toEqual(['gta6scam.xyz', 'gtavileak.top']);
    expect(res.sightings[0]).toMatchObject({
      display: 'gta6scam[.]xyz',
      indicator: 'gta6scam.xyz',
      source: 'crt.sh',
      riskTag: 'Fresh SSL Cert (Unverified)',
    });
  });

  it('flags suspicious urlscan lure paths/verdicts and captures open phishing matches', async () => {
    const urlscanFetch = async () =>
      new Response(
        JSON.stringify({
          results: [
            {
              task: {
                domain: 'gtavi-play.cfd',
                apexDomain: 'gtavi-play.cfd',
                time: '2026-11-28T12:00:00Z',
                uuid: '1111-2222',
                url: 'https://gtavi-play.cfd/kapcha-gta6/?flow=1',
              },
              page: {
                domain: 'gtavi-play.cfd',
                apexDomain: 'gtavi-play.cfd',
                url: 'https://gtavi-play.cfd/kapcha-gta6/?flow=1',
                tlsValidFrom: '2026-11-27T00:00:00Z',
              },
            },
            {
              task: {
                domain: 'cdn.example-unrelated.net',
                time: '2026-11-28T12:00:00Z',
                uuid: '9999',
                url: 'https://cdn.example-unrelated.net/asset.js',
              },
              page: { domain: 'cdn.example-unrelated.net' },
            },
            {
              task: {
                domain: 'gta6virus.site',
                apexDomain: 'gta6virus.site',
                time: '2026-11-20T12:00:00Z',
                uuid: '3333-4444',
                url: 'https://gta6virus.site/',
              },
              page: {
                domain: 'gta6virus.site',
                apexDomain: 'gta6virus.site',
                tlsValidFrom: '2026-11-18T00:00:00Z',
              },
              verdicts: { overall: { malicious: true } },
            },
          ],
        }),
        { status: 200 },
      );

    const urlscanRes = await collectUrlscanTelemetry({ fetchImpl: urlscanFetch, nowMs: NOW_MS });
    expect(urlscanRes.ok).toBe(true);
    expect(urlscanRes.hosts30d.sort()).toEqual(['gta6virus.site', 'gtavi-play.cfd']);
    expect(urlscanRes.suspiciousHosts30d.sort()).toEqual(['gta6virus.site', 'gtavi-play.cfd']);
    expect(urlscanRes.sightings[0].referenceUrl).toMatch(/^https:\/\/urlscan\.io\/result\//);

    const phishFetch = async (url) => {
      if (String(url).includes('openphish')) {
        return new Response(
          'https://github.com/not-phish\nhttps://gta6download-free.top/login\n',
          { status: 200 },
        );
      }
      return new Response('gta6crack.club\nyoutube.com\n', { status: 200 });
    };

    const phishRes = await collectPhishingTelemetry({ fetchImpl: phishFetch, nowMs: NOW_MS });
    expect(phishRes.ok).toBe(true);
    expect(phishRes.matchesCount).toBe(2);
    expect(phishRes.sightings.map((s) => s.indicator).sort()).toEqual([
      'gta6crack.club',
      'gta6download-free.top',
    ]);
    expect(phishRes.sightings[0].display).toContain('[.]');
  });

  it('preserves previous valid cached telemetry on API failures / rate limits and avoids no-op writes', async () => {
    const failingFetch = async () => new Response('Rate limited', { status: 429 });
    const [crtErr, urlscanErr, phishErr] = await Promise.all([
      collectCrtShTelemetry({ fetchImpl: failingFetch, nowMs: NOW_MS, politeDelayMs: 0 }),
      collectUrlscanTelemetry({ fetchImpl: failingFetch, nowMs: NOW_MS }),
      collectPhishingTelemetry({ fetchImpl: failingFetch, nowMs: NOW_MS }),
    ]);

    expect(crtErr.ok).toBe(false);
    expect(urlscanErr.ok).toBe(false);
    expect(phishErr.ok).toBe(false);

    const previousData = {
      updatedAt: '2026-11-29T18:00:00Z',
      threatWaveContext: 'Active 147.4 GB repack clones, setup.exe & ClickFix wave',
      lookalikeDomains7d: 14,
      lookalikeDomains30d: 42,
      urlscanSuspicious30d: 5,
      activePhishingMatches: 1,
      recentSightings: [
        {
          display: 'gtavi-play[.]cfd',
          indicator: 'gtavi-play.cfd',
          source: 'urlscan.io',
          firstSeen: '2026-11-29T12:00:00Z',
          riskTag: 'High-Risk Lure Path',
          isSuspicious: true,
        },
      ],
      sourceStatus: {
        crtsh: { status: 'ok', count: 14, fetchedAt: '2026-11-29T18:00:00Z' },
        urlscan: { status: 'ok', count: 28, fetchedAt: '2026-11-29T18:00:00Z' },
        phishingFeeds: { status: 'ok', count: 1, fetchedAt: '2026-11-29T18:00:00Z' },
      },
    };

    const merged = mergeTelemetryWithCache({
      previousData,
      crtResult: crtErr,
      urlscanResult: urlscanErr,
      phishingResult: phishErr,
      nowIso: '2026-11-30T00:00:00Z',
    });

    expect(merged.threatWaveContext).toBe(
      'Active 147.4 GB repack clones, setup.exe & ClickFix wave',
    );
    expect(merged.lookalikeDomains7d).toBe(14);
    expect(merged.lookalikeDomains30d).toBe(42);
    expect(merged.urlscanSuspicious30d).toBe(5);
    expect(merged.activePhishingMatches).toBe(1);
    expect(merged.recentSightings).toHaveLength(1);
    expect(merged.sourceStatus.crtsh.status).toBe('cached');
    expect(merged.sourceStatus.urlscan.status).toBe('cached');
    expect(merged.sourceStatus.phishingFeeds.status).toBe('cached');

    // Once metrics & statuses stabilize, repeated identical snapshots skip disk writes
    const repeatedMerged = mergeTelemetryWithCache({
      previousData: merged,
      crtResult: crtErr,
      urlscanResult: urlscanErr,
      phishingResult: phishErr,
      nowIso: '2026-11-30T06:00:00Z',
    });
    expect(shouldWriteTelemetry(merged, repeatedMerged)).toBe(false);
  });
});
