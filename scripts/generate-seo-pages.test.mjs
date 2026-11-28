import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  buildSeoAffiliateUrl,
  buildSitemapXml,
  escapeHtml,
  generateSeoPages,
  getConfiguredSeoTools,
  renderThreatPageHtml,
} from './generate-seo-pages.mjs';
import { buildThreatSlugMap, toUrlSlug } from '../src/utils/threatSlug.mjs';

const __filename = fileURLToPath(import.meta.url);
const ROOT = path.resolve(path.dirname(__filename), '..');

describe('build-time static SEO page & sitemap generator', () => {
  const threatsData = JSON.parse(
    fs.readFileSync(path.join(ROOT, 'public/data/threats.json'), 'utf-8'),
  );
  const disclaimers = JSON.parse(
    fs.readFileSync(path.join(ROOT, 'public/data/disclaimers.json'), 'utf-8'),
  );

  it('produces deterministic, collision-free, lowercase hyphenated slugs across all threats', () => {
    const slugMap = buildThreatSlugMap(threatsData.threats);
    expect(slugMap.size).toBe(threatsData.threats.length);

    expect(slugMap.get('bitdefender-gta6-clickfix-rust-stealer')).toBe('gta6cloud-exe');
    expect(slugMap.get('malwarebytes-gta6-vidar-infostealer')).toBe('gta6-installer-exe');
    expect(slugMap.get('malwarebytes-gta6-fake-apk-adware')).toBe('com-gta6-apkrate');
    expect(slugMap.get('bitdefender-hotforsecurity-gta-vi-clickfix-nkrnl-2026-11-26')).toBe(
      'nkrnl-cfd',
    );

    const uniqueSlugs = new Set(slugMap.values());
    expect(uniqueSlugs.size).toBe(threatsData.threats.length);
    for (const slug of uniqueSlugs) {
      expect(slug).toMatch(/^[a-z0-9]+(?:-[a-z0-9]+)*$/);
    }

    // Collision guard appends deterministic numeric suffixes without dropping entries
    const collided = buildThreatSlugMap([
      { id: 'adv-1', indicators: ['evil.example'] },
      { id: 'adv-2', indicators: ['evil.example'] },
    ]);
    expect(collided.get('adv-1')).toBe('evil-example');
    expect(collided.get('adv-2')).toBe('evil-example-2');
    expect(toUrlSlug('velmontriq[.]net')).toBe('velmontriq-net');
  });

  it('escapes HTML/XSS payloads strictly and omits inline <script>/<style> tags', () => {
    expect(escapeHtml(`<script>alert("x")</script> & 'test'`)).toBe(
      '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#39;test&#39;',
    );

    const hostileThreat = {
      id: 'hostile-xss-test',
      title: '"><script>alert(1)</script> Fake Port',
      severity: 'CRITICAL',
      malwareFamily: 'Stealer <img src=x onerror=alert(1)>',
      lureType: 'ClickFix',
      displayIndicators: ['evil[.]test', '<svg onload=alert(1)>'],
      indicators: ['evil.test'],
      targetedData: ['<b>Cookies</b>'],
      hostArtifacts: ['C:\\Temp\\"<script>bad</script>'],
      summary: 'Summary with <script>evil()</script> & "quotes".',
      vendorName: 'TestVendor & Co',
      advisoryDate: '2026-11-28',
      advisoryUrl: 'javascript:alert(1)',
    };

    const html = renderThreatPageHtml({
      threat: hostileThreat,
      slug: 'evil-test',
      slugMap: new Map([['hostile-xss-test', 'evil-test']]),
      allThreats: [hostileThreat],
      siteDomain: 'portscamwatch.com',
      tools: getConfiguredSeoTools({}),
      disclaimers,
    });

    expect(html).not.toContain('<script');
    expect(html).not.toContain('<style');
    expect(html).not.toMatch(/\sstyle="/i);
    expect(html).not.toContain('javascript:alert');
    expect(html).not.toContain('<img src=x');
    expect(html).toContain('<link rel="stylesheet" href="/threat-page.css" />');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
  });

  it('enforces strict https:// and appends aff_sub=psw_seo on Nord/Coveron tracking links only', () => {
    expect(buildSeoAffiliateUrl('http://go.nordvpn.net/aff_c?offer_id=15')).toBeNull();
    expect(buildSeoAffiliateUrl('javascript:alert(1)')).toBeNull();
    expect(buildSeoAffiliateUrl('')).toBeNull();

    expect(
      buildSeoAffiliateUrl('https://go.nordvpn.net/aff_c?offer_id=15&aff_id=162042&url_id=902'),
    ).toBe('https://go.nordvpn.net/aff_c?offer_id=15&aff_id=162042&url_id=902&aff_sub=psw_seo');
    expect(
      buildSeoAffiliateUrl('https://go.nordpass.io/aff_c?offer_id=488&aff_id=162042&url_id=9356'),
    ).toBe('https://go.nordpass.io/aff_c?offer_id=488&aff_id=162042&url_id=9356&aff_sub=psw_seo');
    expect(
      buildSeoAffiliateUrl('https://go.coveron.net/aff_c?offer_id=77&aff_id=162042&url_id=555'),
    ).toBe('https://go.coveron.net/aff_c?offer_id=77&aff_id=162042&url_id=555&aff_sub=psw_seo');
    expect(buildSeoAffiliateUrl('https://www.bitdefender.com/en-us/consumer/')).toBe(
      'https://www.bitdefender.com/en-us/consumer/',
    );

    expect(getConfiguredSeoTools({})).toHaveLength(0);
    const active = getConfiguredSeoTools({
      VITE_BITDEFENDER_URL: 'https://www.bitdefender.com/en-us/consumer/',
      VITE_NORDPASS_URL: 'https://go.nordpass.io/aff_c?offer_id=488&aff_id=162042&url_id=9356',
      VITE_NORDVPN_URL: 'https://go.nordvpn.net/aff_c?offer_id=15&aff_id=162042&url_id=902',
      VITE_COVERON_URL: 'https://go.coveron.net/aff_c?offer_id=77&aff_id=162042&url_id=555',
    });
    expect(active.map((t) => t.key)).toEqual(['bitdefender', 'nordpass', 'nordvpn', 'coveron']);
  });

  it('writes valid sitemap.xml, /threats/ hub, and all /threat/<slug>/ HTML pages cleanly', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'portscamwatch-seo-test-'));
    try {
      const result = generateSeoPages({
        outDir: tmpDir,
        env: {},
        rootDir: ROOT,
      });

      expect(result.threatCount).toBe(threatsData.threats.length);
      expect(result.toolCount).toBe(0);
      expect(fs.existsSync(path.join(tmpDir, 'threats/index.html'))).toBe(true);
      expect(fs.existsSync(path.join(tmpDir, 'threat-page.css'))).toBe(true);

      const gta6Html = fs.readFileSync(
        path.join(tmpDir, 'threat/gta6cloud-exe/index.html'),
        'utf-8',
      );
      expect(gta6Html).toContain('<link rel="canonical" href="https://portscamwatch.com/threat/gta6cloud-exe/" />');
      expect(gta6Html).not.toContain('data-testid="defense-tools-seo"');
      expect(gta6Html).not.toContain('<script');

      const xml = fs.readFileSync(path.join(tmpDir, 'sitemap.xml'), 'utf-8');
      expect(xml.startsWith('<?xml version="1.0" encoding="UTF-8"?>')).toBe(true);
      expect(xml).toContain('<loc>https://portscamwatch.com/</loc>');
      expect(xml).toContain('<loc>https://portscamwatch.com/threats/</loc>');
      expect(xml).not.toContain('.pages.dev');

      const locMatches = [...xml.matchAll(/<loc>(.*?)<\/loc>/g)].map((m) => m[1]);
      expect(locMatches).toHaveLength(threatsData.threats.length + 2);
      for (const slug of result.slugs) {
        expect(locMatches).toContain(`https://portscamwatch.com/threat/${slug}/`);
      }

      // Direct unit check on buildSitemapXml escaping
      const customXml = buildSitemapXml({
        threats: [{ id: 'a', advisoryDate: '2026-11-26' }],
        slugMap: new Map([['a', 'nkrnl-cfd']]),
        meta: { lastVerifiedUtc: '2026-11-28T00:00:00Z' },
        siteDomain: 'portscamwatch.com',
      });
      expect(customXml).toContain('<lastmod>2026-11-26</lastmod>');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
