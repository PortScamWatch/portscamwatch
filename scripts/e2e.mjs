import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const DIST_DIR = path.join(ROOT_DIR, 'dist');
const E2E_DIST_DIR = path.join(ROOT_DIR, '.playwright-tmp/dist-e2e');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.txt': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
};

function parseAndValidateHeadersFile() {
  const headersPath = path.join(DIST_DIR, '_headers');
  assert.ok(fs.existsSync(headersPath), 'dist/_headers must exist');
  const raw = fs.readFileSync(headersPath, 'utf-8');
  const lines = raw.split(/\r?\n/);

  for (let i = 0; i < lines.length; i += 1) {
    assert.ok(
      lines[i].length <= 2000,
      `dist/_headers line ${i + 1} exceeds Cloudflare 2,000-char limit`,
    );
  }

  assert.ok(raw.includes('pages.dev/*'), 'dist/_headers must configure *.pages.dev rule');
  assert.ok(raw.includes('X-Robots-Tag: noindex'), 'dist/_headers must set noindex on pages.dev');
  assert.ok(raw.includes('X-Frame-Options: DENY'), 'dist/_headers must set X-Frame-Options: DENY');
  assert.ok(raw.includes('Strict-Transport-Security:'), 'dist/_headers must set HSTS');
  assert.ok(raw.includes('Content-Security-Policy:'), 'dist/_headers must set CSP');

  // Extract global /* headers to inject on local E2E HTTP responses
  const globalBlockMatch = raw.match(/\/\*\r?\n([\s\S]*)$/);
  assert.ok(globalBlockMatch, 'dist/_headers must define /* global block');
  const responseHeaders = {};
  for (const line of globalBlockMatch[1].split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx === -1) continue;
    const name = trimmed.slice(0, colonIdx).trim();
    const val = trimmed.slice(colonIdx + 1).trim();
    // Skip HSTS over plain http://127.0.0.1 in local E2E test server
    if (name.toLowerCase() === 'strict-transport-security') continue;
    responseHeaders[name] = val;
  }
  return responseHeaders;
}

function startDistServer(serveDir, securityHeaders) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const reqPath = (req.url || '/').split('?')[0];
      const relPath = reqPath === '/' ? 'index.html' : reqPath.replace(/^\/+/, '');
      let filePath = path.join(serveDir, relPath);
      if (fs.existsSync(filePath) && fs.statSync(filePath).isDirectory()) {
        const dirIndex = path.join(filePath, 'index.html');
        if (fs.existsSync(dirIndex)) {
          filePath = dirIndex;
        }
      }
      if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        res.writeHead(404, {
          'Content-Type': 'text/plain; charset=utf-8',
          ...securityHeaders,
        });
        res.end('Not Found');
        return;
      }

      const ext = path.extname(filePath).toLowerCase();
      res.writeHead(200, {
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        ...securityHeaders,
      });
      fs.createReadStream(filePath).pipe(res);
    });

    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

async function setupRdapMocks(page) {
  await page.route('https://rdap.org/domain/**', async (route) => {
    const url = route.request().url().toLowerCase();
    if (url.endsWith('/rockstargames.com')) {
      await route.fulfill({
        status: 200,
        contentType: 'application/rdap+json',
        body: JSON.stringify({
          events: [{ eventAction: 'registration', eventDate: '1998-03-10T05:00:00Z' }],
        }),
      });
      return;
    }
    if (url.endsWith('/velmontriq.net')) {
      await route.fulfill({
        status: 200,
        contentType: 'application/rdap+json',
        body: JSON.stringify({
          events: [{ eventAction: 'registration', eventDate: '2026-11-18T00:00:00Z' }],
        }),
      });
      return;
    }
    await route.fulfill({ status: 200, contentType: 'application/json', body: '{}' });
  });
}

function attachTelemetryListeners(page, baseUrl) {
  const consoleErrors = [];
  const pageErrors = [];
  const badLocalResponses = [];

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      consoleErrors.push(msg.text());
    }
  });
  page.on('pageerror', (err) => {
    pageErrors.push(err.message);
  });
  page.on('response', (res) => {
    const url = res.url();
    if (url.startsWith(baseUrl) && res.status() >= 400) {
      badLocalResponses.push(`${res.status()} ${url}`);
    }
  });

  return { consoleErrors, pageErrors, badLocalResponses };
}

async function runDesktopChecks(browser, baseUrl) {
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();
  const telemetry = attachTelemetryListeners(page, baseUrl);
  await setupRdapMocks(page);

  try {
    // 1. Homepage, Scam Pulse 4-card scoreboard & Recommended Protection Stack
    await page.goto(baseUrl, { waitUntil: 'networkidle' });
    const scoreboard = page.getByTestId('scam-pulse-scoreboard');
    await scoreboard.waitFor({ timeout: 5000 });
    const scoreboardText = (await scoreboard.textContent()) || '';
    assert.ok(scoreboardText.includes('Scam Threat Level'), 'Expected live Scam Threat Level card');
    assert.ok(/CRITICAL|HIGH|ELEVATED/.test(scoreboardText), 'Expected computed threat level readout');
    assert.ok(scoreboardText.includes('147.4 GB'), 'Expected 147.4 GB repack wave subtitle context');
    assert.ok(!scoreboardText.includes('0% — NONE'), 'Expected old 0% — NONE tile removed');
    assert.ok(/\+\d+ in 7d/.test(scoreboardText), 'Expected +N in 7d lookalike badge');
    assert.ok(!scoreboardText.includes('Lookalike Domains (30d)—'), 'Expected live numeric 30d count');

    const repackHeroHref = await page
      .getByRole('link', { name: /147 GB Repack & Setup\.exe Check Guide/i })
      .getAttribute('href');
    assert.equal(repackHeroHref, '/guides/gta-6-147gb-repack-torrent-malware/');

    const cardHeaderBox = await page.getByTestId('lookalike-card-header').boundingBox();
    const cardLabelBox = await page.getByTestId('lookalike-card-header').locator('p').boundingBox();
    assert.ok(cardHeaderBox && cardHeaderBox.height <= 24, `Lookalike card header wrapped: ${cardHeaderBox?.height}px`);
    assert.ok(cardLabelBox && cardLabelBox.height <= 18, `Lookalike card label wrapped: ${cardLabelBox?.height}px`);

    const desktopOverflow = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    }));
    assert.ok(
      desktopOverflow.scrollWidth <= desktopOverflow.innerWidth,
      `Desktop overflow on homepage: ${desktopOverflow.scrollWidth} > ${desktopOverflow.innerWidth}`,
    );

    const expectedTools = 3 + (process.env.VITE_BITDEFENDER_URL ? 1 : 0);
    const homeLinks = page.locator(
      '[data-testid="defense-tools-full-homepage"] a[rel="noopener noreferrer sponsored"]',
    );
    const homeLinkCount = await homeLinks.count();
    assert.equal(
      homeLinkCount,
      expectedTools,
      `Expected ${expectedTools} configured protection links on homepage`,
    );
    for (let i = 0; i < homeLinkCount; i += 1) {
      const link = homeLinks.nth(i);
      const href = await link.getAttribute('href');
      const key = await link.getAttribute('data-tool-key');
      if (key === 'nordpass' || key === 'nordvpn' || key === 'coveron') {
        assert.ok(href?.includes('aff_id=162042'), 'Expected aff_id=162042');
        assert.ok(href?.includes('aff_sub=psw_homepage'), 'Expected aff_sub=psw_homepage');
      } else {
        assert.ok(href?.startsWith('https://'), `Expected https:// URL on ${key}`);
      }
    }

    // 2. Confirmed Threat lookup (GTA6Cloud.exe)
    const input = page.locator('input[aria-label*="Suspicious URL"]');
    const submitBtn = page.getByRole('button', { name: /Inspect Indicator/i });
    await input.fill('GTA6Cloud.exe');
    await submitBtn.click();
    await page.getByText('MATCHED IN VENDOR ADVISORIES').waitFor({ timeout: 5000 });

    const verdictLinks = page.locator(
      '[data-testid="defense-tools-compact-verdict"] a[rel="noopener noreferrer sponsored"]',
    );
    assert.equal(await verdictLinks.count(), expectedTools);
    assert.ok((await verdictLinks.first().getAttribute('href'))?.includes('aff_sub=psw_verdict'));
    const coveronVerdictHref = await page
      .locator('[data-testid="defense-tools-compact-verdict"] a[data-tool-key="coveron"]')
      .getAttribute('href');
    assert.ok(coveronVerdictHref?.includes('aff_sub=psw_verdict'), 'Expected aff_sub=psw_verdict on Coveron');
    await page.getByRole('button', { name: /Copy verdict link/i }).waitFor();

    // 3. Defanged malicious domain lookup (velmontriq[.]net) & defanged sample chip (gta6download[.]club)
    await input.fill('velmontriq[.]net');
    await submitBtn.click();
    await page.getByText('Normalized input →').waitFor({ timeout: 5000 });
    await page.getByText('MATCHED IN VENDOR ADVISORIES').waitFor({ timeout: 5000 });

    const defangedChip = page.getByRole('button', { name: 'gta6download[.]club' });
    await defangedChip.waitFor({ timeout: 5000 });
    await defangedChip.click();
    assert.equal(await input.inputValue(), 'gta6download[.]club');
    await page.getByText('MATCHED IN VENDOR ADVISORIES').waitFor({ timeout: 5000 });

    // 4. Benign lookup (rockstargames.com) -> 0 affiliate links inside verdict
    await input.fill('rockstargames.com');
    await submitBtn.click();
    await page.getByText('ESTABLISHED DOMAIN — NOT IN THREAT LISTS').waitFor({ timeout: 5000 });
    assert.equal(await page.locator('[data-testid="defense-tools-compact-verdict"]').count(), 0);

    // 4b. Unverified lookalike telemetry lookup (live entry from /data/telemetry.json)
    const liveTelemetry = await page.evaluate(async () => {
      const r = await fetch('/data/telemetry.json');
      return r.json();
    });
    assert.ok(liveTelemetry.lookalikeDomains30d > 0, 'Expected live 30d lookalike count > 0');
    const sampleLookalike = liveTelemetry.recentSightings[0]?.indicator;
    assert.ok(sampleLookalike, 'Expected live lookalike sighting indicator');
    await input.fill(sampleLookalike);
    await submitBtn.click();
    await page.getByText('NEWLY MINTED LOOKALIKE / UNVERIFIED SIGHTING').waitFor({ timeout: 5000 });

    // 5. Deep link hydration (/?q=GTA6Cloud.exe)
    await page.goto(`${baseUrl}/?q=GTA6Cloud.exe`, { waitUntil: 'networkidle' });
    await page.getByText('MATCHED IN VENDOR ADVISORIES').waitFor({ timeout: 5000 });

    // 6. Client-side SHA-256 file hashing with ZERO outbound network requests
    const tmpFile = path.join(os.tmpdir(), 'portscamwatch-e2e-sample.bin');
    fs.writeFileSync(tmpFile, 'abc', 'utf-8');
    try {
      await page.getByRole('button', { name: /Hash a Local File/i }).click();
      const outboundDuringHash = [];
      const reqListener = (req) => {
        if (!req.url().startsWith(baseUrl)) {
          outboundDuringHash.push(req.url());
        } else if (!req.url().includes('/data/')) {
          outboundDuringHash.push(req.url());
        }
      };
      page.on('request', reqListener);
      await page.locator('input[aria-label="Choose a local file to hash SHA-256"]').setInputFiles(tmpFile);
      await page
        .getByText('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
        .first()
        .waitFor({ timeout: 5000 });
      page.off('request', reqListener);
      assert.equal(
        outboundDuringHash.length,
        0,
        `Expected 0 outbound requests during local file hashing, saw: ${outboundDuringHash.join(', ')}`,
      );
    } finally {
      fs.rmSync(tmpFile, { force: true });
    }

    // 7. Removal guide expanded -> aff_sub=psw_guide
    await page.locator('#removal-guides summary').click();
    const guideLink = page
      .locator('#guide-gta6cloud-lstrace [data-testid="defense-tools-compact-guide"] a')
      .first();
    assert.ok((await guideLink.getAttribute('href'))?.includes('aff_sub=psw_guide'));

    // 8. Open Intel exports tab
    await page.getByRole('button', { name: 'Open Intel', exact: true }).click();
    await page.getByText('Confirmed Domain Blocklist (.txt)').waitFor();
    await page.getByText('Structured IOC Feed (.csv)').waitFor();
    await page.getByText('Test-Path -LiteralPath').waitFor();

    const [downloadTxt] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('button', { name: /Download \.txt/i }).click(),
    ]);
    assert.equal(downloadTxt.suggestedFilename(), 'portscamwatch-domains.txt');

    // 9. Exposure Triage wizard -> Q1 YES -> aff_sub=psw_triage
    await page.getByRole('button', { name: 'Exposure Triage', exact: true }).click();
    await page.getByRole('button', { name: 'YES', exact: true }).first().click();
    await page.getByText('HIGH LIKELIHOOD OF COMPROMISE').waitFor();
    const triageLink = page.locator('[data-testid="defense-tools-full-triage"] a').first();
    assert.ok((await triageLink.getAttribute('href'))?.includes('aff_sub=psw_triage'));

    // 10. Methodology section & homepage footer static hub + guide discovery
    await page.getByRole('button', { name: 'Methodology', exact: true }).click();
    await page.getByText('Static & Zero-Logging Lookup').waitFor();
    const footerGuidesHref = await page
      .getByRole('link', { name: 'Browse Static Threat Guides' })
      .getAttribute('href');
    assert.equal(footerGuidesHref, '/threats/');
    const footerRepackGuideHref = await page
      .getByRole('link', { name: '147 GB Repack Safety Guide' })
      .getAttribute('href');
    assert.equal(footerRepackGuideHref, '/guides/gta-6-147gb-repack-torrent-malware/');
    const footerMirrorGuideHref = await page
      .getByRole('link', { name: 'Fake Mirror Safety Guide' })
      .getAttribute('href');
    assert.equal(
      footerMirrorGuideHref,
      '/guides/fake-gta-6-pc-port-mirrors-leonida-belobug-victory/',
    );

    // 11. Advisories tab links directly to matching /threat/<slug>/ pages & shows Lookalike Radar
    await page
      .locator('nav[aria-label="Primary navigation"]')
      .getByRole('button', { name: /Advisories/i })
      .click();
    await page.locator('a[href="/threat/gta6cloud-exe/"]:visible').waitFor({ timeout: 5000 });
    await page.locator('a[href="/threat/nkrnl-cfd/"]:visible').waitFor({ timeout: 5000 });
    const radarDrawer = page.getByTestId('lookalike-radar-drawer');
    await radarDrawer.waitFor({ timeout: 5000 });
    await radarDrawer.locator('summary').click();
    await radarDrawer.getByRole('button', { name: 'Inspect in Verifier' }).first().waitFor();

    // 12. Static SEO hub (/threats/), /threat/<slug>/ pages & /guides/<slug>/ guides
    const threatsHubRes = await page.goto(`${baseUrl}/threats/`, { waitUntil: 'networkidle' });
    assert.equal(threatsHubRes?.status(), 200, 'Expected HTTP 200 for /threats/');
    const hubTitle = await page.title();
    assert.ok(hubTitle.includes('Verified GTA 6 Malware'), `Unexpected hub title: ${hubTitle}`);
    const hubCanonical = await page.locator('link[rel="canonical"]').getAttribute('href');
    assert.equal(hubCanonical, 'https://portscamwatch.com/threats/');
    await page.locator('a[href="/threat/gta6cloud-exe/"]').first().waitFor();
    await page.locator('a[href="/threat/nkrnl-cfd/"]').first().waitFor();
    await page
      .locator('a[href="/guides/fake-gta-6-pc-port-mirrors-leonida-belobug-victory/"]')
      .first()
      .waitFor();
    await page
      .locator('a[href="/guides/how-to-check-large-gta-6-iso-without-virustotal/"]')
      .first()
      .waitFor();
    await page
      .locator('a[href="/guides/gta-6-powershell-clickfix-recovery/"]')
      .first()
      .waitFor();

    const seoThreatPages = [
      {
        path: '/threat/gta6cloud-exe/',
        expectedTitle: 'GTA6Cloud.exe Malware Removal & IOC Guide | PortScamWatch',
        expectedCanonical: 'https://portscamwatch.com/threat/gta6cloud-exe/',
        expectedVendor: 'Bitdefender Labs',
      },
      {
        path: '/threat/nkrnl-cfd/',
        expectedTitle: 'nkrnl.cfd Malware Removal & IOC Guide | PortScamWatch',
        expectedCanonical: 'https://portscamwatch.com/threat/nkrnl-cfd/',
        expectedVendor: 'Bitdefender',
      },
    ];

    for (const target of seoThreatPages) {
      const res = await page.goto(`${baseUrl}${target.path}`, { waitUntil: 'networkidle' });
      assert.equal(res?.status(), 200, `Expected HTTP 200 for ${target.path}`);
      assert.equal(await page.title(), target.expectedTitle);
      assert.equal(
        await page.locator('link[rel="canonical"]').getAttribute('href'),
        target.expectedCanonical,
      );
      await page.getByText(/Confirmed Malicious Campaign/i).waitFor();
      await page.getByText(/4-Step Containment & Removal Checklist/i).waitFor();
      await page.getByText(target.expectedVendor, { exact: false }).first().waitFor();

      const ldText = await page.locator('script[type="application/ld+json"]').textContent();
      const ld = JSON.parse(ldText || '{}');
      assert.equal(ld['@type'], 'TechArticle');

      const seoLinks = page.locator(
        '[data-testid="defense-tools-seo"] a[rel="noopener noreferrer sponsored"]',
      );
      const seoLinkCount = await seoLinks.count();
      assert.ok(seoLinkCount >= 3, `Expected >= 3 sponsored SEO tool links on ${target.path}`);
      for (let i = 0; i < seoLinkCount; i += 1) {
        const href = (await seoLinks.nth(i).getAttribute('href')) || '';
        const toolKey = await seoLinks.nth(i).getAttribute('data-tool-key');
        if (toolKey === 'nordvpn' || toolKey === 'nordpass' || toolKey === 'coveron') {
          assert.ok(href.includes('aff_id=162042'), `Expected aff_id=162042 on ${toolKey}`);
          assert.ok(href.includes('aff_sub=psw_seo'), `Expected aff_sub=psw_seo on ${toolKey}`);
        }
      }
    }

    const staticGuidePages = [
      {
        path: '/guides/gta-6-147gb-repack-torrent-malware/',
        expectedTitle:
          '147 GB GTA 6 PC Port Torrent & Fake Repack Clones: How to Check Setup.exe & Launcher Malware | PortScamWatch',
        expectedCanonical:
          'https://portscamwatch.com/guides/gta-6-147gb-repack-torrent-malware/',
      },
      {
        path: '/guides/fake-gta-6-pc-port-mirrors-leonida-belobug-victory/',
        expectedTitle:
          'Fake GTA 6 PC Port Mirrors After GitHub Takedowns (Leonida, Belobug, VIctory) | PortScamWatch',
        expectedCanonical:
          'https://portscamwatch.com/guides/fake-gta-6-pc-port-mirrors-leonida-belobug-victory/',
      },
      {
        path: '/guides/how-to-check-large-gta-6-iso-without-virustotal/',
        expectedTitle:
          'How to Check a 100GB–200GB GTA 6 ISO or Exe Locally (VirusTotal 650MB Limit) | PortScamWatch',
        expectedCanonical:
          'https://portscamwatch.com/guides/how-to-check-large-gta-6-iso-without-virustotal/',
      },
      {
        path: '/guides/gta-6-powershell-clickfix-recovery/',
        expectedTitle:
          'Ran a GTA 6 PowerShell Command or Fake Installer? 4-Step Recovery Guide | PortScamWatch',
        expectedCanonical:
          'https://portscamwatch.com/guides/gta-6-powershell-clickfix-recovery/',
      },
      {
        path: '/guides/scarlettport-cgbj-fake-downloads/',
        expectedTitle:
          'Fake ScarlettPort, CGBJ & GTA 6 PC Port Repacks: How to Spot Infostealers & GitHub ClickFix Traps | PortScamWatch',
        expectedCanonical:
          'https://portscamwatch.com/guides/scarlettport-cgbj-fake-downloads/',
      },
    ];

    for (const guide of staticGuidePages) {
      const res = await page.goto(`${baseUrl}${guide.path}`, { waitUntil: 'networkidle' });
      assert.equal(res?.status(), 200, `Expected HTTP 200 for ${guide.path}`);
      assert.equal(await page.title(), guide.expectedTitle);
      assert.equal(
        await page.locator('link[rel="canonical"]').getAttribute('href'),
        guide.expectedCanonical,
      );
      await page.getByText('Frequently Asked Questions').waitFor();

      const ldText = await page.locator('script[type="application/ld+json"]').textContent();
      const ld = JSON.parse(ldText || '{}');
      assert.ok(Array.isArray(ld['@graph']) && ld['@graph'].length === 2);
      assert.equal(ld['@graph'][0]['@type'], 'Article');
      assert.equal(ld['@graph'][1]['@type'], 'FAQPage');

      const seoLinks = page.locator(
        '[data-testid="defense-tools-seo"] a[rel="noopener noreferrer sponsored"]',
      );
      assert.ok((await seoLinks.count()) >= 3);

      const guideOverflow = await page.evaluate(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth,
      }));
      assert.ok(
        guideOverflow.scrollWidth <= guideOverflow.innerWidth,
        `Desktop overflow on ${guide.path}: ${guideOverflow.scrollWidth} > ${guideOverflow.innerWidth}`,
      );
    }

    assert.deepEqual(telemetry.consoleErrors, [], `Console errors: ${telemetry.consoleErrors.join('; ')}`);
    assert.deepEqual(telemetry.pageErrors, [], `Page errors: ${telemetry.pageErrors.join('; ')}`);
    assert.deepEqual(
      telemetry.badLocalResponses,
      [],
      `Bad local responses: ${telemetry.badLocalResponses.join('; ')}`,
    );
  } finally {
    await context.close();
  }
}

async function runMobileChecks(browser, baseUrl) {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const page = await context.newPage();
  const telemetry = attachTelemetryListeners(page, baseUrl);
  await setupRdapMocks(page);

  try {
    for (const route of [
      '',
      '#triage',
      '#advisories',
      '#exports',
      'threats/',
      'threat/gta6cloud-exe/',
      'threat/nkrnl-cfd/',
      'guides/gta-6-147gb-repack-torrent-malware/',
      'guides/fake-gta-6-pc-port-mirrors-leonida-belobug-victory/',
      'guides/how-to-check-large-gta-6-iso-without-virustotal/',
      'guides/gta-6-powershell-clickfix-recovery/',
      'guides/scarlettport-cgbj-fake-downloads/',
    ]) {
      const res = await page.goto(`${baseUrl}/${route}`, { waitUntil: 'networkidle' });
      if (!route.startsWith('#')) {
        assert.equal(res?.status(), 200, `Expected HTTP 200 on mobile for "/${route}"`);
      }
      const overflow = await page.evaluate(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth,
      }));
      assert.ok(
        overflow.scrollWidth <= overflow.innerWidth,
        `Mobile horizontal overflow on "${route || '/'}": ${overflow.scrollWidth} > ${overflow.innerWidth}`,
      );
    }

    const inspectBox = await page.goto(baseUrl, { waitUntil: 'networkidle' }).then(() =>
      page.getByRole('button', { name: /Inspect Indicator/i }).boundingBox(),
    );
    assert.ok(inspectBox && inspectBox.height >= 40, 'Mobile Inspect CTA must be >= 40px tall');

    assert.deepEqual(telemetry.consoleErrors, [], `Mobile console errors: ${telemetry.consoleErrors.join('; ')}`);
    assert.deepEqual(telemetry.pageErrors, [], `Mobile page errors: ${telemetry.pageErrors.join('; ')}`);
    assert.deepEqual(telemetry.badLocalResponses, []);
  } finally {
    await context.close();
  }
}

async function main() {
  const securityHeaders = parseAndValidateHeadersFile();
  let serveDir = DIST_DIR;
  let builtTempDir = false;

  if (process.env.VITE_NORDVPN_URL && process.env.VITE_NORDPASS_URL && process.env.VITE_COVERON_URL) {
    fs.rmSync(E2E_DIST_DIR, { recursive: true, force: true });
    execSync(`npx vite build --outDir "${E2E_DIST_DIR}"`, {
      cwd: ROOT_DIR,
      stdio: 'pipe',
      env: process.env,
    });
    execSync(`node scripts/generate-seo-pages.mjs --outDir "${E2E_DIST_DIR}"`, {
      cwd: ROOT_DIR,
      stdio: 'pipe',
      env: process.env,
    });
    serveDir = E2E_DIST_DIR;
    builtTempDir = true;
  }

  const sitemapPath = path.join(serveDir, 'sitemap.xml');
  assert.ok(fs.existsSync(sitemapPath), 'sitemap.xml must exist in built output directory');
  const sitemapRaw = fs.readFileSync(sitemapPath, 'utf-8');
  const locs = [...sitemapRaw.matchAll(/<loc>https:\/\/portscamwatch\.com(\/[^<]*)<\/loc>/g)].map(
    (m) => m[1],
  );
  assert.ok(
    locs.includes('/') &&
      locs.includes('/threats/') &&
      locs.includes('/threat/rockstargames-exe/') &&
      locs.includes('/guides/gta-6-147gb-repack-torrent-malware/') &&
      locs.includes('/guides/fake-gta-6-pc-port-mirrors-leonida-belobug-victory/') &&
      locs.includes('/guides/how-to-check-large-gta-6-iso-without-virustotal/') &&
      locs.includes('/guides/gta-6-powershell-clickfix-recovery/') &&
      locs.includes('/guides/scarlettport-cgbj-fake-downloads/') &&
      locs.length >= 21,
  );
  for (const locPath of locs) {
    const targetFile =
      locPath === '/'
        ? path.join(serveDir, 'index.html')
        : path.join(serveDir, locPath.replace(/^\/+/, ''), 'index.html');
    assert.ok(fs.existsSync(targetFile), `Missing static file for sitemap <loc>: ${locPath}`);
  }

  const { server, baseUrl } = await startDistServer(serveDir, securityHeaders);
  const browser = await chromium.launch({ headless: true });

  try {
    console.log(`Running Playwright E2E checks (Desktop 1440x900 + Mobile 390x844) against ${baseUrl}...`);
    await runDesktopChecks(browser, baseUrl);
    console.log('  ✅ Desktop 1440x900 E2E checks passed (0 console/page/CSP errors).');
    await runMobileChecks(browser, baseUrl);
    console.log('  ✅ Mobile 390x844 E2E checks passed (0 overflow, readable touch targets).');
    console.log('  ✅ dist/_headers CSP, HSTS, X-Frame-Options, and pages.dev noindex verified.');
  } finally {
    await browser.close();
    server.close();
    if (builtTempDir) {
      fs.rmSync(E2E_DIST_DIR, { recursive: true, force: true });
    }
  }
}

main().catch((err) => {
  console.error('❌ E2E suite failed:', err);
  process.exit(1);
});
