import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  buildThreatSlugMap,
  resolvePrimaryIndicatorLabels,
} from '../src/utils/threatSlug.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const NORD_TRACKING_HOSTS = new Set([
  'go.nordvpn.net',
  'go.nordpass.io',
  'go.coveron.net',
]);

const SEO_TOOLS = [
  {
    key: 'bitdefender',
    envKey: 'VITE_BITDEFENDER_URL',
    name: 'Bitdefender',
    category: 'ClickFix & Script Protection',
    actionLabel: 'Scan & Remove Infostealer Payloads',
    description:
      'Real-time ClickFix, script-shield & behavioral infostealer protection.',
  },
  {
    key: 'nordpass',
    envKey: 'VITE_NORDPASS_URL',
    name: 'NordPass',
    category: 'Credential & Breach Scanner',
    actionLabel: 'Rotate Compromised Passwords & Isolate Vault',
    description:
      'Infostealers like Vidar and ClickFix Rust payloads extract browser-saved credentials; move logins out of browser stores and monitor breach exposure.',
  },
  {
    key: 'nordvpn',
    envKey: 'VITE_NORDVPN_URL',
    name: 'NordVPN',
    category: 'Phishing & Download Shield',
    actionLabel: 'Block Phishing Domains & Scan Downloads',
    description:
      'Threat Protection Pro blocks newly registered scam domains and scans downloaded binaries before execution, even without an active VPN tunnel.',
  },
  {
    key: 'coveron',
    envKey: 'VITE_COVERON_URL',
    name: 'Coveron',
    badgeTag: '(US)',
    category: 'Identity & Malware Breach Monitoring',
    actionLabel: 'Monitor Stolen Identity & Malware Breaches',
    description:
      'Built by Nord Security for US residents: tracks infostealer-leaked credentials and cards on the dark web with malware breach alerts, credit monitoring, and identity/fraud recovery.',
  },
];

export function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function escapeXml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export function getSafeHttpsUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:') {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Validates strict https:// URLs from process.env and sets `aff_sub=psw_seo`
 * on Nord/Coveron tracking hosts while preserving existing query parameters.
 */
export function buildSeoAffiliateUrl(rawUrl) {
  const safe = getSafeHttpsUrl(rawUrl);
  if (!safe) return null;

  const parsed = new URL(safe);
  if (NORD_TRACKING_HOSTS.has(parsed.hostname.toLowerCase())) {
    parsed.searchParams.set('aff_sub', 'psw_seo');
  }
  return parsed.toString();
}

export function getConfiguredSeoTools(env = process.env) {
  const configured = [];
  for (const tool of SEO_TOOLS) {
    const url = buildSeoAffiliateUrl(env?.[tool.envKey]);
    if (!url) continue;
    configured.push({ ...tool, url });
  }
  return configured;
}

function normalizeForClassification(raw) {
  return String(raw ?? '')
    .trim()
    .toLowerCase()
    .replace(/\[\.\]|\(\.\)/g, '.');
}

export function classifySeoIndicatorType(rawIndicator) {
  const norm = normalizeForClassification(rawIndicator);
  const compactHex = norm.replace(/\s+/g, '');
  if (/^[a-f0-9]{64}$/i.test(compactHex)) return 'sha256';
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(norm)) return 'ipv4';
  if (/^(?:com|org|net|io)\.[a-z0-9._-]+$/i.test(norm)) return 'android_package';
  if (/\.(?:exe|msi|zip|rar|7z|iso|bat|cmd|ps1|dll|apk|txt|lnk)$/i.test(norm)) {
    return 'filename';
  }
  if (/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(norm)) return 'domain';
  return 'other';
}

function truncateDescription(text, maxLen = 158) {
  const clean = String(text ?? '').replace(/\s+/g, ' ').trim();
  if (clean.length <= maxLen) return clean;
  const sliced = clean.slice(0, maxLen - 1);
  const lastSpace = sliced.lastIndexOf(' ');
  return `${lastSpace > 80 ? sliced.slice(0, lastSpace) : sliced}…`;
}

export function selectRelatedThreats(target, allThreats, limit = 4) {
  const targetFamilyTokens = new Set(
    String(target.malwareFamily ?? '')
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter((t) => t.length >= 3),
  );

  return allThreats
    .filter((entry) => entry.id !== target.id)
    .map((entry) => {
      let score = 0;
      if (entry.lureType === target.lureType) score += 3;
      if (entry.vendorName === target.vendorName) score += 2;
      const tokens = String(entry.malwareFamily ?? '')
        .toLowerCase()
        .split(/[^a-z0-9]+/);
      for (const tok of tokens) {
        if (targetFamilyTokens.has(tok)) score += 1;
      }
      return { entry, score };
    })
    .sort((a, b) => {
      if (b.score !== a.score) return b.score - a.score;
      return String(b.entry.advisoryDate).localeCompare(String(a.entry.advisoryDate));
    })
    .slice(0, limit)
    .map((item) => item.entry);
}

function renderHeader(activeNav) {
  return `<header class="site-header">
  <div class="container header-inner">
    <a href="/" class="brand-link">
      <span class="brand-icon" aria-hidden="true">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/></svg>
      </span>
      <span class="brand-name mono">PortScamWatch</span>
      <span class="brand-domain mono">portscamwatch.com</span>
    </a>
    <nav aria-label="Primary navigation" class="nav-links mono">
      <a href="/" class="nav-pill">Lookup</a>
      <a href="/#triage" class="nav-pill">Exposure Triage</a>
      <a href="/threats/" class="nav-pill${activeNav === 'threats' ? ' nav-pill--active' : ''}">Threat Guides</a>
      <a href="/#exports" class="nav-pill">Open Intel</a>
      <a href="/#methodology" class="nav-pill">Methodology</a>
    </nav>
  </div>
</header>`;
}

function renderFooter(siteDomain, disclaimers) {
  return `<footer class="site-footer">
  <div class="container">
    <div class="footer-top">
      <span class="mono">${escapeHtml(siteDomain)}</span>
      <div class="footer-links mono">
        <a href="/">Interactive Lookup</a>
        <a href="/threats/">All Threat Guides</a>
        <a href="/#exports">Open IOC Exports</a>
        <a href="/#methodology">Methodology</a>
        <a href="/data/threats.json">threats.json</a>
      </div>
    </div>
    <p>${escapeHtml(disclaimers.asIsDisclaimer)}</p>
    <p>${escapeHtml(disclaimers.nonAffiliationNotice)}</p>
  </div>
</footer>`;
}

function renderProtectionStackSection(tools) {
  if (!tools || tools.length === 0) return '';

  const gridModifier =
    tools.length >= 4
      ? ' tool-grid--4'
      : tools.length === 3
        ? ' tool-grid--3'
        : tools.length === 2
          ? ' tool-grid--2'
          : '';

  const cardsHtml = tools
    .map((tool) => {
      const safeHref = getSafeHttpsUrl(tool.url);
      if (!safeHref) return '';
      return `<article class="tool-card">
      <div>
        <p class="tool-cat mono">${escapeHtml(tool.category)}</p>
        <h3 class="tool-name">${escapeHtml(tool.name)}${
          tool.badgeTag ? `<span class="tool-tag mono">${escapeHtml(tool.badgeTag)}</span>` : ''
        }</h3>
        <p class="tool-desc">${escapeHtml(tool.description)}</p>
      </div>
      <a href="${escapeHtml(safeHref)}" target="_blank" rel="noopener noreferrer sponsored" data-tool-key="${escapeHtml(tool.key)}" class="btn btn-secondary mono">${escapeHtml(tool.actionLabel)} ↗</a>
    </article>`;
    })
    .filter(Boolean)
    .join('\n    ');

  if (!cardsHtml) return '';

  return `<section class="card" aria-label="Recommended Protection Stack" data-testid="defense-tools-seo">
  <h2>Recommended Protection &amp; Remediation Stack</h2>
  <div class="tool-grid${gridModifier}">
    ${cardsHtml}
  </div>
  <p class="disclosure-note">Disclosure: Independent affiliate links. We may earn a commission at no extra cost; affiliate links never influence threat verdicts.</p>
</section>`;
}

function renderHead({
  title,
  description,
  canonicalUrl,
  ogType,
  siteDomain,
}) {
  return `<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="theme-color" content="#0b0f17" />
  <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
  <link rel="icon" type="image/png" sizes="32x32" href="/favicon-32x32.png" />
  <link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png" />
  <title>${escapeHtml(title)}</title>
  <meta name="description" content="${escapeHtml(description)}" />
  <link rel="canonical" href="${escapeHtml(canonicalUrl)}" />
  <meta property="og:type" content="${escapeHtml(ogType)}" />
  <meta property="og:site_name" content="PortScamWatch" />
  <meta property="og:url" content="${escapeHtml(canonicalUrl)}" />
  <meta property="og:title" content="${escapeHtml(title)}" />
  <meta property="og:description" content="${escapeHtml(description)}" />
  <meta property="og:image" content="https://${escapeHtml(siteDomain)}/og-image.png" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:url" content="${escapeHtml(canonicalUrl)}" />
  <meta name="twitter:title" content="${escapeHtml(title)}" />
  <meta name="twitter:description" content="${escapeHtml(description)}" />
  <meta name="twitter:image" content="https://${escapeHtml(siteDomain)}/og-image.png" />
  <link rel="stylesheet" href="/threat-page.css" />
</head>`;
}

export function renderThreatPageHtml({
  threat,
  slug,
  slugMap,
  allThreats,
  siteDomain,
  tools,
  disclaimers,
}) {
  const { searchLabel, normalized } = resolvePrimaryIndicatorLabels(threat);
  const title = `${searchLabel} Malware Removal & IOC Guide | PortScamWatch`;
  const description = truncateDescription(
    `${threat.vendorName} (${threat.advisoryDate}): ${threat.summary}`,
  );
  const canonicalUrl = `https://${siteDomain}/threat/${slug}/`;
  const severityUpper = String(threat.severity || 'HIGH').toUpperCase();
  const severityClass = severityUpper === 'CRITICAL' ? 'badge-critical' : 'badge-high';
  const safeAdvisoryUrl = getSafeHttpsUrl(threat.advisoryUrl);
  const lookupHref = `/?q=${encodeURIComponent(normalized)}`;

  const indicatorRows = (threat.displayIndicators || [])
    .map((rawDisplay) => {
      const indType = classifySeoIndicatorType(rawDisplay);
      const qParam = encodeURIComponent(normalizeForClassification(rawDisplay));
      return `<tr>
        <td><span class="badge badge-neutral mono">${escapeHtml(indType)}</span></td>
        <td class="ioc-value mono">${escapeHtml(rawDisplay)}</td>
        <td><a href="/?q=${escapeHtml(qParam)}" class="mono">Verify in lookup →</a></td>
      </tr>`;
    })
    .join('\n      ');

  const targetedItems = (threat.targetedData || [])
    .map((item) => `<li>${escapeHtml(item)}</li>`)
    .join('\n        ');

  const hostArtifactItems = (threat.hostArtifacts || [])
    .map((art) => `<li><code>${escapeHtml(art)}</code></li>`)
    .join('\n        ');

  const related = selectRelatedThreats(threat, allThreats, 4);
  const relatedHtml = related
    .map((rel) => {
      const relSlug = slugMap.get(rel.id);
      const relLabels = resolvePrimaryIndicatorLabels(rel);
      return `<article class="related-card">
      <div>
        <div class="related-meta mono">${escapeHtml(rel.vendorName)} · ${escapeHtml(rel.advisoryDate)} · ${escapeHtml(rel.lureType)}</div>
        <h3 class="related-title">${escapeHtml(relLabels.searchLabel)} — ${escapeHtml(rel.title)}</h3>
      </div>
      <a href="/threat/${escapeHtml(relSlug)}/" class="related-link mono">Read Removal &amp; IOC Guide →</a>
    </article>`;
    })
    .join('\n    ');

  const primaryArtifactExample = threat.hostArtifacts?.[0] || searchLabel;

  return `<!doctype html>
<html lang="en">
${renderHead({
  title,
  description,
  canonicalUrl,
  ogType: 'article',
  siteDomain,
})}
<body>
${renderHeader('threats')}
<main class="page-main">
  <div class="container">
    <nav aria-label="Breadcrumb" class="breadcrumb mono">
      <a href="/">Home</a>
      <span aria-hidden="true">/</span>
      <a href="/threats/">Threat Guides</a>
      <span aria-hidden="true">/</span>
      <span>${escapeHtml(searchLabel)}</span>
    </nav>

    <section class="card verdict-card" aria-label="Confirmed Threat Verdict">
      <div class="badge-row mono">
        <span class="badge ${severityClass}">Confirmed Malicious Campaign · ${escapeHtml(severityUpper)}</span>
        <span class="badge badge-cyan">${escapeHtml(threat.lureType)}</span>
        <span class="badge badge-neutral">${escapeHtml(threat.malwareFamily)}</span>
      </div>
      <h1>${escapeHtml(searchLabel)} — Malware Removal &amp; IOC Guide</h1>
      <p class="subtitle">${escapeHtml(threat.title)}</p>
      <p class="summary-copy">${escapeHtml(threat.summary)}</p>

      <div class="cta-row">
        <a href="${escapeHtml(lookupHref)}" class="btn btn-primary mono">Inspect Indicator in Live Lookup →</a>
        <a href="/#triage" class="btn btn-secondary mono">Run 60-Second Exposure Triage →</a>
      </div>

      <div class="vendor-bar mono">
        <span>Cited Source: <strong>${escapeHtml(threat.vendorName)}</strong> · Published ${escapeHtml(threat.advisoryDate)}</span>
        ${
          safeAdvisoryUrl
            ? `<a href="${escapeHtml(safeAdvisoryUrl)}" target="_blank" rel="noopener noreferrer">Read Original ${escapeHtml(threat.vendorName)} Advisory ↗</a>`
            : ''
        }
      </div>
    </section>

    <div class="two-col">
      <section class="subcard" aria-label="Targeted Data and Accounts">
        <h2>What This Campaign Targets</h2>
        <ul class="detail-list">
          ${targetedItems}
        </ul>
      </section>

      <section class="subcard" aria-label="Documented Host Artifacts">
        <h2>Observed Host Artifacts &amp; Behaviors</h2>
        <ul class="detail-list">
          ${hostArtifactItems}
        </ul>
      </section>
    </div>

    <section class="card" aria-label="Defanged Indicators of Compromise">
      <h2>Verified Defanged Indicators of Compromise (${(threat.displayIndicators || []).length})</h2>
      <div class="table-wrap">
        <table class="ioc-table">
          <thead>
            <tr>
              <th>Type</th>
              <th>Defanged Indicator</th>
              <th>Interactive Check</th>
            </tr>
          </thead>
          <tbody>
            ${indicatorRows}
          </tbody>
        </table>
      </div>
    </section>

    <section class="card" aria-label="Containment and Removal Checklist">
      <h2>4-Step Containment &amp; Removal Checklist</h2>
      <ol class="steps-list">
        <li class="step-item">
          <span class="step-num mono">1</span>
          <div>
            <p class="step-title">Disconnect the Affected Device from the Network Immediately</p>
            <p class="step-desc">Disable Wi-Fi and unplug Ethernet cables to stop active C2 exfiltration, browser session theft, and follow-on payload downloads.</p>
          </div>
        </li>
        <li class="step-item">
          <span class="step-num mono">2</span>
          <div>
            <p class="step-title">Rotate Passwords &amp; Revoke Active Sessions from a Separate Clean Device</p>
            <p class="step-desc">Do not log into accounts from the suspected machine. Use a clean phone or secondary computer to change passwords and click &ldquo;Sign out everywhere&rdquo; / revoke active sessions on Google/Gmail, Steam, Discord, Rockstar, crypto wallets, and developer API keys.</p>
          </div>
        </li>
        <li class="step-item">
          <span class="step-num mono">3</span>
          <div>
            <p class="step-title">Run an Offline or Full Endpoint Malware Scan</p>
            <p class="step-desc">Run Microsoft Defender Offline (or an updated dedicated anti-malware scan) and review Windows Security exclusion rules in case a ClickFix script added a folder exclusion.</p>
          </div>
        </li>
        <li class="step-item">
          <span class="step-num mono">4</span>
          <div>
            <p class="step-title">Inspect Documented Host Artifacts Read-Only &amp; Export DNS Blocks</p>
            <p class="step-desc">Check documented indicators such as <code class="mono">${escapeHtml(primaryArtifactExample)}</code> without executing unknown files, or download the <a href="/#exports">Pi-hole / hosts blocklist</a> to sinkhole confirmed C2 domains on your network.</p>
          </div>
        </li>
      </ol>
    </section>

    ${renderProtectionStackSection(tools)}

    <section class="card" aria-label="Related Verified Threat Guides">
      <h2>Related Verified Threat Guides</h2>
      <div class="related-grid">
        ${relatedHtml}
      </div>
      <div class="cta-row">
        <a href="/threats/" class="btn btn-secondary mono">Browse All Verified Threat Guides (${allThreats.length}) →</a>
      </div>
    </section>
  </div>
</main>
${renderFooter(siteDomain, disclaimers)}
</body>
</html>
`;
}

export function renderThreatsIndexHtml({
  threats,
  slugMap,
  siteDomain,
  tools,
  disclaimers,
}) {
  const sorted = [...threats].sort((a, b) =>
    String(b.advisoryDate).localeCompare(String(a.advisoryDate)),
  );
  const title = 'Verified GTA 6 Malware & ClickFix Threat Guides | PortScamWatch';
  const description = `Static IOC removal guides across ${threats.length} vendor-verified GTA 6 fake-port, ClickFix, infostealer, and wallet drainer advisories.`;
  const canonicalUrl = `https://${siteDomain}/threats/`;

  const cardsHtml = sorted
    .map((threat) => {
      const slug = slugMap.get(threat.id);
      const { searchLabel, normalized } = resolvePrimaryIndicatorLabels(threat);
      const severityUpper = String(threat.severity || 'HIGH').toUpperCase();
      const severityClass = severityUpper === 'CRITICAL' ? 'badge-critical' : 'badge-high';
      const previewChips = (threat.displayIndicators || [])
        .slice(0, 4)
        .map((ind) => `<code class="ioc-chip mono">${escapeHtml(ind)}</code>`)
        .join('');
      const safeAdvisoryUrl = getSafeHttpsUrl(threat.advisoryUrl);

      return `<article class="hub-card">
      <div class="hub-card-head">
        <div class="badge-row mono">
          <span class="badge ${severityClass}">${escapeHtml(severityUpper)}</span>
          <span class="badge badge-cyan">${escapeHtml(threat.lureType)}</span>
          <span class="badge badge-neutral">${escapeHtml(threat.vendorName)} · ${escapeHtml(threat.advisoryDate)}</span>
        </div>
      </div>
      <h2><a href="/threat/${escapeHtml(slug)}/">${escapeHtml(searchLabel)} — ${escapeHtml(threat.title)}</a></h2>
      <p class="summary-copy">${escapeHtml(threat.summary)}</p>
      <div class="chip-list">${previewChips}</div>
      <div class="cta-row">
        <a href="/threat/${escapeHtml(slug)}/" class="btn btn-primary mono">Open IOC &amp; Removal Guide →</a>
        <a href="/?q=${escapeHtml(encodeURIComponent(normalized))}" class="btn btn-secondary mono">Inspect in Live Verifier</a>
        ${
          safeAdvisoryUrl
            ? `<a href="${escapeHtml(safeAdvisoryUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-secondary mono">${escapeHtml(threat.vendorName)} Source ↗</a>`
            : ''
        }
      </div>
    </article>`;
    })
    .join('\n    ');

  return `<!doctype html>
<html lang="en">
${renderHead({
  title,
  description,
  canonicalUrl,
  ogType: 'website',
  siteDomain,
})}
<body>
${renderHeader('threats')}
<main class="page-main">
  <div class="container">
    <nav aria-label="Breadcrumb" class="breadcrumb mono">
      <a href="/">Home</a>
      <span aria-hidden="true">/</span>
      <span>Threat Guides</span>
    </nav>

    <section class="card" aria-label="Static Threat Guides Overview">
      <div class="badge-row mono">
        <span class="badge badge-cyan">Vendor-Verified IOC Directory</span>
        <span class="badge badge-neutral">${threats.length} Published Advisories</span>
      </div>
      <h1>Verified GTA 6 Fake-Port &amp; ClickFix Threat Guides</h1>
      <p class="summary-copy">Static malware removal and defanged IOC reference pages generated directly from published cybersecurity vendor advisories. Official GTA 6 releases exist solely on PlayStation 5 and Xbox Series X|S via rockstargames.com.</p>
      <div class="cta-row">
        <a href="/" class="btn btn-primary mono">Search URL, File or SHA-256 →</a>
        <a href="/#triage" class="btn btn-secondary mono">60-Second Exposure Triage →</a>
      </div>
    </section>

    <section class="hub-list" aria-label="All Tracked Advisories">
      ${cardsHtml}
    </section>

    ${renderProtectionStackSection(tools)}
  </div>
</main>
${renderFooter(siteDomain, disclaimers)}
</body>
</html>
`;
}

export function buildSitemapXml({ threats, slugMap, meta, siteDomain }) {
  const dates = threats.map((t) => String(t.advisoryDate || '')).filter(Boolean).sort();
  const latestDate =
    dates[dates.length - 1] ||
    String(meta?.lastVerifiedUtc || '').slice(0, 10) ||
    new Date().toISOString().slice(0, 10);

  const urls = [
    { loc: `https://${siteDomain}/`, lastmod: latestDate, changefreq: 'daily', priority: '1.0' },
    {
      loc: `https://${siteDomain}/threats/`,
      lastmod: latestDate,
      changefreq: 'daily',
      priority: '0.9',
    },
    ...threats.map((threat) => ({
      loc: `https://${siteDomain}/threat/${slugMap.get(threat.id)}/`,
      lastmod: threat.advisoryDate || latestDate,
      changefreq: 'weekly',
      priority: '0.8',
    })),
  ];

  const entries = urls
    .map(
      (u) => `  <url>
    <loc>${escapeXml(u.loc)}</loc>
    <lastmod>${escapeXml(u.lastmod)}</lastmod>
    <changefreq>${escapeXml(u.changefreq)}</changefreq>
    <priority>${escapeXml(u.priority)}</priority>
  </url>`,
    )
    .join('\n');

  return `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${entries}
</urlset>
`;
}

export function generateSeoPages({
  outDir = path.join(ROOT_DIR, 'dist'),
  env = process.env,
  rootDir = ROOT_DIR,
} = {}) {
  const threatsData = JSON.parse(
    fs.readFileSync(path.join(rootDir, 'public/data/threats.json'), 'utf-8'),
  );
  const disclaimers = JSON.parse(
    fs.readFileSync(path.join(rootDir, 'public/data/disclaimers.json'), 'utf-8'),
  );

  const siteDomain = threatsData.meta?.siteDomain || 'portscamwatch.com';
  const threats = Array.isArray(threatsData.threats) ? threatsData.threats : [];
  const slugMap = buildThreatSlugMap(threats);
  const tools = getConfiguredSeoTools(env);

  fs.mkdirSync(outDir, { recursive: true });

  // Ensure external CSS exists inside custom outDirs used in isolated tests.
  const srcCss = path.join(rootDir, 'public/threat-page.css');
  const destCss = path.join(outDir, 'threat-page.css');
  if (fs.existsSync(srcCss) && !fs.existsSync(destCss)) {
    fs.copyFileSync(srcCss, destCss);
  }

  // Clean previous generated /threat/* folders before writing current snapshot.
  const threatRoot = path.join(outDir, 'threat');
  fs.rmSync(threatRoot, { recursive: true, force: true });
  fs.mkdirSync(threatRoot, { recursive: true });

  for (const threat of threats) {
    const slug = slugMap.get(threat.id);
    const pageDir = path.join(threatRoot, slug);
    fs.mkdirSync(pageDir, { recursive: true });
    const html = renderThreatPageHtml({
      threat,
      slug,
      slugMap,
      allThreats: threats,
      siteDomain,
      tools,
      disclaimers,
    });
    fs.writeFileSync(path.join(pageDir, 'index.html'), html, 'utf-8');
  }

  const indexDir = path.join(outDir, 'threats');
  fs.mkdirSync(indexDir, { recursive: true });
  const indexHtml = renderThreatsIndexHtml({
    threats,
    slugMap,
    siteDomain,
    tools,
    disclaimers,
  });
  fs.writeFileSync(path.join(indexDir, 'index.html'), indexHtml, 'utf-8');

  const sitemapXml = buildSitemapXml({
    threats,
    slugMap,
    meta: threatsData.meta,
    siteDomain,
  });
  fs.writeFileSync(path.join(outDir, 'sitemap.xml'), sitemapXml, 'utf-8');

  return {
    outDir,
    threatCount: threats.length,
    slugs: threats.map((t) => slugMap.get(t.id)),
    toolCount: tools.length,
  };
}

function parseOutDirArg(argv) {
  const eqFlag = argv.find((arg) => arg.startsWith('--outDir='));
  if (eqFlag) return eqFlag.slice('--outDir='.length);
  const idx = argv.indexOf('--outDir');
  if (idx !== -1 && argv[idx + 1]) return argv[idx + 1];
  return null;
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
  const customOut = parseOutDirArg(process.argv.slice(2));
  const outDir = customOut ? path.resolve(ROOT_DIR, customOut) : path.join(ROOT_DIR, 'dist');
  const summary = generateSeoPages({ outDir, env: process.env, rootDir: ROOT_DIR });
  console.log(
    `[seo] Generated ${summary.threatCount} static /threat/<slug>/ pages, /threats/ index, and sitemap.xml in ${path.relative(ROOT_DIR, summary.outDir) || 'dist'} (${summary.toolCount} affiliate tool(s) active).`,
  );
}
