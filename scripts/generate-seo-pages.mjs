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

export const STATIC_GUIDES = [
  {
    slug: 'gta-6-147gb-repack-torrent-malware',
    badge: 'Repack & Torrent Alert',
    shortTitle:
      '147 GB GTA 6 PC Port Torrent & Fake Repack Clones: How to Check Setup.exe & Launcher Malware',
    title:
      '147 GB GTA 6 PC Port Torrent & Fake Repack Clones: How to Check Setup.exe & Launcher Malware | PortScamWatch',
    description:
      'Why Take-Two Dec 1 DMCA removals fueled fake .co/.cc/.to/.net repack clones pushing trojanized setup.exe and Americas Launcher infostealers in 147.4 GB torrents—and how to verify locally.',
    hubSummary:
      'Post-Dec 1 DMCA repack mirror clones (.co, .cc, .to, .net), trojanized setup.exe & Americas Launcher traps, Defender exclusion red flags, and non-destructive SHA-256 verification.',
    primaryLookupQuery: 'rockstargames.exe',
    primaryLookupLabel: 'Check Repack / ISO IOCs in Lookup →',
    relatedThreatIds: [
      'huntress-gta6-zero-padded-iso-dcrat-ach-wiper-2026-09-09',
      'eset-gta-vi-malware-and-pre-order-scam-campaign-2026-11-13',
      'bitdefender-hotforsecurity-gta-vi-clickfix-nkrnl-2026-11-26',
      'malwarebytes-gta6-vidar-infostealer',
    ],
    faqs: [
      {
        q: 'Is the 147 GB GTA 6 PC port torrent safe?',
        a: 'No. No official PC version of Grand Theft Auto VI exists—official releases are PlayStation 5 and Xbox Series X|S only. Following Take-Two’s December 1, 2026 GitHub DMCA sweep (~7,900 repositories removed) and the Leonida Legacy shutdown, fake repack clone domains (.co, .cc, .to, .net) and public torrent trackers have been flooded with padded multi-GB archives bundling trojanized setup.exe installers, infostealers, RATs, and wiper malware.',
      },
      {
        q: 'Why did Windows Defender flag GTA 6 setup.exe?',
        a: 'Unofficial setup.exe installers and fake "Americas Launcher" wrappers trigger Windows Defender because they unpack obfuscated loaders, execute PowerShell/batch stages, sideload DLLs, or attempt browser cookie and wallet theft. Any readme instructing you to disable Windows Defender or add folder exclusions is a signature infostealer red flag documented by Bitdefender and other security researchers.',
      },
      {
        q: 'How can I inspect a 147.4 GB GTA 6 repack locally without uploading it to VirusTotal?',
        a: 'Never double-click setup.exe or extracted scripts. Hash individual extracted executables or DLLs natively with PowerShell Get-FileHash (or use PortScamWatch’s local browser hasher up to 256 MB with zero bytes uploaded), verify mirror domains in PortScamWatch Lookup, and run our 60-second Exposure Triage wizard if an installer was already launched.',
      },
    ],
  },
  {
    slug: 'fake-gta-6-pc-port-mirrors-leonida-belobug-victory',
    badge: 'Mirror & Repo Safety',
    shortTitle: 'Fake GTA 6 PC Port Mirrors After GitHub Takedowns (Leonida, Belobug, VIctory)',
    title:
      'Fake GTA 6 PC Port Mirrors After GitHub Takedowns (Leonida, Belobug, VIctory) | PortScamWatch',
    description:
      'Why GitHub DMCA/ToS takedowns (Leonida, Belobug) trigger impersonator repos and ClickFix lures, and how to verify against vendor-confirmed malware campaigns.',
    hubSummary:
      'How post-takedown copycat repos, fake "translation layers", Win+R ClickFix prompts, and Defender exclusion tricks hijack search traffic.',
    primaryLookupQuery: 'nkrnl.cfd',
    primaryLookupLabel: 'Check nkrnl[.]cfd in Lookup →',
    relatedThreatIds: [
      'bitdefender-hotforsecurity-gta-vi-clickfix-nkrnl-2026-11-26',
      'eset-gta-vi-malware-and-pre-order-scam-campaign-2026-11-13',
      'huntress-gta6-zero-padded-iso-dcrat-ach-wiper-2026-09-09',
      'nordvpn-gta6-darkweb-scam-kit',
    ],
    faqs: [
      {
        q: 'Why do fake GTA 6 PC port repositories surge after GitHub DMCA or ToS takedowns?',
        a: 'When high-profile reverse-engineering or port projects (such as the Leonida 3,000+ fork repository takedown or Belobug removal) vanish from search results, malicious actors spin up lookalike repositories claiming to be mirrors, "community translation layers," or "GTA 6 Recomp" releases to intercept users searching for the deleted names.',
      },
      {
        q: 'Do community progress trackers like PortWatch provide safe GTA 6 PC port downloads?',
        a: 'No. Community trackers like PortWatch only document build, research, or compatibility status—they are not official download hubs and do not make random third-party reuploads or mirror links safe. Official Grand Theft Auto VI releases exist solely on PlayStation 5 and Xbox Series X|S via rockstargames.com.',
      },
      {
        q: 'What are the clearest signs a GitHub mirror is an impersonator malware trap?',
        a: 'Red flags include brand-new maintainer accounts, disabled Issues tabs to suppress warnings, README instructions telling you to press Win+R or run administrator PowerShell "dependency fixes," requests to add Windows Security exclusions, or links to external ZIP/EXE installers.',
      },
    ],
  },
  {
    slug: 'how-to-check-large-gta-6-iso-without-virustotal',
    badge: 'Local Verification',
    shortTitle: 'How to Check a 100GB–200GB GTA 6 ISO or Exe Locally (VirusTotal 650MB Limit)',
    title:
      'How to Check a 100GB–200GB GTA 6 ISO or Exe Locally (VirusTotal 650MB Limit) | PortScamWatch',
    description:
      'Why fake GTA 6 ISOs are zero-padded past 100 GB to bypass VirusTotal 650 MB uploads, and how to compute SHA-256 locally with Get-FileHash or shasum.',
    hubSummary:
      'Bypass VirusTotal’s 650 MB file cap safely by hashing padded multi-GB archives locally via PowerShell or shasum without executing payloads.',
    primaryLookupQuery: 'rockstargames.exe',
    primaryLookupLabel: 'Check rockstargames.exe IOC →',
    relatedThreatIds: [
      'huntress-gta6-zero-padded-iso-dcrat-ach-wiper-2026-09-09',
      'eset-gta6-early-access-leaks',
      'bitdefender-gta6-clickfix-rust-stealer',
      'cynet-gta6-warden-stealer',
    ],
    faqs: [
      {
        q: 'Why would a supposed GTA 6 ISO or archive be 100 GB to 200 GB?',
        a: 'Huntress and ESET both documented attackers inflating small malware droppers with gigabytes of null/zero padding. Oversized 100+ GB ISOs exceed VirusTotal’s 650 MB upload cap and look convincingly large while hiding lightweight infostealers, RATs, or destructive wipers inside.',
      },
      {
        q: 'How can I verify a 100+ GB ISO file without uploading it or crashing my browser?',
        a: 'Compute its SHA-256 checksum natively in your terminal with Get-FileHash (Windows PowerShell) or shasum / sha256sum (macOS/Linux), then paste only the 64-character digest into PortScamWatch Lookup. For files under 256 MB, PortScamWatch also computes SHA-256 strictly in-browser with zero bytes uploaded.',
      },
      {
        q: 'If my local SHA-256 hash is not found in VirusTotal or PortScamWatch, is the file safe?',
        a: 'No. Zero matches never certify an unofficial GTA 6 PC installer or ISO as legitimate. Attackers re-pack and re-pad binaries frequently so hashes mutate across campaigns, and no official PC or mobile version of GTA 6 has been released.',
      },
    ],
  },
  {
    slug: 'gta-6-powershell-clickfix-recovery',
    badge: 'Incident Recovery',
    shortTitle: 'Ran a GTA 6 PowerShell Command or Fake Installer? 4-Step Recovery Guide',
    title:
      'Ran a GTA 6 PowerShell Command or Fake Installer? 4-Step Recovery Guide | PortScamWatch',
    description:
      'Immediate 4-step offline recovery checklist if you pasted a GTA 6 ClickFix Win+R PowerShell lure or launched GTA6Cloud.exe, gta6_installer.exe, or rockstargames.exe.',
    hubSummary:
      'Why changing passwords on the infected PC fails (session-cookie theft) plus the 4-step offline recovery workflow and Windows paths to check.',
    primaryLookupQuery: 'GTA6Cloud.exe',
    primaryLookupLabel: 'Check GTA6Cloud.exe IOCs →',
    relatedThreatIds: [
      'bitdefender-gta6-clickfix-rust-stealer',
      'bitdefender-hotforsecurity-gta-vi-clickfix-nkrnl-2026-11-26',
      'malwarebytes-gta6-vidar-infostealer',
      'huntress-gta6-zero-padded-iso-dcrat-ach-wiper-2026-09-09',
    ],
    faqs: [
      {
        q: 'Why isn’t changing my password on the same computer enough after running a ClickFix command?',
        a: 'ClickFix PowerShell payloads, Vidar, and Rust infostealers copy live browser session cookies and tokens—allowing attackers to bypass passwords and 2FA—and can immediately capture any new password entered on the compromised machine.',
      },
      {
        q: 'Which Windows folders or files should I inspect read-only after running a fake installer?',
        a: 'Check vendor-documented indicators such as %LOCALAPPDATA%\\GTA6Cloud, %LOCALAPPDATA%\\Temp\\ls_trace.txt, %LOCALAPPDATA%\\Microsoft\\Windows\\Explorer\\IconCacheToDelete\\0a3f2c91, %TEMP%\\P3usMXh1h4.bat, C:\\Users\\Default\\Local Settings\\UserOOBEBroker.exe, and HKCU Run persistence entries.',
      },
      {
        q: 'Why should I inspect Windows Security exclusions after running a fake PowerShell fix?',
        a: 'Bitdefender documented GTA VI ClickFix pages instructing users to add Windows Security exclusions or running elevated PowerShell commands—leaving exclusions in place hides malware from subsequent scans.',
      },
    ],
  },
  {
    slug: 'scarlettport-cgbj-fake-downloads',
    badge: 'Port Repacks & GitHub Traps',
    shortTitle:
      'Fake ScarlettPort, CGBJ & GTA 6 PC Port Repacks: How to Spot Infostealers & GitHub ClickFix Traps',
    title:
      'Fake ScarlettPort, CGBJ & GTA 6 PC Port Repacks: How to Spot Infostealers & GitHub ClickFix Traps | PortScamWatch',
    description:
      'Why All-in-One ScarlettPort bundles, CGBJ torrent repacks, and fake GitHub translation-layer ClickFix commands (nkrnl[.]cfd) deliver infostealers even with 0/70 VirusTotal scans.',
    hubSummary:
      'Why bundled compatibility-layer torrents and fake GitHub port mirrors act as infostealer traps, why 0/70 AV results prove nothing, and how to verify locally.',
    primaryLookupQuery: 'nkrnl.cfd',
    primaryLookupLabel: 'Verify nkrnl[.]cfd Advisory →',
    relatedThreatIds: [
      'bitdefender-hotforsecurity-gta-vi-clickfix-nkrnl-2026-11-26',
      'bitdefender-gta6-clickfix-rust-stealer',
      'huntress-gta6-zero-padded-iso-dcrat-ach-wiper-2026-09-09',
      'eset-gta-vi-malware-and-pre-order-scam-campaign-2026-11-13',
    ],
    faqs: [
      {
        q: 'Why are "All-in-One" ScarlettPort bundles and CGBJ torrent uploads dangerous malware traps?',
        a: 'Real compatibility or translation layers never ship pre-bundled with proprietary Rockstar game files. Any torrent or file-host archive marketed as an "All-in-One" ScarlettPort pack or CGBJ GTA 6 repack is an unofficial redistribution channel heavily abused for trojanized loaders and zero-padded multi-GB ISOs hiding DCRat, Vidar, or wiper payloads.',
      },
      {
        q: 'How do fake GitHub "translation layer" repositories compromise PCs?',
        a: 'Threat actors stand up impersonated GitHub repositories claiming to offer an AI-assisted PC port or Windows translation layer. As Bitdefender documented on Nov 26, 2026, these pages trick visitors into pasting elevated PowerShell ClickFix commands (pulling payloads from nkrnl[.]cfd) and adding Windows Security folder exclusions.',
      },
      {
        q: 'If an unsigned .exe or .zip loader scores 0/70 on VirusTotal, does that mean it is safe?',
        a: 'No. Staged droppers delay payload retrieval until runtime, DLL sideloaders abuse signed Windows binaries, and zero-padded multi-GB archives or anti-VM checks routinely keep VirusTotal at 0/70 while infostealers run cleanly on residential hardware.',
      },
    ],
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

/**
 * Serializes Schema.org JSON-LD safely for HTML embedding by escaping `<`
 * so untrusted strings can never terminate `<script type="application/ld+json">`.
 */
export function serializeJsonLd(data) {
  return JSON.stringify(data, null, 2).replace(/</g, '\\u003c');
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
        <a href="/guides/fake-gta-6-pc-port-mirrors-leonida-belobug-victory/">Fake Mirror Guide</a>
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
  jsonLd,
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
${jsonLd ? `  <script type="application/ld+json">\n${serializeJsonLd(jsonLd)}\n  </script>` : ''}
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

  const techArticleJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'TechArticle',
    headline: `${searchLabel} — Malware Removal & IOC Guide`,
    alternativeHeadline: threat.title,
    description,
    datePublished: threat.advisoryDate,
    dateModified: threat.advisoryDate,
    mainEntityOfPage: {
      '@type': 'WebPage',
      '@id': canonicalUrl,
    },
    publisher: {
      '@type': 'Organization',
      name: 'PortScamWatch',
      url: `https://${siteDomain}/`,
    },
    about: threat.malwareFamily,
    ...(safeAdvisoryUrl ? { citation: safeAdvisoryUrl } : {}),
  };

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
  jsonLd: techArticleJsonLd,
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

function renderFaqSection(faqs) {
  const itemsHtml = faqs
    .map(
      (faq) => `<div class="faq-item">
        <h3 class="faq-q">${escapeHtml(faq.q)}</h3>
        <p class="faq-a">${escapeHtml(faq.a)}</p>
      </div>`,
    )
    .join('\n      ');

  return `<section class="card" aria-label="Frequently Asked Questions">
      <h2>Frequently Asked Questions</h2>
      <div class="faq-list">
        ${itemsHtml}
      </div>
    </section>`;
}

function renderGuideBody({ guide, threatById, slugMap }) {
  const linkToThreat = (id, fallbackLabel) => {
    const t = threatById.get(id);
    const slug = slugMap.get(id);
    if (!t || !slug) return '';
    return `<a href="/threat/${escapeHtml(slug)}/">${escapeHtml(fallbackLabel || t.title)}</a>`;
  };

  if (guide.slug === 'gta-6-147gb-repack-torrent-malware') {
    const huntressLink = linkToThreat(
      'huntress-gta6-zero-padded-iso-dcrat-ach-wiper-2026-09-09',
      'Huntress 100GB zero-padded ISO & ACH Wiper report',
    );
    const esetLink = linkToThreat(
      'eset-gta-vi-malware-and-pre-order-scam-campaign-2026-11-13',
      'ESET CyberLeek & pre-build scam advisory',
    );
    const bitdefenderLink = linkToThreat(
      'bitdefender-hotforsecurity-gta-vi-clickfix-nkrnl-2026-11-26',
      'Bitdefender nkrnl[.]cfd ClickFix advisory',
    );
    const vidarLink = linkToThreat(
      'malwarebytes-gta6-vidar-infostealer',
      'Malwarebytes gta6_installer.exe (Vidar) analysis',
    );

    return `<section class="card" aria-label="Post-Takedown Search Vacuum and Fake Repack Clones">
      <h2>1. Why Take-Two’s Dec 1 DMCA Sweep Triggered 147.4 GB Fake Repack Clones</h2>
      <p class="prose-copy">On December 1, 2026, Take-Two Interactive executed a sweeping GitHub DMCA takedown removing roughly 7,900 repositories alongside the Leonida Legacy shutdown. Whenever major reverse-engineering projects disappear from search results, users hunt for fallback downloads—and threat actors rush to fill that search vacuum.</p>
      <ul class="detail-list">
        <li><strong>Lookalike Repack Mirror TLDs:</strong> Clone pages copying well-known repacker layouts frequently rotate across deceptive TLDs such as <code>.co</code>, <code>.cc</code>, <code>.to</code>, and <code>.net</code> (for example typosquatted mirror clones rather than canonical project channels) to rank for &ldquo;147.4 GB GTA 6 repack&rdquo; queries.</li>
        <li><strong>Padded Multi-GB Archives:</strong> Just as documented in the ${huntressLink} and ${esetLink}, inflating an archive past 100–147 GB makes a torrent look like a genuine uncompressed console dump while preventing victims from uploading the full package to web scanners.</li>
        <li><strong>Console-Only Fact:</strong> No official PC version of Grand Theft Auto VI has been released on Steam, Epic Games, Rockstar Launcher, or any repack channel (official platforms are PS5 and Xbox Series X|S via <code>rockstargames.com</code>).</li>
      </ul>
    </section>

    <section class="card" aria-label="Trojanized Setup.exe and Americas Launcher Traps">
      <h2>2. How Trojanized <code>setup.exe</code> &amp; &ldquo;Americas Launcher&rdquo; Wrappers Operate</h2>
      <p class="prose-copy">Inside malicious repacks and fake &ldquo;Americas Launcher&rdquo; installers, tens of gigabytes of decoy data or trailer media sit alongside tiny native droppers engineered to harvest credentials cleanly in seconds—patterns documented across ${vidarLink} and ${bitdefenderLink}:</p>
      <ul class="detail-list">
        <li><strong>Infostealer Bundling Behind Decoy Installers:</strong> Modified <code>setup.exe</code> wrappers extract harmless placeholder assets to occupy disk space while silently spawning headless browsers or secondary droppers to dump saved logins, cookies, Discord/Steam tokens, and crypto wallets.</li>
        <li><strong>Defender Exclusion &amp; AV-Disable Readmes:</strong> Any included <code>README.txt</code>, <code>NFO</code>, or torrent comment instructing you to disable Microsoft Defender, whitelist the extraction directory, or paste an admin PowerShell &ldquo;fix&rdquo; (${bitdefenderLink}) is an immediate infostealer indicator—real software installers never require manual exclusion rules to extract data.</li>
        <li><strong>Dynamic Helper DLL Sideloading:</strong> Unsigned executables packaged next to copied helper DLLs can abuse legitimate Windows binaries or custom unpackers to evade naive signature checks.</li>
      </ul>
    </section>

    <section class="card" aria-label="Non-Destructive Verification Workflow">
      <h2>3. Non-Destructive Verification Before Running Any Extracted <code>.exe</code> or <code>.dll</code></h2>
      <p class="prose-copy">If a 147.4 GB torrent or archive is already on your drive, inspect its binaries strictly read-only without executing <code>setup.exe</code> or mounting executables:</p>
      <ol class="steps-list">
        <li class="step-item">
          <span class="step-num mono">1</span>
          <div>
            <p class="step-title">Hash Individual Extracted Binaries Locally (Do Not Upload 147 GB)</p>
            <p class="step-desc">Compute the SHA-256 digest of <code>setup.exe</code>, launcher EXEs, or bundled DLLs locally in PowerShell via <code>Get-FileHash -Algorithm SHA256 ".\setup.exe"</code> (or <code>shasum -a 256</code> on macOS/Linux). For single executables or scripts under 256 MB, drop them into <a href="/">PortScamWatch’s in-browser SHA-256 verifier</a> (computed via Web Crypto API—zero bytes leave your PC). See our <a href="/guides/how-to-check-large-gta-6-iso-without-virustotal/">Large ISO &amp; Exe Verification Guide</a> and <a href="/guides/scarlettport-cgbj-fake-downloads/">Fake Repack &amp; ClickFix Traps Guide</a> for more checks.</p>
          </div>
        </li>
        <li class="step-item">
          <span class="step-num mono">2</span>
          <div>
            <p class="step-title">Inspect the Source Mirror Domain &amp; Callback Hosts</p>
            <p class="step-desc">Paste the exact mirror domain (whether ending in <code>.co</code>, <code>.cc</code>, <code>.to</code>, <code>.net</code>, or another recent TLD) or extracted host strings into <a href="/">PortScamWatch Lookup</a> to check published vendor advisories, newly scanned lookalikes, and live RDAP registration age.</p>
          </div>
        </li>
        <li class="step-item">
          <span class="step-num mono">3</span>
          <div>
            <p class="step-title">Check Read-Only Strings &amp; File Extensions</p>
            <p class="step-desc">Enable <em>File name extensions</em> in Windows Explorer and watch for double-extension executables, unrequested <code>.bat</code> / <code>.vbs</code> / <code>.ps1</code> scripts, or bloated zero-filled dummy archives.</p>
          </div>
        </li>
      </ol>
    </section>

    <section class="card" aria-label="Containment and Remediation Steps">
      <h2>4. Immediate Containment &amp; Remediation If You Ran an Installer</h2>
      <p class="prose-copy">If you already launched <code>setup.exe</code>, ran a fake launcher, or added a Windows Defender exclusion, treat browser session cookies and saved credentials as exposed:</p>
      <ol class="steps-list">
        <li class="step-item">
          <span class="step-num mono">1</span>
          <div>
            <p class="step-title">Complete Our 60-Second Exposure Triage</p>
            <p class="step-desc">Use the <a href="/#triage">PortScamWatch Exposure Triage Wizard</a> to assess severity based on whether you ran an executable, pasted a PowerShell command, or added an AV exclusion.</p>
          </div>
        </li>
        <li class="step-item">
          <span class="step-num mono">2</span>
          <div>
            <p class="step-title">Disconnect &amp; Rotate Sessions From a Clean Device</p>
            <p class="step-desc">Take the Windows PC offline, follow every step in our <a href="/guides/gta-6-powershell-clickfix-recovery/">4-Step Offline Recovery Checklist</a>, and revoke Steam, Discord, Google, banking, and API tokens from an unaffected phone or secondary laptop.</p>
          </div>
        </li>
        <li class="step-item">
          <span class="step-num mono">3</span>
          <div>
            <p class="step-title">Run Full Infostealer Cleanup &amp; Breach Monitoring</p>
            <p class="step-desc">Remove any manual Defender exclusions immediately, run an offline/full malware removal scan, move logins out of browser stores, and monitor identity exposure using the recommended remediation tools below.</p>
          </div>
        </li>
      </ol>
      <div class="cta-row">
        <a href="/#triage" class="btn btn-primary mono">Open 60-Second Exposure Triage →</a>
        <a href="/guides/gta-6-powershell-clickfix-recovery/" class="btn btn-secondary mono">Read 4-Step Recovery Checklist →</a>
      </div>
    </section>`;
  }

  if (guide.slug === 'fake-gta-6-pc-port-mirrors-leonida-belobug-victory') {
    const bitdefenderLink = linkToThreat(
      'bitdefender-hotforsecurity-gta-vi-clickfix-nkrnl-2026-11-26',
      'Bitdefender nkrnl[.]cfd ClickFix Advisory',
    );
    const esetLink = linkToThreat(
      'eset-gta-vi-malware-and-pre-order-scam-campaign-2026-11-13',
      'ESET CyberLeek & Fake Pre-Build Campaign',
    );
    const huntressLink = linkToThreat(
      'huntress-gta6-zero-padded-iso-dcrat-ach-wiper-2026-09-09',
      'Huntress 100GB ISO / DCRAT & ACH Wiper Report',
    );
    const nordLink = linkToThreat(
      'nordvpn-gta6-darkweb-scam-kit',
      'NordVPN $200 Dark-Web Keygen Scam Kit',
    );

    return `<section class="card" aria-label="Why Takedowns Trigger Impersonator Waves">
      <h2>Why GitHub Takedowns Trigger Impersonator Waves</h2>
      <p class="prose-copy">High-profile reverse-engineering repositories and fan experiments frequently attract DMCA or Terms of Service removals—such as the Leonida 3,000+ fork takedown and Belobug’s removal. Immediately afterward, opportunistic threat actors register lookalike repositories and domains using search terms like &ldquo;Leonida&rdquo;, &ldquo;Belobug&rdquo;, &ldquo;VIctory&rdquo;, &ldquo;community translation layer&rdquo;, or &ldquo;GTA 6 Recomp&rdquo; to catch developers and gamers hunting for reuploads.</p>
      <p class="prose-copy"><strong>Important distinction:</strong> Legitimate community progress trackers such as PortWatch strictly document technical status or timeline news—they do not host downloadable PC game builds, and their reporting never makes random third-party forks, mirrors, or reuploaded ZIP archives safe. Official Grand Theft Auto VI launches remain exclusive to PlayStation 5 and Xbox Series X|S via <code>rockstargames.com</code>.</p>
    </section>

    <section class="card" aria-label="How to Spot Impersonator Repositories">
      <h2>How to Spot an Impersonator Repo Before Downloading</h2>
      <ul class="detail-list">
        <li><strong>Fresh account &amp; disabled Issues:</strong> Copycat repositories frequently disable the GitHub Issues tab or lock comments so affected users cannot warn others.</li>
        <li><strong>Win + R or Admin PowerShell &ldquo;dependency fixes&rdquo;:</strong> Real source repositories never ask you to open Windows Run (<code>Win + R</code>) or paste an administrator PowerShell command. Bitdefender documented fake GitHub GTA VI repos fetching ClickFix payloads from <code>nkrnl[.]cfd</code> via clipboard commands (${bitdefenderLink}).</li>
        <li><strong>Windows Security / Defender exclusions:</strong> Any README or installer telling you to exempt a folder in Microsoft Defender is disguising malware execution (${bitdefenderLink}).</li>
        <li><strong>Opaque ZIP/EXE releases claiming cracked builds or pre-builds:</strong> Security vendors have observed fake CyberLeek pre-builds (${esetLink}), $200 dark-web keygen bundles (${nordLink}), and 100+ GB zero-padded ISO wipers (${huntressLink}) spread through fake repository mirrors.</li>
      </ul>
    </section>`;
  }

  if (guide.slug === 'how-to-check-large-gta-6-iso-without-virustotal') {
    const huntressLink = linkToThreat(
      'huntress-gta6-zero-padded-iso-dcrat-ach-wiper-2026-09-09',
      'Huntress 100GB ISO / DCRAT & ACH Wiper Guide',
    );
    const esetLink = linkToThreat(
      'eset-gta6-early-access-leaks',
      'ESET 100+ GB Leak Decoy Advisory',
    );

    return `<section class="card" aria-label="Why Attackers Pad Fake GTA 6 ISOs">
      <h2>Why Attackers Zero-Pad Fake GTA 6 ISOs Past 100 GB</h2>
      <p class="prose-copy">Online multi-engine scanners enforce strict file upload caps (for example, VirusTotal’s 650 MB web limit). In documented campaigns analyzed by Huntress (${huntressLink}) and ESET (${esetLink}), threat actors pad small loaders with tens or hundreds of gigabytes of zero bytes inside massive fake ISOs or archives.</p>
      <p class="prose-copy">A padded archive avoids quick online uploads while appearing &ldquo;game-sized&rdquo; to victims. Inside Huntress’s documented 100+ GB ISO, <code>rockstargames.exe</code> drops <code>%TEMP%\\P3usMXh1h4.bat</code>, installs DCRAT as <code>UserOOBEBroker.exe</code>, displays a fake &ldquo;license not found&rdquo; prompt via <code>find.vbs</code>, and launches ACH wiper ransomware to overwrite files over 200 MB.</p>
      <p class="prose-copy">PortScamWatch’s local browser hasher enforces a <strong>256 MB RAM safety guard</strong> so multi-GB files never lock up or crash your browser tab—hash oversized files natively using the terminal commands below and inspect only the resulting digest.</p>
    </section>

    <section class="card" aria-label="Local SHA-256 Hashing and Read-Only Inspection">
      <h2>Local Verification Steps (Zero Uploads, Zero Execution)</h2>
      <p class="prose-copy"><strong>1. Compute SHA-256 on Windows (PowerShell):</strong></p>
      <pre class="code-block"><code>Get-FileHash -Algorithm SHA256 ".\path\to\suspicious-file.iso"</code></pre>
      <p class="prose-copy"><strong>2. Compute SHA-256 on macOS or Linux:</strong></p>
      <pre class="code-block"><code>shasum -a 256 "./path/to/suspicious-file.iso"
# or on Linux:
sha256sum "./path/to/suspicious-file.iso"</code></pre>
      <p class="prose-copy"><strong>3. Inspect contents read-only without running executables:</strong> Turn on <em>File name extensions</em> in Windows Explorer, never double-click <code>.exe</code>, <code>.bat</code>, <code>.vbs</code>, <code>.cmd</code>, or <code>.lnk</code> files inside an unknown ISO, and view small text scripts strictly in Notepad or PowerShell <code>Get-Content</code> (never execute). Paste the resulting 64-character SHA-256 digest or suspicious filenames into <a href="/">PortScamWatch Lookup</a>.</p>
    </section>`;
  }

  if (guide.slug === 'scarlettport-cgbj-fake-downloads') {
    const nkrnlLink = linkToThreat('bitdefender-hotforsecurity-gta-vi-clickfix-nkrnl-2026-11-26', 'Bitdefender Nov 26, 2026 ClickFix advisory (nkrnl[.]cfd)');
    const cloudLink = linkToThreat('bitdefender-gta6-clickfix-rust-stealer', 'Bitdefender GTA6Cloud.exe / DLL sideloading report');
    const huntressLink = linkToThreat('huntress-gta6-zero-padded-iso-dcrat-ach-wiper-2026-09-09', 'Huntress 100 GB zero-padded ISO & ACH Wiper analysis');
    const darktraceLink = linkToThreat('darktrace-gta6-installrex-vidar-telemetry', 'Darktrace InstallRex anti-analysis telemetry');

    return `<section class="card" aria-label="All-in-One Repack and Torrent Traps">
      <h2>1. Why &ldquo;All-in-One&rdquo; ScarlettPort Bundles &amp; CGBJ Torrents Are Malware Traps</h2>
      <p class="prose-copy">Legitimate console translation or compatibility tools never distribute copyrighted Rockstar game assets inside a single installer. Any third-party torrent, Discord share, or file-host archive advertised as an &ldquo;All-in-One&rdquo; ScarlettPort bundle or CGBJ GTA 6 PC port repack should be treated as hostile.</p>
      <ul class="bullet-list">
        <li><strong>No Bundled Game Files:</strong> Genuine compatibility layers are standalone tools; packaging game assets together with an executable setup wrapper is an automatic red flag for trojanized repacks.</li>
        <li><strong>Flooded Torrent Trackers:</strong> Threat actors hijack popular repack naming conventions and console leak hype to seed malicious <code>.exe</code>, <code>.bat</code>, and <code>.vbs</code> droppers, including zero-padded multi-GB decoys documented in the ${huntressLink}.</li>
      </ul>
    </section>

    <section class="card" aria-label="Fake GitHub ClickFix Repositories">
      <h2>2. Fake GitHub &ldquo;Translation Layer&rdquo; Repos Pushing PowerShell ClickFix</h2>
      <p class="prose-copy">As documented in the ${nkrnlLink}, attackers spin up fake GitHub repositories mimicking both a cracked GTA VI Windows build and an AI-assisted community PC port. Instead of compilable source code, the README or setup instructions coerce users into copying and pasting an administrator PowerShell command (ClickFix) that fetches and executes a likely infostealer payload from <code>nkrnl[.]cfd</code>—and even instructs victims to add a Windows Security exclusion so Defender stays blind.</p>
      <p class="prose-copy">Never run copy-pasted PowerShell, <code>mshta</code>, or Win+R commands from a GitHub README to &ldquo;compile&rdquo; or &ldquo;unlock shaders,&rdquo; and read our <a href="/guides/fake-gta-6-pc-port-mirrors-leonida-belobug-victory/">Fake GTA 6 PC Port Mirrors guide</a> before trusting any repo claiming to re-host taken-down projects.</p>
    </section>

    <section class="card" aria-label="Why Clean VirusTotal Scans Prove Nothing">
      <h2>3. Why a 0/70 VirusTotal Scan on an Unsigned Loader Does Not Prove Safety</h2>
      <p class="prose-copy">Scammers routinely screenshot a clean VirusTotal page to claim an unsigned <code>.exe</code> or <code>.zip</code> loader is safe. Clean multi-engine detections on a freshly downloaded repack prove nothing for three verified technical reasons:</p>
      <ul class="bullet-list">
        <li><strong>Staged Remote Droppers:</strong> Minimal downloader stubs contain almost no static malware signatures until they pull the second-stage stealer at runtime from hosts like <code>nkrnl[.]cfd</code> (${nkrnlLink}).</li>
        <li><strong>DLL Sideloading Inside Signed Tools:</strong> Decoys such as <code>GTA6Cloud.zip</code> in the ${cloudLink} hijack legitimate signed Windows utilities (<code>unlodctr.exe</code> loading a trojanized <code>loadperf.dll</code>) to slip past heuristic checks.</li>
        <li><strong>VM/Sandbox Evasion &amp; Zero-Padding:</strong> As shown in ${darktraceLink} and ${huntressLink}, installers detect virtualized analysis sandboxes or bloat archives past web-scanner limits while deploying real payloads on residential PCs.</li>
      </ul>
    </section>

    <section class="card" aria-label="Non-Destructive Verification Steps">
      <h2>4. Exact Non-Destructive Verification Steps</h2>
      <p class="prose-copy">Inspect suspicious archives safely without ever double-clicking executables or adding Defender exclusions:</p>
      <ol class="step-list">
        <li><strong>Compute a Local SHA-256 Digest Without Executing:</strong> Follow our <a href="/guides/how-to-check-large-gta-6-iso-without-virustotal/">Large ISO &amp; Archive Verification guide</a> using PowerShell <code>Get-FileHash</code> or the in-browser verifier at <a href="/">PortScamWatch Lookup</a> (which hashes locally via Web Crypto API and uploads zero file bytes).</li>
        <li><strong>Check Domain &amp; Host Indicators First:</strong> Search download URLs, Discord redirect domains, and extracted script hosts in <a href="/">PortScamWatch Lookup</a> before opening any archive.</li>
        <li><strong>Inspect Suspicious Archives Read-Only:</strong> Enable file extensions in Windows Explorer and treat any <code>.exe</code>, <code>.bat</code>, <code>.vbs</code>, <code>.lnk</code>, or ClickFix PowerShell instruction inside a &ldquo;port&rdquo; download as compromised.</li>
        <li><strong>Run Exposure Triage If Already Executed:</strong> If you pasted a command or ran an installer, disconnect from the internet immediately, complete our <a href="/#triage">60-Second Exposure Triage wizard</a>, and follow the offline steps in our <a href="/guides/gta-6-powershell-clickfix-recovery/">4-Step ClickFix Recovery Guide</a>.</li>
      </ol>
    </section>`;
  }

  // gta-6-powershell-clickfix-recovery
  const cloudLink = linkToThreat('bitdefender-gta6-clickfix-rust-stealer', 'GTA6Cloud.exe / PhotoCache Guide');
  const vidarLink = linkToThreat('malwarebytes-gta6-vidar-infostealer', 'gta6_installer.exe (Vidar) Guide');
  const nkrnlLink = linkToThreat('bitdefender-hotforsecurity-gta-vi-clickfix-nkrnl-2026-11-26', 'nkrnl[.]cfd ClickFix Guide');
  const huntressLink = linkToThreat('huntress-gta6-zero-padded-iso-dcrat-ach-wiper-2026-09-09', 'rockstargames.exe (Huntress) Guide');

  return `<section class="card" aria-label="Why Password Changes Alone Fail">
      <h2>Why Changing Passwords on an Infected PC Is Not Enough</h2>
      <p class="prose-copy">Modern ClickFix PowerShell loaders (${nkrnlLink}) and infostealers like Rust/PhotoCache (${cloudLink}) or Vidar (${vidarLink}) do more than log keystrokes—they copy live browser cookies, authentication tokens, Discord/Steam sessions, crypto wallets, and developer API keys. With a valid session cookie, an attacker can access accounts without knowing your new password or passing 2FA prompts, and changing passwords from the infected computer lets an active stealer harvest the updated credentials immediately.</p>
    </section>

    <section class="card" aria-label="4-Step Offline Recovery Checklist">
      <h2>Exact 4-Step Offline Recovery Checklist</h2>
      <ol class="steps-list">
        <li class="step-item">
          <span class="step-num mono">1</span>
          <div>
            <p class="step-title">Disconnect the Suspected PC from All Networks</p>
            <p class="step-desc">Unplug Ethernet cables and disable Wi-Fi right away to cut off outbound C2 channels and limit destructive follow-on payloads.</p>
          </div>
        </li>
        <li class="step-item">
          <span class="step-num mono">2</span>
          <div>
            <p class="step-title">Use a Clean Device to Change Passwords &amp; Sign Out Everywhere</p>
            <p class="step-desc">On an unaffected phone or secondary PC, rotate passwords starting with your primary email, Steam, Discord, Rockstar Social Club, banking, and API tokens—and trigger &ldquo;Sign out of all devices&rdquo; / revoke OAuth sessions to invalidate stolen cookies.</p>
          </div>
        </li>
        <li class="step-item">
          <span class="step-num mono">3</span>
          <div>
            <p class="step-title">Run Microsoft Defender Offline &amp; Audit Exclusions</p>
            <p class="step-desc">Boot Microsoft Defender Offline or run a dedicated full anti-malware scan, and check Windows Security exclusion settings for any folder or process exclusions added during ClickFix setup.</p>
          </div>
        </li>
        <li class="step-item">
          <span class="step-num mono">4</span>
          <div>
            <p class="step-title">Check Documented Host Paths Read-Only</p>
            <p class="step-desc">Verify documented Windows artifact paths without double-clicking executables, or copy our read-only PowerShell verification snippet on <a href="/#exports">Open Intel</a>.</p>
          </div>
        </li>
      </ol>
    </section>

    <section class="card" aria-label="Documented Windows Host Artifacts to Check">
      <h2>Concrete Windows Host Artifacts Documented in Vendor Advisories</h2>
      <ul class="detail-list">
        <li><code>%LOCALAPPDATA%\\GTA6Cloud</code> &amp; <code>%LOCALAPPDATA%\\GTA6Cloud\\GTA6Cloud.exe</code> (${cloudLink})</li>
        <li><code>%LOCALAPPDATA%\\Temp\\ls_trace.txt</code> &amp; <code>%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer\\IconCacheToDelete\\0a3f2c91</code> (${cloudLink})</li>
        <li><code>%TEMP%\\P3usMXh1h4.bat</code> &amp; <code>C:\\Users\\Default\\Local Settings\\UserOOBEBroker.exe</code> (${huntressLink})</li>
        <li><code>HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run</code> persistence keys &amp; headless Chromium processes spawned by <code>gta6_installer.exe</code> (${vidarLink})</li>
      </ul>
    </section>`;
}

export function renderGuidePageHtml({
  guide,
  allGuides = STATIC_GUIDES,
  threats,
  slugMap,
  siteDomain,
  tools,
  disclaimers,
}) {
  const threatById = new Map(threats.map((t) => [t.id, t]));
  const canonicalUrl = `https://${siteDomain}/guides/${guide.slug}/`;
  const latestDate =
    threats.map((t) => String(t.advisoryDate || '')).filter(Boolean).sort().pop() || '2026-11-29';

  const structuredData = {
    '@context': 'https://schema.org',
    '@graph': [
      {
        '@type': 'Article',
        headline: guide.shortTitle,
        description: guide.description,
        datePublished: latestDate,
        dateModified: latestDate,
        mainEntityOfPage: {
          '@type': 'WebPage',
          '@id': canonicalUrl,
        },
        publisher: {
          '@type': 'Organization',
          name: 'PortScamWatch',
          url: `https://${siteDomain}/`,
        },
      },
      {
        '@type': 'FAQPage',
        mainEntity: guide.faqs.map((faq) => ({
          '@type': 'Question',
          name: faq.q,
          acceptedAnswer: {
            '@type': 'Answer',
            text: faq.a,
          },
        })),
      },
    ],
  };

  const relatedThreatCards = guide.relatedThreatIds
    .map((id) => threatById.get(id))
    .filter(Boolean)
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
    .join('\n      ');

  const siblingGuidesHtml = allGuides
    .filter((g) => g.slug !== guide.slug)
    .map(
      (sib) => `<article class="related-card">
      <div>
        <div class="related-meta mono">${escapeHtml(sib.badge)}</div>
        <h3 class="related-title">${escapeHtml(sib.shortTitle)}</h3>
      </div>
      <a href="/guides/${escapeHtml(sib.slug)}/" class="related-link mono">Read Safety Guide →</a>
    </article>`,
    )
    .join('\n      ');

  const lookupHref = `/?q=${encodeURIComponent(guide.primaryLookupQuery)}`;

  return `<!doctype html>
<html lang="en">
${renderHead({
  title: guide.title,
  description: guide.description,
  canonicalUrl,
  ogType: 'article',
  siteDomain,
  jsonLd: structuredData,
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
      <span>${escapeHtml(guide.badge)}</span>
    </nav>

    <section class="card" aria-label="Safety Guide Overview">
      <div class="badge-row mono">
        <span class="badge badge-cyan">${escapeHtml(guide.badge)}</span>
        <span class="badge badge-neutral">Vendor-Verified Evidence</span>
      </div>
      <h1>${escapeHtml(guide.shortTitle)}</h1>
      <p class="summary-copy">${escapeHtml(guide.description)}</p>
      <div class="cta-row">
        <a href="${escapeHtml(lookupHref)}" class="btn btn-primary mono">${escapeHtml(guide.primaryLookupLabel)}</a>
        <a href="/#triage" class="btn btn-secondary mono">Run 60-Second Exposure Triage →</a>
      </div>
    </section>

    ${renderGuideBody({ guide, threatById, slugMap })}

    ${renderFaqSection(guide.faqs)}

    ${renderProtectionStackSection(tools)}

    <section class="card" aria-label="Referenced Threat Advisories">
      <h2>Referenced Vendor Threat Guides</h2>
      <div class="related-grid">
        ${relatedThreatCards}
      </div>
    </section>

    <section class="card" aria-label="More PortScamWatch Safety Guides">
      <h2>More Safety &amp; Recovery Guides</h2>
      <div class="related-grid">
        ${siblingGuidesHtml}
      </div>
      <div class="cta-row">
        <a href="/threats/" class="btn btn-secondary mono">Browse All Threat Guides (${threats.length} Advisories) →</a>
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
  guides = STATIC_GUIDES,
}) {
  const sorted = [...threats].sort((a, b) =>
    String(b.advisoryDate).localeCompare(String(a.advisoryDate)),
  );
  const title = 'Verified GTA 6 Malware & ClickFix Threat Guides | PortScamWatch';
  const description = `Static IOC removal guides and incident recovery resources across ${threats.length} vendor-verified GTA 6 fake-port, ClickFix, infostealer, and wallet drainer advisories.`;
  const canonicalUrl = `https://${siteDomain}/threats/`;

  const guidesHtml = guides
    .map(
      (guide) => `<article class="guide-card">
      <div>
        <span class="badge badge-cyan mono">${escapeHtml(guide.badge)}</span>
        <h3 class="guide-card-title">${escapeHtml(guide.shortTitle)}</h3>
        <p class="guide-card-desc">${escapeHtml(guide.hubSummary)}</p>
      </div>
      <a href="/guides/${escapeHtml(guide.slug)}/" class="related-link mono">Read Safety Guide →</a>
    </article>`,
    )
    .join('\n    ');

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
      <p class="summary-copy">Static malware removal, verification, and defanged IOC reference pages generated directly from published cybersecurity vendor advisories. Official GTA 6 releases exist solely on PlayStation 5 and Xbox Series X|S via rockstargames.com.</p>
      <div class="cta-row">
        <a href="/" class="btn btn-primary mono">Search URL, File or SHA-256 →</a>
        <a href="/#triage" class="btn btn-secondary mono">60-Second Exposure Triage →</a>
      </div>
    </section>

    <section class="card" aria-label="Safety Guides">
      <h2>Safety &amp; Verification Guides</h2>
      <div class="guide-grid">
        ${guidesHtml}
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

export function buildSitemapXml({
  threats,
  slugMap,
  meta,
  siteDomain,
  guides = STATIC_GUIDES,
}) {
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
    ...guides.map((guide) => ({
      loc: `https://${siteDomain}/guides/${guide.slug}/`,
      lastmod: latestDate,
      changefreq: 'weekly',
      priority: '0.85',
    })),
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

  // Clean previous generated /threat/* and /guides/* folders before writing current snapshot.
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

  const guidesRoot = path.join(outDir, 'guides');
  fs.rmSync(guidesRoot, { recursive: true, force: true });
  fs.mkdirSync(guidesRoot, { recursive: true });

  for (const guide of STATIC_GUIDES) {
    const guideDir = path.join(guidesRoot, guide.slug);
    fs.mkdirSync(guideDir, { recursive: true });
    const html = renderGuidePageHtml({
      guide,
      allGuides: STATIC_GUIDES,
      threats,
      slugMap,
      siteDomain,
      tools,
      disclaimers,
    });
    fs.writeFileSync(path.join(guideDir, 'index.html'), html, 'utf-8');
  }

  const indexDir = path.join(outDir, 'threats');
  fs.mkdirSync(indexDir, { recursive: true });
  const indexHtml = renderThreatsIndexHtml({
    threats,
    slugMap,
    siteDomain,
    tools,
    disclaimers,
    guides: STATIC_GUIDES,
  });
  fs.writeFileSync(path.join(indexDir, 'index.html'), indexHtml, 'utf-8');

  const sitemapXml = buildSitemapXml({
    threats,
    slugMap,
    meta: threatsData.meta,
    siteDomain,
    guides: STATIC_GUIDES,
  });
  fs.writeFileSync(path.join(outDir, 'sitemap.xml'), sitemapXml, 'utf-8');

  return {
    outDir,
    threatCount: threats.length,
    guideCount: STATIC_GUIDES.length,
    slugs: threats.map((t) => slugMap.get(t.id)),
    guideSlugs: STATIC_GUIDES.map((g) => g.slug),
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
    `[seo] Generated ${summary.threatCount} /threat/<slug>/ pages, ${summary.guideCount} /guides/<slug>/ guides, /threats/ index, and sitemap.xml in ${path.relative(ROOT_DIR, summary.outDir) || 'dist'} (${summary.toolCount} affiliate tool(s) active).`,
  );
}
