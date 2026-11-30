import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { resolvePrimaryIndicatorLabels } from '../../src/utils/threatSlug.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '../..');
const DEFAULT_THREATS_PATH = path.join(ROOT_DIR, 'public/data/threats.json');
const DEFAULT_POSTED_PATH = path.join(__dirname, 'posted-shorts.json');
const DEFAULT_OUT_DIR = path.join(__dirname, 'out');
const RENDER_SCRIPT_PATH = path.join(__dirname, 'render-short.py');

const SEVERITY_RANK = {
  CRITICAL: 2,
  HIGH: 1,
};

/**
 * Selects the next unposted advisory, preferring CRITICAL severity first and
 * newest advisoryDate descending. Returns null when all advisories are posted.
 */
export function pickNextAdvisory(threats, postedData, requestedId = '') {
  const list = Array.isArray(threats) ? threats : [];
  if (requestedId && requestedId.trim()) {
    const target = list.find((t) => t.id === requestedId.trim());
    if (!target) {
      throw new Error(`Requested advisory_id "${requestedId.trim()}" was not found in threats.json`);
    }
    return target;
  }

  const postedIds = new Set(
    (Array.isArray(postedData?.posted) ? postedData.posted : [])
      .map((entry) => entry?.advisoryId)
      .filter(Boolean),
  );

  const unposted = list.filter((t) => t?.id && !postedIds.has(t.id));
  if (unposted.length === 0) return null;

  return [...unposted].sort((a, b) => {
    const rankDiff =
      (SEVERITY_RANK[String(b.severity).toUpperCase()] ?? 0) -
      (SEVERITY_RANK[String(a.severity).toUpperCase()] ?? 0);
    if (rankDiff !== 0) return rankDiff;
    return String(b.advisoryDate || '').localeCompare(String(a.advisoryDate || ''));
  })[0];
}

/**
 * Converts defanged IOC strings like `nkrnl[.]cfd` into natural spoken phrases
 * (`nkrnl dot cfd`) while avoiding TTS-unfriendly punctuation.
 */
export function toSpokenIndicator(raw) {
  return String(raw ?? '')
    .trim()
    .replace(/\[\.\]|\(\.\)/g, ' dot ')
    .replace(/\./g, ' dot ')
    .replace(/_/g, ' ')
    .replace(/\s+/g, ' ');
}

export function formatTitleSafe(rawTitle, maxLen = 90) {
  let clean = String(rawTitle ?? '')
    .replace(/[\r\n]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();

  if (!/#shorts\b/i.test(clean)) {
    clean = `${clean} #Shorts`;
  } else {
    clean = clean.replace(/#shorts\b/i, '#Shorts');
  }

  if (clean.length <= maxLen) return clean;

  const withoutTag = clean.replace(/\s*#Shorts\b/i, '').trim();
  const limit = maxLen - ' #Shorts'.length;
  const sliced = withoutTag.slice(0, limit);
  const lastSpace = sliced.lastIndexOf(' ');
  const prefix = lastSpace > 24 ? sliced.slice(0, lastSpace) : sliced;
  return `${prefix.replace(/[\s:\-,]+$/, '')} #Shorts`;
}

function normalizeSpokenSentence(text) {
  return String(text ?? '')
    .replace(/[*_`#>|]/g, '')
    .replace(/\[\.\]|\(\.\)/g, ' dot ')
    .replace(/\s*&\s*/g, ' and ')
    .replace(/https?:\/\/\S+/gi, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function condenseWords(text, maxWords) {
  const words = normalizeSpokenSentence(text).split(/\s+/).filter(Boolean);
  if (words.length <= maxWords) return words.join(' ');
  return words.slice(0, maxWords).join(' ').replace(/[,;:\-]+$/, '');
}

export function buildFallbackScriptAndMeta(advisory) {
  const { searchLabel } = resolvePrimaryIndicatorLabels(advisory);
  const spokenPrimary = toSpokenIndicator(searchLabel);
  const displayIocs = (advisory.displayIndicators || []).slice(0, 3);
  const firstTargeted = (advisory.targetedData || [])
    .slice(0, 2)
    .join(' and ');

  const summarySentences = normalizeSpokenSentence(advisory.summary)
    .split(/(?<=[.!?])\s+/)
    .filter((s) => s.length > 15);
  const factOne = summarySentences[0]
    ? condenseWords(summarySentences[0].replace(/\.+$/, ''), 24)
    : `${advisory.vendorName} warns this ${advisory.lureType} delivers ${condenseWords(advisory.malwareFamily, 8)}`;
  const factTwo = firstTargeted
    ? `Targeted assets include ${condenseWords(firstTargeted, 10)}`
    : `${advisory.vendorName} documented active credential and session theft`;

  const spokenScript = [
    `Stop. Seen ${spokenPrimary} linked to a fake GTA 6 download? Do not touch it.`,
    `${advisory.vendorName} flagged it as ${condenseWords(advisory.malwareFamily, 8)}.`,
    `${factOne}.`,
    `${factTwo}.`,
    `Verify links, filenames, and SHA-256 hashes free without uploads at portscamwatch dot com. GTA 6 is console only.`,
  ]
    .join(' ')
    .replace(/\.\./g, '.')
    .replace(/\s+/g, ' ')
    .trim();

  const rawTitle = `${searchLabel} GTA 6 Malware Alert (${advisory.vendorName}) #Shorts`;
  const title = formatTitleSafe(rawTitle, 90);

  const iocLines = (advisory.displayIndicators || [])
    .slice(0, 8)
    .map((ioc) => `- ${ioc}`)
    .join('\n');

  const description = [
    `${advisory.title} — ${advisory.vendorName} (${advisory.advisoryDate})`,
    '',
    advisory.summary,
    '',
    'Defanged Indicators of Compromise (DO NOT VISIT / EXECUTE):',
    iocLines,
    '',
    `Vendor Advisory: ${advisory.advisoryUrl}`,
    'Verify suspicious domains, installers & SHA-256 hashes free (zero file uploads): https://portscamwatch.com/',
    '',
    'Note: Official GTA 6 releases are PlayStation 5 and Xbox Series X|S only via rockstargames.com.',
    '#GTA6 #Cybersecurity #MalwareAlert #Shorts',
  ].join('\n');

  const rawTags = [
    'GTA 6',
    'GTA 6 PC scam',
    'Grand Theft Auto VI',
    searchLabel.replace(/\[\.\]|\(\.\)/g, '.'),
    advisory.vendorName,
    advisory.lureType,
    'infostealer',
    'ClickFix',
    'cybersecurity',
    'malware warning',
    'PortScamWatch',
    'Shorts',
  ];
  const seenTags = new Set();
  const tags = [];
  for (const t of rawTags) {
    const cleanTag = String(t || '').trim().slice(0, 30);
    if (!cleanTag) continue;
    const key = cleanTag.toLowerCase();
    if (seenTags.has(key)) continue;
    seenTags.add(key);
    tags.push(cleanTag);
    if (tags.length >= 12) break;
  }

  return {
    advisoryId: advisory.id,
    primaryIndicator: searchLabel,
    spokenScript,
    title,
    description,
    tags,
    topIocs: displayIocs,
    vendorLabel: `${advisory.vendorName} · ${advisory.advisoryDate}`,
    usedGemini: false,
  };
}

export async function polishWithGeminiIfAvailable(
  advisory,
  fallback,
  { apiKey = process.env.GEMINI_API_KEY?.trim(), fetchImpl = fetch, model = process.env.GEMINI_MODEL || 'gemini-3.5-flash-lite' } = {},
) {
  if (!apiKey) return fallback;

  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`;
  const prompt = `Write a crisp 25-35 second YouTube Shorts security-alert script (~65-85 spoken words) and metadata based ONLY on the verified advisory below.
RULES:
1. NEVER invent IOCs, domains, filenames, hashes, or claims not in the advisory.
2. In "spokenScript", pronounce dots as " dot " (e.g. "nkrnl dot cfd") and end with a CTA directing viewers to "portscamwatch dot com" to check hashes/domains without uploading files. Hook within the first sentence naming the exact indicator or malware family.
3. "title" MUST be <= 85 characters and end with "#Shorts".
4. "tags" must be 8-12 concise strings.
5. Return ONLY a JSON object: {"spokenScript": "...", "title": "...", "description": "...", "tags": ["..."]}.

Advisory:
${JSON.stringify({
  title: advisory.title,
  severity: advisory.severity,
  malwareFamily: advisory.malwareFamily,
  lureType: advisory.lureType,
  displayIndicators: (advisory.displayIndicators || []).slice(0, 6),
  targetedData: advisory.targetedData,
  summary: advisory.summary,
  vendorName: advisory.vendorName,
  advisoryDate: advisory.advisoryDate,
  advisoryUrl: advisory.advisoryUrl,
})}`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15_000);
  try {
    const res = await fetchImpl(endpoint, {
      method: 'POST',
      signal: controller.signal,
      headers: {
        'Content-Type': 'application/json',
        'x-goog-api-key': apiKey,
      },
      body: JSON.stringify({
        contents: [{ role: 'user', parts: [{ text: prompt }] }],
        generationConfig: { responseMimeType: 'application/json' },
      }),
    });
    if (!res.ok) {
      throw new Error(`Gemini HTTP ${res.status}`);
    }
    const payload = await res.json();
    const rawText = payload?.candidates?.[0]?.content?.parts?.[0]?.text;
    if (!rawText) throw new Error('Empty Gemini payload');
    const parsed = JSON.parse(
      rawText.trim().replace(/^```json\s*/i, '').replace(/```$/i, '').trim(),
    );

    const script = normalizeSpokenSentence(parsed?.spokenScript || '');
    const words = script.split(/\s+/).filter(Boolean);
    if (words.length < 35 || words.length > 115) {
      throw new Error(`Gemini script word count out of range (${words.length})`);
    }

    const title = formatTitleSafe(parsed?.title || fallback.title, 90);
    const description =
      typeof parsed?.description === 'string' && parsed.description.trim().length > 40
        ? `${parsed.description.trim()}\n\nVendor Advisory: ${advisory.advisoryUrl}\nVerify IOCs free: https://portscamwatch.com/`
        : fallback.description;
    const parsedTags = Array.isArray(parsed?.tags)
      ? parsed.tags.map((t) => String(t).trim()).filter(Boolean).slice(0, 12)
      : [];

    return {
      ...fallback,
      spokenScript: script,
      title,
      description,
      tags: parsedTags.length >= 6 ? parsedTags : fallback.tags,
      usedGemini: true,
    };
  } catch (err) {
    console.warn(
      `[shorts] Gemini polish skipped (${err instanceof Error ? err.message : String(err)}); using deterministic template.`,
    );
    return fallback;
  } finally {
    clearTimeout(timer);
  }
}

function findPythonExecutable() {
  for (const candidate of process.platform === 'win32'
    ? ['python', 'py', 'python3']
    : ['python3', 'python']) {
    const check = spawnSync(candidate, ['--version'], { stdio: 'ignore' });
    if (check.status === 0) return candidate;
  }
  throw new Error('Python 3 executable not found in PATH.');
}

function parseCliArgs(argv) {
  const args = {
    dryRun: argv.includes('--dry-run'),
    scriptOnly: argv.includes('--script-only'),
    advisoryId: '',
    outDir: DEFAULT_OUT_DIR,
  };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--advisory-id' && argv[i + 1]) {
      args.advisoryId = argv[i + 1];
    } else if (argv[i].startsWith('--advisory-id=')) {
      args.advisoryId = argv[i].slice('--advisory-id='.length);
    } else if (argv[i] === '--out-dir' && argv[i + 1]) {
      args.outDir = path.resolve(ROOT_DIR, argv[i + 1]);
    } else if (argv[i].startsWith('--out-dir=')) {
      args.outDir = path.resolve(ROOT_DIR, argv[i].slice('--out-dir='.length));
    }
  }
  return args;
}

async function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  const threatsData = JSON.parse(fs.readFileSync(DEFAULT_THREATS_PATH, 'utf-8'));
  const postedData = fs.existsSync(DEFAULT_POSTED_PATH)
    ? JSON.parse(fs.readFileSync(DEFAULT_POSTED_PATH, 'utf-8'))
    : { posted: [] };

  const advisory = pickNextAdvisory(threatsData.threats, postedData, opts.advisoryId);
  if (!advisory) {
    console.log(
      `[shorts] All ${threatsData.threats.length} advisories in threats.json have already been posted; exiting cleanly (no-op).`,
    );
    return;
  }

  const fallback = buildFallbackScriptAndMeta(advisory);
  const generated = await polishWithGeminiIfAvailable(advisory, fallback);

  fs.mkdirSync(opts.outDir, { recursive: true });
  const metadataOut = {
    advisoryId: advisory.id,
    primaryIndicator: generated.primaryIndicator,
    title: generated.title,
    description: generated.description,
    tags: generated.tags,
    categoryId: '28',
    vendorName: advisory.vendorName,
    advisoryDate: advisory.advisoryDate,
    advisoryUrl: advisory.advisoryUrl,
    usedGemini: generated.usedGemini,
    dryRun: opts.dryRun,
    generatedAtUtc: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
  };

  const renderInput = {
    advisoryId: advisory.id,
    severity: String(advisory.severity || 'CRITICAL').toUpperCase(),
    headline: advisory.title,
    primaryIndicator: generated.primaryIndicator,
    malwareFamily: advisory.malwareFamily,
    vendorLabel: generated.vendorLabel,
    topIocs: generated.topIocs,
    spokenScript: generated.spokenScript,
    footerCta: 'portscamwatch.com',
  };

  const metadataPath = path.join(opts.outDir, 'metadata.json');
  const renderInputPath = path.join(opts.outDir, 'render-input.json');
  const outMp4Path = path.join(opts.outDir, 'short.mp4');

  fs.writeFileSync(metadataPath, `${JSON.stringify(metadataOut, null, 2)}\n`, 'utf-8');
  fs.writeFileSync(renderInputPath, `${JSON.stringify(renderInput, null, 2)}\n`, 'utf-8');

  console.log(
    `[shorts] Prepared Short for "${advisory.id}" (${advisory.severity}, ${advisory.advisoryDate}). Title: ${generated.title}`,
  );

  if (opts.scriptOnly) {
    console.log('[shorts] --script-only set; skipped Python/ffmpeg video rendering.');
    return;
  }

  const pythonBin = findPythonExecutable();
  execFileSync(
    pythonBin,
    [RENDER_SCRIPT_PATH, '--input', renderInputPath, '--output', outMp4Path],
    { stdio: 'inherit' },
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
    console.error('[shorts] Fatal error:', err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
