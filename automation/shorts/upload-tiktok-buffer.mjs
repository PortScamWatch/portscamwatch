import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_VIDEO_PATH = path.join(__dirname, 'out/short.mp4');
const DEFAULT_META_PATH = path.join(__dirname, 'out/metadata.json');
const DEFAULT_POSTED_PATH = path.join(__dirname, 'posted-shorts.json');

export const BUFFER_GRAPHQL_URL = 'https://api.buffer.com';

const CREATE_POST_MUTATION = `
  mutation CreateTikTokPost($input: CreatePostInput!) {
    createPost(input: $input) {
      ... on PostActionSuccess {
        post {
          id
          dueAt
        }
      }
      ... on MutationError {
        message
      }
    }
  }
`.trim();

function getCliValue(argv, flag, fallback = '') {
  const idx = argv.indexOf(flag);
  if (idx !== -1 && argv[idx + 1] && !argv[idx + 1].startsWith('--')) {
    return argv[idx + 1];
  }
  const eq = argv.find((arg) => arg.startsWith(`${flag}=`));
  return eq ? eq.slice(flag.length + 1) : fallback;
}

export function parseCliArgs(argv) {
  const rawMode = getCliValue(argv, '--mode', 'addToQueue');
  const mode = rawMode === 'shareNow' ? 'shareNow' : 'addToQueue';
  return {
    videoPath: path.resolve(getCliValue(argv, '--video', DEFAULT_VIDEO_PATH)),
    metaPath: path.resolve(getCliValue(argv, '--meta', DEFAULT_META_PATH)),
    postedPath: path.resolve(getCliValue(argv, '--posted-file', DEFAULT_POSTED_PATH)),
    videoUrl: getCliValue(argv, '--video-url', '').trim(),
    mode,
    dryRun: argv.includes('--dry-run'),
  };
}

function stripYoutubeShortsTags(text) {
  return String(text ?? '')
    .replace(/#shorts?\b/gi, '')
    .replace(/[ \t]+/g, ' ')
    .replace(/\s+\n/g, '\n')
    .trim();
}

function buildTikTokHashtags(meta) {
  const baseTags = ['#gta6', '#gtavi', '#cybersecurity', '#pcgaming', '#malware'];
  const combinedSource = [
    meta?.title || '',
    meta?.description || '',
    ...(Array.isArray(meta?.tags) ? meta.tags : []),
  ]
    .join(' ')
    .toLowerCase();

  let extraTag = '#onlinesafety';
  if (combinedSource.includes('clickfix') || combinedSource.includes('powershell')) {
    extraTag = '#clickfix';
  } else if (combinedSource.includes('infostealer') || combinedSource.includes('vidar')) {
    extraTag = '#infostealer';
  }

  const all = [...baseTags, extraTag];
  const unique = [];
  const seen = new Set();
  for (const tag of all) {
    const clean = tag.toLowerCase().trim();
    if (!clean || clean === '#short' || clean === '#shorts' || seen.has(clean)) continue;
    seen.add(clean);
    unique.push(clean);
    if (unique.length >= 6) break;
  }
  return unique;
}

/**
 * Formats a concise TikTok caption (< 2000 chars) from metadata.json:
 * hook + warning summary + portscamwatch.com CTA + 4–6 relevant hashtags (no #Shorts).
 */
export function buildTikTokCaption(meta, maxLen = 1900) {
  const rawHook = stripYoutubeShortsTags(meta?.title || 'GTA 6 Malware & Fake Port Warning');
  const hook = rawHook.replace(/[\s:\-]+$/, '').trim() || 'GTA 6 Malware Alert';

  const rawDescLines = stripYoutubeShortsTags(meta?.description || '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => {
      if (!line) return false;
      if (/^#/.test(line)) return false;
      if (/^note:\s*official gta 6 releases/i.test(line)) return false;
      if (/^verify suspicious/i.test(line)) return false;
      if (/^vendor advisory:/i.test(line)) return false;
      if (/^defanged indicators/i.test(line)) return false;
      if (/^-\s/.test(line)) return false;
      return true;
    });

  let warningBody = rawDescLines.slice(0, 2).join(' ').replace(/\s+/g, ' ').trim();
  if (!warningBody) {
    warningBody = stripYoutubeShortsTags(meta?.spokenScript || '');
  }
  if (!warningBody) {
    warningBody = 'Avoid unofficial GTA 6 downloads, PowerShell fixes, and cracked installers.';
  }

  if (warningBody.length > 420) {
    const truncated = warningBody.slice(0, 420);
    const lastBreak = Math.max(truncated.lastIndexOf('. '), truncated.lastIndexOf(' '));
    warningBody = `${(lastBreak > 200 ? truncated.slice(0, lastBreak) : truncated).replace(/[,;:\s]+$/, '')}.`;
  }

  const cta = 'Verify suspicious links, installers & SHA-256 hashes free (zero uploads): portscamwatch.com';
  const hashtagsLine = buildTikTokHashtags(meta).join(' ');

  const parts = [`⚠️ ${hook}`, '', warningBody, '', cta, '', hashtagsLine];
  let caption = parts.join('\n').trim();

  if (caption.length > maxLen) {
    const overhead = caption.length - warningBody.length;
    const allowedBody = Math.max(80, maxLen - overhead - 3);
    const clipped = `${warningBody.slice(0, allowedBody).trim()}...`;
    caption = [`⚠️ ${hook}`, '', clipped, '', cta, '', hashtagsLine].join('\n').trim();
  }

  return caption.slice(0, maxLen).trim();
}

export function isAlreadyPostedToTikTok(postedData, advisoryId) {
  if (!advisoryId) return false;
  const list = Array.isArray(postedData?.posted) ? postedData.posted : [];
  return list.some(
    (entry) => entry?.advisoryId === advisoryId && Boolean(entry?.tiktokBufferPostId),
  );
}

export async function uploadMp4ToCloudinary({
  cloudName,
  uploadPreset,
  videoBuffer,
  fileName = 'short.mp4',
  fetchImpl = fetch,
}) {
  if (!cloudName || !uploadPreset) {
    throw new Error('Missing CLOUDINARY_CLOUD_NAME or CLOUDINARY_UPLOAD_PRESET');
  }

  const endpoint = `https://api.cloudinary.com/v1_1/${encodeURIComponent(cloudName.trim())}/video/upload`;
  const form = new FormData();
  form.append('file', new Blob([videoBuffer], { type: 'video/mp4' }), fileName);
  form.append('upload_preset', uploadPreset.trim());

  const res = await fetchImpl(endpoint, {
    method: 'POST',
    body: form,
  });

  if (!res.ok) {
    throw new Error(`Cloudinary video upload failed with HTTP ${res.status}`);
  }

  const payload = await res.json();
  const secureUrl = typeof payload?.secure_url === 'string' ? payload.secure_url.trim() : '';
  if (!secureUrl.startsWith('https://')) {
    throw new Error('Cloudinary upload succeeded without returning a valid https:// secure_url');
  }

  return secureUrl;
}

export async function createBufferTikTokPost({
  apiKey,
  channelId,
  caption,
  videoUrl,
  mode = 'addToQueue',
  thumbnailOffset = 1500,
  endpoint = BUFFER_GRAPHQL_URL,
  fetchImpl = fetch,
}) {
  if (!apiKey || !channelId) {
    throw new Error('Missing BUFFER_API_KEY or BUFFER_TIKTOK_CHANNEL_ID');
  }
  if (!videoUrl || !String(videoUrl).startsWith('https://')) {
    throw new Error('Buffer createPost requires a direct public https:// MP4 URL');
  }

  const normalizedMode = mode === 'shareNow' ? 'shareNow' : 'addToQueue';
  const variables = {
    input: {
      channelId: channelId.trim(),
      text: caption,
      schedulingType: 'automatic',
      mode: normalizedMode,
      assets: [
        {
          video: {
            url: videoUrl.trim(),
            metadata: {
              thumbnailOffset,
            },
          },
        },
      ],
    },
  };

  const res = await fetchImpl(endpoint, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${apiKey.trim()}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      query: CREATE_POST_MUTATION,
      variables,
    }),
  });

  if (!res.ok) {
    throw new Error(`Buffer GraphQL request failed with HTTP ${res.status}`);
  }

  const payload = await res.json();
  if (Array.isArray(payload?.errors) && payload.errors.length > 0) {
    const messages = payload.errors.map((err) => err?.message || 'GraphQL error').join('; ');
    throw new Error(`Buffer GraphQL error: ${messages}`);
  }

  const action = payload?.data?.createPost;
  if (!action) {
    throw new Error('Buffer createPost returned an empty payload');
  }
  if (action.post?.id) {
    return {
      id: action.post.id,
      dueAt: action.post.dueAt ?? null,
    };
  }
  if (action.message) {
    throw new Error(`Buffer MutationError: ${action.message}`);
  }

  throw new Error('Unexpected Buffer createPost union response');
}

export function recordTikTokPost(
  postedData,
  {
    advisoryId,
    title = '',
    tiktokBufferPostId,
    tiktokPostedAt = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
  },
) {
  const existing = Array.isArray(postedData?.posted) ? [...postedData.posted] : [];
  const idx = existing.findIndex((entry) => entry?.advisoryId === advisoryId);

  if (idx !== -1) {
    existing[idx] = {
      ...existing[idx],
      tiktokBufferPostId,
      tiktokPostedAt,
    };
  } else {
    existing.push({
      advisoryId,
      ...(title ? { title } : {}),
      tiktokBufferPostId,
      tiktokPostedAt,
    });
  }

  return { posted: existing };
}

export async function runTikTokCrossPost({
  argv = process.argv.slice(2),
  env = process.env,
  fetchImpl = fetch,
} = {}) {
  const args = parseCliArgs(argv);

  if (args.dryRun) {
    if (!fs.existsSync(args.metaPath)) {
      console.log(
        `[tiktok-buffer] Dry run skipped: missing metadata JSON at ${args.metaPath}.`,
      );
      return { skipped: true, dryRun: true, reason: 'missing_media_files', exitCode: 0 };
    }
    const meta = JSON.parse(fs.readFileSync(args.metaPath, 'utf-8'));
    const caption = buildTikTokCaption(meta);
    console.log(
      `[tiktok-buffer] Dry run enabled (mode=${args.mode}). Caption preview:\n${caption}`,
    );
    return { skipped: false, dryRun: true, caption, exitCode: 0 };
  }

  const bufferApiKey = (env.BUFFER_API_KEY || '').trim();
  const channelId = (env.BUFFER_TIKTOK_CHANNEL_ID || '').trim();

  if (!bufferApiKey || !channelId) {
    console.log(
      '[tiktok-buffer] Skipping TikTok cross-post: BUFFER_API_KEY or BUFFER_TIKTOK_CHANNEL_ID is not set.',
    );
    return { skipped: true, reason: 'missing_buffer_secrets', exitCode: 0 };
  }

  if (!fs.existsSync(args.metaPath) || (!args.videoUrl && !fs.existsSync(args.videoPath))) {
    console.log(
      `[tiktok-buffer] Skipping TikTok cross-post: missing metadata or MP4 at ${args.videoPath}.`,
    );
    return { skipped: true, reason: 'missing_media_files', exitCode: 0 };
  }

  const meta = JSON.parse(fs.readFileSync(args.metaPath, 'utf-8'));
  const postedData = fs.existsSync(args.postedPath)
    ? JSON.parse(fs.readFileSync(args.postedPath, 'utf-8'))
    : { posted: [] };

  if (isAlreadyPostedToTikTok(postedData, meta.advisoryId)) {
    console.log(
      `[tiktok-buffer] Skipping: advisory "${meta.advisoryId}" was already cross-posted to TikTok.`,
    );
    return { skipped: true, reason: 'already_posted', exitCode: 0 };
  }

  const cloudName = (env.CLOUDINARY_CLOUD_NAME || '').trim();
  const uploadPreset = (env.CLOUDINARY_UPLOAD_PRESET || '').trim();
  const hasCloudinary = Boolean(cloudName && uploadPreset);
  const hasExplicitVideoUrl = args.videoUrl.startsWith('https://');

  if (!hasCloudinary && !hasExplicitVideoUrl) {
    console.log(
      '[tiktok-buffer] Skipping TikTok cross-post: Buffer GraphQL requires a direct public MP4 URL. Configure CLOUDINARY_CLOUD_NAME + CLOUDINARY_UPLOAD_PRESET (free tier) or pass --video-url.',
    );
    return { skipped: true, reason: 'missing_video_host', exitCode: 0 };
  }

  const caption = buildTikTokCaption(meta);

  const publicVideoUrl = hasCloudinary
    ? await uploadMp4ToCloudinary({
        cloudName,
        uploadPreset,
        videoBuffer: fs.readFileSync(args.videoPath),
        fileName: path.basename(args.videoPath),
        fetchImpl,
      })
    : args.videoUrl;

  const created = await createBufferTikTokPost({
    apiKey: bufferApiKey,
    channelId,
    caption,
    videoUrl: publicVideoUrl,
    mode: args.mode,
    fetchImpl,
  });

  const updatedPosted = recordTikTokPost(postedData, {
    advisoryId: meta.advisoryId,
    title: meta.title,
    tiktokBufferPostId: created.id,
  });
  fs.writeFileSync(args.postedPath, `${JSON.stringify(updatedPosted, null, 2)}\n`, 'utf-8');

  console.log(
    `[tiktok-buffer] Queued TikTok post (${args.mode}) via Buffer id="${created.id}" for advisory "${meta.advisoryId}".`,
  );
  return {
    skipped: false,
    dryRun: false,
    postId: created.id,
    dueAt: created.dueAt,
    videoUrl: publicVideoUrl,
    exitCode: 0,
  };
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
  runTikTokCrossPost().catch((err) => {
    console.error(
      '[tiktok-buffer] Cross-post error (non-blocking in workflow):',
      err instanceof Error ? err.message : String(err),
    );
    process.exit(1);
  });
}
