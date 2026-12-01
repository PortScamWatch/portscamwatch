import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_VIDEO_PATH = path.join(__dirname, 'out/short.mp4');
const DEFAULT_META_PATH = path.join(__dirname, 'out/metadata.json');
const DEFAULT_POSTED_PATH = path.join(__dirname, 'posted-shorts.json');

export function buildVideoInsertMetadata(meta, privacyStatus = 'unlisted') {
  const normalizedPrivacy = privacyStatus === 'public' ? 'public' : 'unlisted';
  return {
    snippet: {
      title: String(meta?.title || 'GTA 6 Malware Alert #Shorts').slice(0, 100),
      description: String(meta?.description || 'Verify suspicious GTA 6 files at https://portscamwatch.com/').slice(0, 5000),
      tags: Array.isArray(meta?.tags) ? meta.tags.slice(0, 15) : ['GTA 6', 'Cybersecurity', 'Shorts'],
      categoryId: String(meta?.categoryId || '28'),
      defaultLanguage: 'en',
    },
    status: {
      privacyStatus: normalizedPrivacy,
      selfDeclaredMadeForKids: false,
    },
  };
}

export async function refreshAccessToken({
  clientId,
  clientSecret,
  refreshToken,
  fetchImpl = fetch,
}) {
  if (!clientId || !clientSecret || !refreshToken) {
    throw new Error('Missing YOUTUBE_CLIENT_ID, YOUTUBE_CLIENT_SECRET, or YOUTUBE_REFRESH_TOKEN');
  }

  const res = await fetchImpl('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: clientId,
      client_secret: clientSecret,
      refresh_token: refreshToken,
      grant_type: 'refresh_token',
    }),
  });

  if (!res.ok) {
    throw new Error(`OAuth token refresh failed with HTTP ${res.status}`);
  }
  const payload = await res.json();
  if (!payload?.access_token) {
    throw new Error('OAuth token response missing access_token');
  }
  return payload.access_token;
}

export async function uploadVideoResumable({
  accessToken,
  videoBuffer,
  meta,
  privacyStatus = 'unlisted',
  fetchImpl = fetch,
}) {
  const insertBody = buildVideoInsertMetadata(meta, privacyStatus);
  const initRes = await fetchImpl(
    'https://www.googleapis.com/upload/youtube/v3/videos?uploadType=resumable&part=snippet,status',
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json; charset=UTF-8',
        'X-Upload-Content-Length': String(videoBuffer.length),
        'X-Upload-Content-Type': 'video/mp4',
      },
      body: JSON.stringify(insertBody),
    },
  );

  if (!initRes.ok) {
    throw new Error(`YouTube resumable upload init failed (HTTP ${initRes.status})`);
  }

  const uploadLocation = initRes.headers.get('location');
  if (!uploadLocation) {
    throw new Error('YouTube upload init response did not return Location header');
  }

  const putRes = await fetchImpl(uploadLocation, {
    method: 'PUT',
    headers: {
      'Content-Type': 'video/mp4',
      'Content-Length': String(videoBuffer.length),
    },
    body: videoBuffer,
  });

  if (!putRes.ok) {
    throw new Error(`YouTube MP4 binary upload failed (HTTP ${putRes.status})`);
  }

  const result = await putRes.json();
  if (!result?.id) {
    throw new Error('YouTube upload succeeded without returning video ID');
  }
  return result;
}

export function recordPostedAdvisory(
  postedData,
  { advisoryId, youtubeVideoId, privacyStatus, title, postedAtUtc = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z') },
) {
  const existing = Array.isArray(postedData?.posted) ? postedData.posted : [];
  const prior = existing.find((item) => item?.advisoryId === advisoryId) || {};
  const filtered = existing.filter((item) => item?.advisoryId !== advisoryId);
  return {
    posted: [
      ...filtered,
      {
        ...prior,
        advisoryId,
        youtubeVideoId,
        youtubeUrl: `https://www.youtube.com/shorts/${youtubeVideoId}`,
        privacyStatus,
        title,
        postedAtUtc,
      },
    ],
  };
}

function getCliValue(argv, flag, fallback) {
  const idx = argv.indexOf(flag);
  if (idx !== -1 && argv[idx + 1]) return argv[idx + 1];
  const eq = argv.find((a) => a.startsWith(`${flag}=`));
  return eq ? eq.slice(flag.length + 1) : fallback;
}

async function main() {
  const argv = process.argv.slice(2);
  const videoPath = path.resolve(getCliValue(argv, '--video', DEFAULT_VIDEO_PATH));
  const metaPath = path.resolve(getCliValue(argv, '--meta', DEFAULT_META_PATH));
  const postedPath = path.resolve(getCliValue(argv, '--posted-file', DEFAULT_POSTED_PATH));
  const privacyStatus =
    getCliValue(argv, '--privacy', process.env.PRIVACY_STATUS || 'unlisted') === 'public'
      ? 'public'
      : 'unlisted';

  if (!fs.existsSync(videoPath) || !fs.existsSync(metaPath)) {
    throw new Error(`Missing rendered Short MP4 or metadata JSON at ${videoPath}`);
  }

  const meta = JSON.parse(fs.readFileSync(metaPath, 'utf-8'));
  const videoBuffer = fs.readFileSync(videoPath);

  const clientId = (process.env.YOUTUBE_CLIENT_ID || '').trim();
  const clientSecret = (process.env.YOUTUBE_CLIENT_SECRET || '').trim();
  const refreshToken = (process.env.YOUTUBE_REFRESH_TOKEN || '').trim();

  const accessToken = await refreshAccessToken({ clientId, clientSecret, refreshToken });
  const uploaded = await uploadVideoResumable({
    accessToken,
    videoBuffer,
    meta,
    privacyStatus,
  });

  const postedData = fs.existsSync(postedPath)
    ? JSON.parse(fs.readFileSync(postedPath, 'utf-8'))
    : { posted: [] };

  const updatedPosted = recordPostedAdvisory(postedData, {
    advisoryId: meta.advisoryId,
    youtubeVideoId: uploaded.id,
    privacyStatus,
    title: meta.title,
  });

  fs.writeFileSync(postedPath, `${JSON.stringify(updatedPosted, null, 2)}\n`, 'utf-8');
  console.log(
    `[youtube] Uploaded Short (${privacyStatus}): https://www.youtube.com/shorts/${uploaded.id} for advisory "${meta.advisoryId}".`,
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
    console.error('[youtube] Upload error:', err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
