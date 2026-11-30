import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  buildFallbackScriptAndMeta,
  pickNextAdvisory,
  polishWithGeminiIfAvailable,
  toSpokenIndicator,
} from './generate-short.mjs';
import {
  buildVideoInsertMetadata,
  recordPostedAdvisory,
  refreshAccessToken,
  uploadVideoResumable,
} from './upload-youtube.mjs';

const __filename = fileURLToPath(import.meta.url);
const ROOT = path.resolve(path.dirname(__filename), '../..');
const threatsData = JSON.parse(
  fs.readFileSync(path.join(ROOT, 'public/data/threats.json'), 'utf-8'),
);

describe('automated YouTube Shorts pipeline', () => {
  it('picks newest CRITICAL unposted advisory first and exits no-op when all are posted', () => {
    const firstPick = pickNextAdvisory(threatsData.threats, { posted: [] });
    expect(firstPick).not.toBeNull();
    expect(firstPick.severity).toBe('CRITICAL');
    expect(firstPick.advisoryDate).toBe('2026-11-26');

    const skipFirst = pickNextAdvisory(threatsData.threats, {
      posted: [{ advisoryId: firstPick.id }],
    });
    expect(skipFirst?.id).not.toBe(firstPick.id);

    const specific = pickNextAdvisory(
      threatsData.threats,
      { posted: [] },
      'huntress-gta6-zero-padded-iso-dcrat-ach-wiper-2026-09-09',
    );
    expect(specific?.vendorName).toBe('Huntress');

    const allPosted = {
      posted: threatsData.threats.map((t) => ({ advisoryId: t.id })),
    };
    expect(pickNextAdvisory(threatsData.threats, allPosted)).toBeNull();
  });

  it('builds valid spoken script, <=90 char #Shorts title, defanged description, and 8-12 tags cleanly without Gemini', async () => {
    expect(toSpokenIndicator('nkrnl[.]cfd')).toBe('nkrnl dot cfd');

    const advisory = pickNextAdvisory(threatsData.threats, { posted: [] });
    const meta = buildFallbackScriptAndMeta(advisory);

    expect(meta.title.length).toBeLessThanOrEqual(90);
    expect(meta.title).toContain('#Shorts');
    expect(meta.spokenScript).toContain('nkrnl dot cfd');
    expect(meta.spokenScript.toLowerCase()).toContain('portscamwatch dot com');
    expect(meta.description).toContain(advisory.advisoryUrl);
    expect(meta.description).toContain('nkrnl[.]cfd');
    expect(meta.tags.length).toBeGreaterThanOrEqual(8);
    expect(meta.tags.length).toBeLessThanOrEqual(12);

    // Gemini HTTP 429 falls back seamlessly to deterministic template
    const rateLimited = await polishWithGeminiIfAvailable(advisory, meta, {
      apiKey: 'dummy-test-key',
      fetchImpl: async () => new Response('Rate limited', { status: 429 }),
    });
    expect(rateLimited.usedGemini).toBe(false);
    expect(rateLimited.title).toBe(meta.title);

    // Valid Gemini JSON response polishes while preserving <=90 char #Shorts rule
    const polished = await polishWithGeminiIfAvailable(advisory, meta, {
      apiKey: 'dummy-test-key',
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            candidates: [
              {
                content: {
                  parts: [
                    {
                      text: JSON.stringify({
                        spokenScript:
                          'Wait—seen nkrnl dot cfd on GitHub claiming to be a GTA 6 PC port? Bitdefender warns it abuses ClickFix PowerShell lures to steal your browser cookies and logins. Do not run commands from random repositories. Check any suspicious domain or SHA-256 hash free at portscamwatch dot com.',
                        title: 'Warning: nkrnl.cfd Fake GTA 6 ClickFix Malware Alert',
                        description: 'Bitdefender documented this ClickFix campaign.',
                        tags: ['GTA 6', 'ClickFix', 'nkrnl.cfd', 'Bitdefender', 'Cybersecurity', 'Shorts'],
                      }),
                    },
                  ],
                },
              },
            ],
          }),
          { status: 200 },
        ),
    });
    expect(polished.usedGemini).toBe(true);
    expect(polished.title).toContain('#Shorts');
    expect(polished.title.length).toBeLessThanOrEqual(90);
  });

  it('builds YouTube Data API v3 upload payloads, mocks resumable upload, and tracks posted IDs cleanly', async () => {
    const payload = buildVideoInsertMetadata(
      { title: 'Alert #Shorts', description: 'Desc', tags: ['GTA 6'], categoryId: '28' },
      'unlisted',
    );
    expect(payload.snippet.categoryId).toBe('28');
    expect(payload.status.privacyStatus).toBe('unlisted');
    expect(payload.status.selfDeclaredMadeForKids).toBe(false);

    const mockFetch = async (url, init) => {
      if (String(url).includes('oauth2.googleapis.com/token')) {
        return new Response(JSON.stringify({ access_token: 'mock-access-token' }), { status: 200 });
      }
      if (init?.method === 'POST' && String(url).includes('uploadType=resumable')) {
        return new Response('', {
          status: 200,
          headers: { Location: 'https://upload.example.invalid/session-1' },
        });
      }
      if (init?.method === 'PUT') {
        return new Response(JSON.stringify({ id: 'ytVideo123' }), { status: 200 });
      }
      return new Response('Not found', { status: 404 });
    };

    const accessToken = await refreshAccessToken({
      clientId: 'cid',
      clientSecret: 'csec',
      refreshToken: 'rtok',
      fetchImpl: mockFetch,
    });
    expect(accessToken).toBe('mock-access-token');

    const res = await uploadVideoResumable({
      accessToken,
      videoBuffer: Buffer.from('mp4bytes'),
      meta: { title: 'Test #Shorts', description: 'Details', tags: ['GTA 6'] },
      privacyStatus: 'unlisted',
      fetchImpl: mockFetch,
    });
    expect(res.id).toBe('ytVideo123');

    const posted = recordPostedAdvisory(
      { posted: [{ advisoryId: 'old-id', youtubeVideoId: 'old' }] },
      {
        advisoryId: 'bitdefender-hotforsecurity-gta-vi-clickfix-nkrnl-2026-11-26',
        youtubeVideoId: 'ytVideo123',
        privacyStatus: 'unlisted',
        title: 'Test #Shorts',
      },
    );
    expect(posted.posted).toHaveLength(2);
    expect(posted.posted[1].youtubeUrl).toBe('https://www.youtube.com/shorts/ytVideo123');
  });
});
