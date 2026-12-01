import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { fetchBufferChannels, formatChannelSummary } from './buffer-channels.mjs';
import {
  buildTikTokCaption,
  createBufferTikTokPost,
  parseCliArgs,
  recordTikTokPost,
  runTikTokCrossPost,
  uploadMp4ToCloudinary,
} from './upload-tiktok-buffer.mjs';
import { recordPostedAdvisory } from './upload-youtube.mjs';

describe('TikTok cross-posting via Buffer GraphQL API', () => {
  it('formats TikTok captions under 2000 chars, includes portscamwatch.com and 4-6 hashtags, and strips #Shorts', () => {
    const caption = buildTikTokCaption({
      title: 'GTA VI PC Port ClickFix Attack Warning #Shorts',
      description: [
        'GTA VI PC port hype is a gift to ClickFix attackers — Bitdefender (2026-11-26)',
        '',
        'Fake GitHub repositories direct users to paste an administrator PowerShell command fetching a likely infostealer payload from nkrnl[.]cfd.',
        '',
        'Defanged Indicators of Compromise (DO NOT VISIT / EXECUTE):',
        '- nkrnl[.]cfd',
        '',
        'Vendor Advisory: https://www.bitdefender.com/en-us/blog/hotforsecurity/gta-vi-pc-port-hype-is-a-gift-to-clickfix-attackers',
        'Verify suspicious domains, installers & SHA-256 hashes free (zero file uploads): https://portscamwatch.com/',
        '#GTA6 #Cybersecurity #MalwareAlert #Shorts',
      ].join('\n'),
      tags: ['GTA 6', 'ClickFix', 'Shorts'],
    });

    expect(caption.length).toBeLessThan(2000);
    expect(caption).toContain('portscamwatch.com');
    expect(caption).not.toMatch(/#shorts?\b/i);

    const hashtags = caption.match(/#[a-z0-9_]+/gi) || [];
    expect(hashtags.length).toBeGreaterThanOrEqual(4);
    expect(hashtags.length).toBeLessThanOrEqual(6);
    expect(hashtags).toContain('#gta6');
    expect(hashtags).toContain('#clickfix');

    // Enforces length ceiling even with huge input
    const longCaption = buildTikTokCaption({
      title: 'Alert #Shorts',
      description: 'word '.repeat(700),
    });
    expect(longCaption.length).toBeLessThanOrEqual(1900);
    expect(longCaption).toContain('portscamwatch.com');
  });

  it('parses CLI flags and validates shareNow vs addToQueue mode cleanly', () => {
    const def = parseCliArgs([]);
    expect(def.mode).toBe('addToQueue');
    expect(def.dryRun).toBe(false);

    const custom = parseCliArgs([
      '--video',
      'custom.mp4',
      '--meta',
      'custom.json',
      '--mode',
      'shareNow',
      '--dry-run',
    ]);
    expect(custom.mode).toBe('shareNow');
    expect(custom.dryRun).toBe(true);
    expect(path.basename(custom.videoPath)).toBe('custom.mp4');
  });

  it('uploads MP4 to Cloudinary multipart endpoint and handles Buffer GraphQL PostActionSuccess and MutationError', async () => {
    let seenUploadPreset = '';
    let seenGraphqlVars = null;
    let seenAuthHeader = '';

    const mockFetch = async (url, init) => {
      const target = String(url);
      if (target.includes('api.cloudinary.com/v1_1/demo-cloud/video/upload')) {
        expect(init?.method).toBe('POST');
        seenUploadPreset = init.body.get('upload_preset');
        return new Response(
          JSON.stringify({ secure_url: 'https://res.cloudinary.com/demo-cloud/video/upload/short.mp4' }),
          { status: 200 },
        );
      }

      if (target === 'https://api.buffer.com') {
        seenAuthHeader = init?.headers?.Authorization || '';
        const body = JSON.parse(init.body);
        seenGraphqlVars = body.variables;

        if (body.variables?.input?.channelId === 'bad-channel') {
          return new Response(
            JSON.stringify({
              data: {
                createPost: {
                  message: 'Channel quota exceeded or disconnected',
                },
              },
            }),
            { status: 200 },
          );
        }

        return new Response(
          JSON.stringify({
            data: {
              createPost: {
                post: {
                  id: 'buf_post_9988',
                  dueAt: '2026-12-01T16:00:00Z',
                },
              },
            },
          }),
          { status: 200 },
        );
      }

      return new Response('Not found', { status: 404 });
    };

    const secureUrl = await uploadMp4ToCloudinary({
      cloudName: 'demo-cloud',
      uploadPreset: 'unsigned_shorts',
      videoBuffer: Buffer.from('mp4bytes'),
      fetchImpl: mockFetch,
    });
    expect(secureUrl).toBe('https://res.cloudinary.com/demo-cloud/video/upload/short.mp4');
    expect(seenUploadPreset).toBe('unsigned_shorts');

    const created = await createBufferTikTokPost({
      apiKey: 'secret-buffer-token',
      channelId: 'tok-chan-123',
      caption: '⚠️ Test caption #gta6 #cybersecurity #pcgaming #malware',
      videoUrl: secureUrl,
      mode: 'addToQueue',
      fetchImpl: mockFetch,
    });
    expect(seenAuthHeader).toBe('Bearer secret-buffer-token');
    expect(seenGraphqlVars).toEqual({
      input: {
        channelId: 'tok-chan-123',
        text: '⚠️ Test caption #gta6 #cybersecurity #pcgaming #malware',
        schedulingType: 'automatic',
        mode: 'addToQueue',
        assets: [
          {
            video: {
              url: 'https://res.cloudinary.com/demo-cloud/video/upload/short.mp4',
              metadata: { thumbnailOffset: 1500 },
            },
          },
        ],
      },
    });
    expect(created).toEqual({ id: 'buf_post_9988', dueAt: '2026-12-01T16:00:00Z' });

    await expect(
      createBufferTikTokPost({
        apiKey: 'secret-buffer-token',
        channelId: 'bad-channel',
        caption: 'Alert',
        videoUrl: secureUrl,
        fetchImpl: mockFetch,
      }),
    ).rejects.toThrow(/Buffer MutationError: Channel quota exceeded or disconnected/);
  });

  it('discovers Buffer workspace channels and formats BUFFER_TIKTOK_CHANNEL_ID snippet', async () => {
    const mockFetch = async (_url, init) => {
      const parsed = JSON.parse(init.body);
      if (parsed.query.includes('organizations')) {
        return new Response(
          JSON.stringify({
            data: {
              account: {
                organizations: [{ id: 'org_1', name: 'PortScamWatch' }],
              },
            },
          }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({
          data: {
            channels: [
              { id: 'ch_yt', name: 'PortScamWatch YT', service: 'youtube', descriptor: 'YouTube Channel' },
              { id: 'ch_tt', name: '@portscamwatch', service: 'tiktok', descriptor: 'TikTok Business' },
            ],
          },
        }),
        { status: 200 },
      );
    };

    const channels = await fetchBufferChannels({ apiKey: 'test-key', fetchImpl: mockFetch });
    expect(channels).toHaveLength(2);
    const summary = formatChannelSummary(channels);
    expect(summary).toContain('BUFFER_TIKTOK_CHANNEL_ID=ch_tt');
  });

  it('skips cleanly when secrets/hosting are unset, records tiktokBufferPostId preserving YouTube fields, and avoids duplicate posts', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'portscamwatch-tiktok-test-'));
    try {
      const videoPath = path.join(tmpDir, 'short.mp4');
      const metaPath = path.join(tmpDir, 'metadata.json');
      const postedPath = path.join(tmpDir, 'posted-shorts.json');

      fs.writeFileSync(videoPath, Buffer.from('dummy-mp4'));
      fs.writeFileSync(
        metaPath,
        JSON.stringify({
          advisoryId: 'adv-test-1',
          title: 'Test GTA 6 Lure #Shorts',
          description: 'Mock warning about fake PC build installer.\nhttps://portscamwatch.com/',
          tags: ['GTA 6', 'Shorts'],
        }),
      );
      fs.writeFileSync(
        postedPath,
        JSON.stringify({
          posted: [
            {
              advisoryId: 'adv-test-1',
              youtubeVideoId: 'yt999',
              youtubeUrl: 'https://www.youtube.com/shorts/yt999',
              privacyStatus: 'unlisted',
              title: 'Test GTA 6 Lure #Shorts',
              postedAtUtc: '2026-12-01T01:00:00Z',
            },
          ],
        }),
      );

      let fetchCalls = 0;
      const countingFetch = async (url) => {
        fetchCalls += 1;
        if (String(url).includes('cloudinary.com')) {
          return new Response(
            JSON.stringify({ secure_url: 'https://res.cloudinary.com/demo/video/upload/test.mp4' }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({
            data: { createPost: { post: { id: 'buf_12345', dueAt: null } } },
          }),
          { status: 200 },
        );
      };

      // 1. Missing Buffer secrets -> clean skip, exitCode 0, zero network calls
      const missingBuffer = await runTikTokCrossPost({
        argv: ['--video', videoPath, '--meta', metaPath, '--posted-file', postedPath],
        env: {},
        fetchImpl: countingFetch,
      });
      expect(missingBuffer).toEqual({
        skipped: true,
        reason: 'missing_buffer_secrets',
        exitCode: 0,
      });
      expect(fetchCalls).toBe(0);

      // 2. Missing Cloudinary & --video-url -> clean skip, exitCode 0, zero network calls
      const missingHost = await runTikTokCrossPost({
        argv: ['--video', videoPath, '--meta', metaPath, '--posted-file', postedPath],
        env: { BUFFER_API_KEY: 'bkey', BUFFER_TIKTOK_CHANNEL_ID: 'ch_tt' },
        fetchImpl: countingFetch,
      });
      expect(missingHost).toEqual({
        skipped: true,
        reason: 'missing_video_host',
        exitCode: 0,
      });
      expect(fetchCalls).toBe(0);

      // 3. Dry run succeeds offline
      const dryRun = await runTikTokCrossPost({
        argv: ['--video', videoPath, '--meta', metaPath, '--posted-file', postedPath, '--dry-run'],
        env: {},
        fetchImpl: countingFetch,
      });
      expect(dryRun.dryRun).toBe(true);
      expect(dryRun.exitCode).toBe(0);
      expect(fetchCalls).toBe(0);

      // 4. Full run uploads via Cloudinary, calls Buffer createPost, updates posted-shorts.json
      const uploaded = await runTikTokCrossPost({
        argv: ['--video', videoPath, '--meta', metaPath, '--posted-file', postedPath, '--mode', 'shareNow'],
        env: {
          BUFFER_API_KEY: 'bkey',
          BUFFER_TIKTOK_CHANNEL_ID: 'ch_tt',
          CLOUDINARY_CLOUD_NAME: 'demo',
          CLOUDINARY_UPLOAD_PRESET: 'preset1',
        },
        fetchImpl: countingFetch,
      });
      expect(uploaded.skipped).toBe(false);
      expect(uploaded.postId).toBe('buf_12345');
      expect(fetchCalls).toBe(2);

      const saved = JSON.parse(fs.readFileSync(postedPath, 'utf-8'));
      expect(saved.posted).toHaveLength(1);
      expect(saved.posted[0].youtubeVideoId).toBe('yt999');
      expect(saved.posted[0].tiktokBufferPostId).toBe('buf_12345');
      expect(saved.posted[0].tiktokPostedAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);

      // Ensure YouTube updater also preserves TikTok fields if re-run
      const reMerged = recordPostedAdvisory(saved, {
        advisoryId: 'adv-test-1',
        youtubeVideoId: 'yt999',
        privacyStatus: 'public',
        title: 'Test GTA 6 Lure #Shorts',
      });
      expect(reMerged.posted[0].tiktokBufferPostId).toBe('buf_12345');

      // Also check recordTikTokPost when entry is new
      const standalone = recordTikTokPost({ posted: [] }, {
        advisoryId: 'adv-new',
        title: 'Alert',
        tiktokBufferPostId: 'buf_new',
      });
      expect(standalone.posted[0].tiktokBufferPostId).toBe('buf_new');

      // 5. Re-running same advisory skips duplicate TikTok upload cleanly
      const duplicate = await runTikTokCrossPost({
        argv: ['--video', videoPath, '--meta', metaPath, '--posted-file', postedPath],
        env: {
          BUFFER_API_KEY: 'bkey',
          BUFFER_TIKTOK_CHANNEL_ID: 'ch_tt',
          CLOUDINARY_CLOUD_NAME: 'demo',
          CLOUDINARY_UPLOAD_PRESET: 'preset1',
        },
        fetchImpl: countingFetch,
      });
      expect(duplicate).toEqual({
        skipped: true,
        reason: 'already_posted',
        exitCode: 0,
      });
      expect(fetchCalls).toBe(2);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
