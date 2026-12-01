# Automated GitHub Actions YouTube Shorts Setup

Zero-cost vertical video generator (`edge-tts` + `ffmpeg` + YouTube Data API v3) turning unposted advisories in `public/data/threats.json` into 1080×1920 Shorts every **Tuesday & Friday at 15:00 UTC**. Rendered MP4s stay in the gitignored `automation/shorts/out/` directory and are uploaded as GitHub Actions Artifacts on every run.

## 5-Step One-Time Setup

1. **Create OAuth Credentials in Google Cloud Console:** Enable the **YouTube Data API v3** in a Google Cloud project, create an OAuth Client ID (Desktop App or Web Application), and add `http://localhost:3333` as an Authorized Redirect URI.
2. **Publish the OAuth Consent Screen:** Under **OAuth consent screen**, click **"Publish App"** (status **In production**). *(Critical: keeping an app in "Testing" mode causes Google OAuth refresh tokens to expire automatically every 7 days.)*
3. **Generate `YOUTUBE_REFRESH_TOKEN` Locally Once:** Run the loopback helper below and sign in with the Google account managing your YouTube channel:
   ```bash
   YOUTUBE_CLIENT_ID="your-client-id" YOUTUBE_CLIENT_SECRET="your-client-secret" node automation/shorts/youtube-auth.mjs
   ```
4. **Add GitHub Repository Secrets:** In **Settings → Secrets and variables → Actions**, add:
   - `YOUTUBE_CLIENT_ID`
   - `YOUTUBE_CLIENT_SECRET`
   - `YOUTUBE_REFRESH_TOKEN`
   - *(Optional)* `GEMINI_API_KEY` — polishes spoken hooks cleanly using Google AI Studio's free tier; falls back deterministically to the built-in template if unset.
5. **Preview Safely Before Auto-Publishing:** Run **Actions → Automated YouTube Shorts → Run workflow** with `dry_run: true` first to download and inspect the generated `short.mp4` artifact. When ready, run one manual `dry_run: false` + `privacy_status: unlisted` test upload before letting scheduled Tuesday/Friday runs publish automatically (`public`, or override via Actions repository variable `SHORTS_PRIVACY_STATUS`).

## Optional 4-Step TikTok Cross-Posting (Buffer Free API + Cloudinary)

Each live run (`dry_run: false`) can automatically queue a TikTok copy of `short.mp4` via Buffer's GraphQL API (`https://api.buffer.com`). This step is completely **optional and non-blocking**—if Buffer or Cloudinary secrets are absent (or if an API call fails), the YouTube Shorts upload and `posted-shorts.json` commit still succeed cleanly.

1. **Connect TikTok in Buffer & Generate an API Key:** Link your TikTok channel to Buffer's free plan and create a personal API key in Buffer (**Settings → API**).
2. **Discover Your `BUFFER_TIKTOK_CHANNEL_ID`:** Run the one-time lookup helper locally to list your workspace channels and print your exact TikTok channel ID:
   ```bash
   BUFFER_API_KEY="your-buffer-api-key" node automation/shorts/buffer-channels.mjs
   ```
3. **Create a Free Unsigned Cloudinary Video Preset:** Buffer's GraphQL API requires a direct public `https://` MP4 URL. On Cloudinary's free tier, note your **Cloud name** and create an **Unsigned** upload preset (**Settings → Upload → Add upload preset → Signing Mode: Unsigned**).
4. **Add 4 Optional GitHub Actions Secrets:** In **Settings → Secrets and variables → Actions**, add:
   - `BUFFER_API_KEY`
   - `BUFFER_TIKTOK_CHANNEL_ID`
   - `CLOUDINARY_CLOUD_NAME`
   - `CLOUDINARY_UPLOAD_PRESET`

## Optional Custom Background Music

Drop royalty-free `.mp3` tracks into `automation/shorts/music/`. If no `.mp3` files are present, `render-short.py` synthesizes a low-volume ambient synth bed cleanly via `ffmpeg`.
