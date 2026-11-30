import crypto from 'node:crypto';
import http from 'node:http';
import { URL } from 'node:url';

const PORT = 3333;
const REDIRECT_URI = `http://localhost:${PORT}`;
const SCOPE = 'https://www.googleapis.com/auth/youtube.upload';

function getArg(name) {
  const idx = process.argv.indexOf(name);
  if (idx !== -1 && process.argv[idx + 1]) return process.argv[idx + 1];
  const prefix = `${name}=`;
  const eq = process.argv.find((a) => a.startsWith(prefix));
  return eq ? eq.slice(prefix.length) : '';
}

async function exchangeCodeForRefreshToken({ clientId, clientSecret, code }) {
  const body = new URLSearchParams({
    client_id: clientId,
    client_secret: clientSecret,
    code,
    grant_type: 'authorization_code',
    redirect_uri: REDIRECT_URI,
  });

  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(`Token exchange failed (HTTP ${res.status}): ${data?.error_description || data?.error || 'unknown'}`);
  }
  return data;
}

async function main() {
  const clientId = (getArg('--client-id') || process.env.YOUTUBE_CLIENT_ID || '').trim();
  const clientSecret = (getArg('--client-secret') || process.env.YOUTUBE_CLIENT_SECRET || '').trim();

  if (!clientId || !clientSecret) {
    console.error(
      'Missing credentials. Pass YOUTUBE_CLIENT_ID and YOUTUBE_CLIENT_SECRET via env or --client-id / --client-secret.',
    );
    process.exit(1);
  }

  const state = crypto.randomBytes(16).toString('hex');
  const authUrl = new URL('https://accounts.google.com/o/oauth2/v2/auth');
  authUrl.searchParams.set('client_id', clientId);
  authUrl.searchParams.set('redirect_uri', REDIRECT_URI);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('scope', SCOPE);
  authUrl.searchParams.set('access_type', 'offline');
  authUrl.searchParams.set('prompt', 'consent');
  authUrl.searchParams.set('state', state);

  console.log('\n=== PortScamWatch One-Time YouTube OAuth Setup ===');
  console.log(`Listening on ${REDIRECT_URI} for Google OAuth callback...\n`);
  console.log('1. Open this URL in your browser and authorize your YouTube brand/upload channel:\n');
  console.log(authUrl.toString());
  console.log('\n2. Waiting for callback...\n');

  const server = http.createServer(async (req, res) => {
    try {
      const reqUrl = new URL(req.url || '/', REDIRECT_URI);
      if (reqUrl.pathname === '/favicon.ico') {
        res.writeHead(204);
        res.end();
        return;
      }

      const returnedState = reqUrl.searchParams.get('state');
      const error = reqUrl.searchParams.get('error');
      const code = reqUrl.searchParams.get('code');

      if (error) {
        res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end(`Authorization failed: ${error}`);
        console.error(`OAuth returned error: ${error}`);
        server.close();
        process.exit(1);
      }

      if (!code || returnedState !== state) {
        res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Invalid or missing OAuth state/code.');
        return;
      }

      const tokens = await exchangeCodeForRefreshToken({ clientId, clientSecret, code });
      if (!tokens.refresh_token) {
        res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Google did not return a refresh_token. Revoke app access in myaccount.google.com/permissions and retry.');
        console.error(
          'No refresh_token returned. Ensure prompt=consent and revoke prior grant if retrying.',
        );
        server.close();
        process.exit(1);
      }

      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<h2>Success</h2><p>You may close this tab and return to your terminal.</p>');

      console.log('✅ OAuth successful! Save this secret in GitHub Settings -> Secrets -> Actions:');
      console.log('\nYOUTUBE_REFRESH_TOKEN=' + tokens.refresh_token);
      console.log(
        '\nReminder: Ensure your OAuth Consent Screen is set to "Published" (In production) so this refresh token does not expire after 7 days.\n',
      );
      server.close();
    } catch (err) {
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('OAuth token exchange error; check terminal.');
      console.error('OAuth exchange failed:', err instanceof Error ? err.message : String(err));
      server.close();
      process.exit(1);
    }
  });

  server.listen(PORT, '127.0.0.1');
}

main().catch((err) => {
  console.error('Fatal OAuth setup error:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
