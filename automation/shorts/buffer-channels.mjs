import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const BUFFER_GRAPHQL_URL = 'https://api.buffer.com';

const GET_ACCOUNT_ORGS_QUERY = `
  query GetBufferOrganizations {
    account {
      organizations {
        id
        name
      }
    }
  }
`.trim();

const GET_TOP_ORGS_FALLBACK_QUERY = `
  query GetOrganizationsFallback {
    organizations {
      id
      name
    }
  }
`.trim();

const GET_CHANNELS_QUERY = `
  query GetOrganizationChannels($input: ChannelsInput!) {
    channels(input: $input) {
      id
      name
      service
      descriptor
    }
  }
`.trim();

const GET_CHANNELS_NO_DESCRIPTOR_QUERY = `
  query GetOrganizationChannelsBasic($input: ChannelsInput!) {
    channels(input: $input) {
      id
      name
      service
    }
  }
`.trim();

async function postBufferGraphql({
  apiKey,
  query,
  variables,
  endpoint = BUFFER_GRAPHQL_URL,
  fetchImpl = fetch,
}) {
  const res = await fetchImpl(endpoint, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${apiKey}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(variables ? { query, variables } : { query }),
  });

  if (!res.ok) {
    throw new Error(`Buffer GraphQL request failed with HTTP ${res.status}`);
  }

  const payload = await res.json();
  if (Array.isArray(payload?.errors) && payload.errors.length > 0) {
    const messages = payload.errors.map((e) => e?.message || 'GraphQL error').join('; ');
    throw new Error(`Buffer GraphQL error: ${messages}`);
  }

  return payload?.data || {};
}

export async function fetchBufferChannels({
  apiKey,
  endpoint = BUFFER_GRAPHQL_URL,
  fetchImpl = fetch,
}) {
  if (!apiKey || !String(apiKey).trim()) {
    throw new Error('Missing BUFFER_API_KEY environment variable');
  }

  const cleanKey = String(apiKey).trim();
  let orgsData;
  try {
    orgsData = await postBufferGraphql({
      apiKey: cleanKey,
      query: GET_ACCOUNT_ORGS_QUERY,
      endpoint,
      fetchImpl,
    });
  } catch {
    orgsData = await postBufferGraphql({
      apiKey: cleanKey,
      query: GET_TOP_ORGS_FALLBACK_QUERY,
      endpoint,
      fetchImpl,
    });
  }

  const organizations = orgsData?.account?.organizations || orgsData?.organizations || [];
  if (!Array.isArray(organizations) || organizations.length === 0) {
    return [];
  }

  const discovered = [];
  for (const org of organizations) {
    if (!org?.id) continue;

    let channelData;
    try {
      channelData = await postBufferGraphql({
        apiKey: cleanKey,
        query: GET_CHANNELS_QUERY,
        variables: { input: { organizationId: org.id } },
        endpoint,
        fetchImpl,
      });
    } catch {
      channelData = await postBufferGraphql({
        apiKey: cleanKey,
        query: GET_CHANNELS_NO_DESCRIPTOR_QUERY,
        variables: { input: { organizationId: org.id } },
        endpoint,
        fetchImpl,
      });
    }

    const channels = Array.isArray(channelData?.channels) ? channelData.channels : [];
    for (const ch of channels) {
      discovered.push({
        organizationId: org.id,
        organizationName: org.name || 'Default Workspace',
        id: ch.id,
        name: ch.name || 'Unnamed Channel',
        service: ch.service || 'unknown',
        descriptor: ch.descriptor || '',
      });
    }
  }

  return discovered;
}

export function formatChannelSummary(channels) {
  if (!Array.isArray(channels) || channels.length === 0) {
    return 'No connected Buffer channels found for this API key.';
  }

  const lines = ['Connected Buffer Channels:', ''];
  for (const ch of channels) {
    const label = ch.descriptor ? `${ch.service} / ${ch.descriptor}` : ch.service;
    lines.push(`- [${label}] ${ch.name} (Workspace: ${ch.organizationName})`);
    lines.push(`  Channel ID: ${ch.id}`);
  }

  const tiktok = channels.find(
    (ch) =>
      String(ch.service).toLowerCase().includes('tiktok') ||
      String(ch.descriptor).toLowerCase().includes('tiktok'),
  );
  if (tiktok) {
    lines.push('');
    lines.push(`Copy this into GitHub Actions Secret BUFFER_TIKTOK_CHANNEL_ID:`);
    lines.push(`BUFFER_TIKTOK_CHANNEL_ID=${tiktok.id}`);
  }

  return lines.join('\n');
}

async function main() {
  const apiKey = (process.env.BUFFER_API_KEY || '').trim();
  if (!apiKey) {
    console.error(
      'Missing BUFFER_API_KEY. Generate a personal API key in Buffer -> Settings -> API, then run:\n' +
        '  BUFFER_API_KEY="your-key" node automation/shorts/buffer-channels.mjs',
    );
    process.exit(1);
  }

  const channels = await fetchBufferChannels({ apiKey });
  console.log(formatChannelSummary(channels));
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
    console.error('[buffer-channels] Error:', err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
