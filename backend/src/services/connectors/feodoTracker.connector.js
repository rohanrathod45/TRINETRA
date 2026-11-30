import { fetchExternal } from './httpClient.js';

const FEODO_JSON_URL = 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json';

export const connectorMeta = {
  id: 'feodo-tracker',
  name: 'Feodo Tracker',
  description: 'abuse.ch Feodo Tracker active botnet C2 IP blocklist (public JSON feed).',
  accessMode: 'public',
  envVar: null,
  isConfigured: () => true,
};

export const fetchAndNormalize = async ({ limit = 25 } = {}) => {
  const payload = await fetchExternal(connectorMeta.name, {
    method: 'GET',
    url: FEODO_JSON_URL,
  });

  const entries = Array.isArray(payload) ? payload.slice(0, limit) : [];
  const threats = [];
  const indicators = [];

  for (const item of entries) {
    if (!item?.ip_address) continue;

    const ip = String(item.ip_address).trim();
    const isOnline = String(item.status || '').toLowerCase() === 'online';
    const severity = isOnline ? 'critical' : 'high';
    const malware = item.malware || 'Botnet C2';
    const externalId = `${ip}:${item.port || 0}`;
    const tags = [malware, item.country, 'botnet-c2'].filter(Boolean).map((t) => String(t).trim());
    const firstSeen = item.first_seen ? new Date(item.first_seen) : new Date();

    threats.push({
      title: `[Feodo] ${malware} C2 Server (${ip}:${item.port || '?'})`,
      description: `Status: ${item.status || 'unknown'} | ASN: ${item.as_name || item.as_number || 'N/A'} | Country: ${item.country || 'N/A'}`,
      category: 'c2',
      severity,
      source: connectorMeta.name,
      externalId,
      stixType: 'indicator',
      tags,
      firstSeen,
      lastSeen: item.last_online ? new Date(item.last_online) : new Date(),
      rawMetadata: {
        port: item.port,
        status: item.status,
        hostname: item.hostname,
        country: item.country,
      },
    });

    indicators.push({
      value: ip,
      normalizedValue: ip.toLowerCase(),
      type: 'ipv4',
      confidence: isOnline ? 92 : 80,
      severity,
      sources: [connectorMeta.name],
      tags,
      isMalicious: true,
      relatedExternalId: externalId,
      firstSeen,
      lastSeen: new Date(),
    });
  }

  return {
    threats,
    indicators,
    threatActors: [],
    summary: `Fetched ${entries.length} botnet C2 IP entries from Feodo Tracker.`,
  };
};
