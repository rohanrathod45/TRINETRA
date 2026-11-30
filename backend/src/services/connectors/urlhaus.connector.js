import { fetchExternal } from './httpClient.js';

const URLHAUS_RECENT_URL = 'https://urlhaus-api.abuse.ch/v1/urls/recent/';
const IPV4_REGEX = /^(25[0-5]|2[0-4]\d|[01]?\d\d?)\.((25[0-5]|2[0-4]\d|[01]?\d\d?)\.){2}(25[0-5]|2[0-4]\d|[01]?\d\d?)$/;

export const connectorMeta = {
  id: 'urlhaus',
  name: 'URLhaus',
  description: 'abuse.ch URLhaus recent malicious URLs distributing malware.',
  accessMode: 'key-required',
  envVar: 'ABUSECH_AUTH_KEY',
  isConfigured: () => Boolean(process.env.ABUSECH_AUTH_KEY?.trim()),
};

export const fetchAndNormalize = async ({ limit = 25 } = {}) => {
  const authKey = process.env.ABUSECH_AUTH_KEY?.trim();

  const payload = await fetchExternal(connectorMeta.name, {
    method: 'GET',
    url: URLHAUS_RECENT_URL,
    headers: {
      'Auth-Key': authKey,
    },
  });

  const urls = Array.isArray(payload?.urls) ? payload.urls.slice(0, limit) : [];
  const threats = [];
  const indicators = [];

  for (const item of urls) {
    if (!item?.url) continue;

    const externalId = String(item.id || item.url);
    const isOnline = String(item.url_status || '').toLowerCase() === 'online';
    const severity = isOnline ? 'high' : 'medium';
    const tags = Array.isArray(item.tags) ? item.tags.filter(Boolean) : [];
    const firstSeen = item.date_added ? new Date(item.date_added) : new Date();

    threats.push({
      title: `[URLhaus] Malicious URL (${item.threat || 'malware_download'})`,
      description: `URL: ${item.url} | Status: ${item.url_status || 'unknown'} | Reporter: ${item.reporter || 'community'}`,
      category: 'malware',
      severity,
      source: connectorMeta.name,
      externalId,
      stixType: 'indicator',
      tags,
      firstSeen,
      lastSeen: new Date(),
      rawMetadata: {
        urlStatus: item.url_status,
        host: item.host,
        threat: item.threat,
      },
    });

    indicators.push({
      value: item.url,
      normalizedValue: String(item.url).trim().toLowerCase(),
      type: 'url',
      confidence: isOnline ? 90 : 75,
      severity,
      sources: [connectorMeta.name],
      tags,
      isMalicious: true,
      relatedExternalId: externalId,
      firstSeen,
      lastSeen: new Date(),
    });

    if (item.host) {
      const hostVal = String(item.host).trim().toLowerCase();
      indicators.push({
        value: hostVal,
        normalizedValue: hostVal,
        type: IPV4_REGEX.test(hostVal) ? 'ipv4' : 'domain',
        confidence: isOnline ? 85 : 70,
        severity,
        sources: [connectorMeta.name],
        tags,
        isMalicious: true,
        relatedExternalId: externalId,
        firstSeen,
        lastSeen: new Date(),
      });
    }
  }

  return {
    threats,
    indicators,
    threatActors: [],
    summary: `Fetched ${urls.length} recent malicious URL entries from URLhaus.`,
  };
};
