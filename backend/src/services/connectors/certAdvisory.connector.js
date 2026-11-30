import { fetchExternal } from './httpClient.js';

const CISA_ADVISORIES_RSS_URL = 'https://www.cisa.gov/cybersecurity-advisories/all.xml';
const CVE_REGEX = /\bCVE-\d{4}-\d{4,7}\b/gi;

export const connectorMeta = {
  id: 'cert-advisories',
  name: 'Public CERT Advisories',
  description: 'CISA public cybersecurity advisories & alerts RSS feed.',
  accessMode: 'public',
  envVar: null,
  isConfigured: () => true,
};

const extractTag = (xmlBlock, tagName) => {
  const match = xmlBlock.match(new RegExp(`<${tagName}[^>]*>([\\s\\S]*?)<\\/${tagName}>`, 'i'));
  if (!match) return '';
  return match[1]
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/\s+/g, ' ')
    .trim();
};

export const fetchAndNormalize = async ({ limit = 20 } = {}) => {
  const xmlText = await fetchExternal(connectorMeta.name, {
    method: 'GET',
    url: CISA_ADVISORIES_RSS_URL,
    headers: {
      Accept: 'application/rss+xml, application/xml, text/xml',
    },
    responseType: 'text',
  });

  const itemMatches = String(xmlText || '').match(/<item\b[\s\S]*?<\/item>/gi) || [];
  const slice = itemMatches.slice(0, limit);

  const threats = [];
  const indicators = [];
  const seenCves = new Set();

  for (const itemXml of slice) {
    const title = extractTag(itemXml, 'title');
    if (!title) continue;

    const link = extractTag(itemXml, 'link');
    const guid = extractTag(itemXml, 'guid') || link || title;
    const description = extractTag(itemXml, 'description').slice(0, 1000);
    const pubDateRaw = extractTag(itemXml, 'pubDate');
    const firstSeen = pubDateRaw ? new Date(pubDateRaw) : new Date();

    const combinedText = `${title} ${description}`;
    const cveMatches = combinedText.match(CVE_REGEX) || [];
    const severity = /critical|ransomware|actively exploited/i.test(combinedText) ? 'high' : 'medium';

    threats.push({
      title: `[CERT Advisory] ${title}`,
      description: `${description}${link ? ` (${link})` : ''}`.trim(),
      category: /ransomware/i.test(combinedText) ? 'ransomware' : 'vulnerability',
      severity,
      source: connectorMeta.name,
      externalId: guid,
      stixType: 'report',
      tags: ['cert', 'advisory', ...cveMatches.map((c) => c.toUpperCase())],
      firstSeen: Number.isNaN(firstSeen.getTime()) ? new Date() : firstSeen,
      lastSeen: new Date(),
      rawMetadata: { link, pubDate: pubDateRaw },
    });

    for (const cve of cveMatches) {
      const upperCve = cve.toUpperCase();
      if (seenCves.has(upperCve)) continue;
      seenCves.add(upperCve);

      indicators.push({
        value: upperCve,
        normalizedValue: upperCve.toLowerCase(),
        type: 'cve',
        confidence: 85,
        severity,
        sources: [connectorMeta.name],
        tags: ['cert-advisory'],
        isMalicious: true,
        relatedExternalId: guid,
        firstSeen: Number.isNaN(firstSeen.getTime()) ? new Date() : firstSeen,
        lastSeen: new Date(),
      });
    }
  }

  return {
    threats,
    indicators,
    threatActors: [],
    summary: `Fetched ${threats.length} public advisories and ${indicators.length} referenced CVEs from CISA CERT RSS.`,
  };
};
