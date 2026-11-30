import { fetchExternal } from './httpClient.js';

const CISA_KEV_URL =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

export const connectorMeta = {
  id: 'cisa-kev',
  name: 'CISA KEV',
  description: 'CISA Known Exploited Vulnerabilities catalog (public JSON feed).',
  accessMode: 'public',
  envVar: null,
  isConfigured: () => true,
};

export const fetchAndNormalize = async ({ limit = 25 } = {}) => {
  const payload = await fetchExternal(connectorMeta.name, {
    method: 'GET',
    url: CISA_KEV_URL,
  });

  const vulnerabilities = Array.isArray(payload?.vulnerabilities) ? payload.vulnerabilities : [];
  const sorted = [...vulnerabilities].sort((a, b) =>
    String(b.dateAdded || '').localeCompare(String(a.dateAdded || ''))
  );
  const slice = sorted.slice(0, limit);

  const threats = [];
  const indicators = [];

  for (const item of slice) {
    if (!item?.cveID) continue;

    const cveId = String(item.cveID).trim().toUpperCase();
    const isRansomware = String(item.knownRansomwareCampaignUse || '').toLowerCase() === 'known';
    const severity = isRansomware ? 'critical' : 'high';
    const tags = [item.vendorProject, item.product, isRansomware ? 'ransomware' : 'exploited']
      .filter(Boolean)
      .map((t) => String(t).trim());
    const firstSeen = item.dateAdded ? new Date(item.dateAdded) : new Date();

    threats.push({
      title: `[${cveId}] ${item.vulnerabilityName || 'Known Exploited Vulnerability'}`,
      description: `${item.shortDescription || ''} Required action: ${item.requiredAction || 'Review advisory.'}`.trim(),
      category: isRansomware ? 'ransomware' : 'vulnerability',
      severity,
      source: connectorMeta.name,
      externalId: cveId,
      stixType: 'vulnerability',
      tags,
      firstSeen,
      lastSeen: new Date(),
      rawMetadata: {
        vendorProject: item.vendorProject,
        product: item.product,
        dueDate: item.dueDate,
        knownRansomwareCampaignUse: item.knownRansomwareCampaignUse,
      },
    });

    indicators.push({
      value: cveId,
      normalizedValue: cveId.toLowerCase(),
      type: 'cve',
      confidence: 95,
      severity,
      sources: [connectorMeta.name],
      tags,
      isMalicious: true,
      firstSeen,
      lastSeen: new Date(),
    });
  }

  return {
    threats,
    indicators,
    threatActors: [],
    summary: `Fetched ${slice.length} recent vulnerabilities from CISA KEV (catalog ${payload?.catalogVersion || 'latest'}).`,
  };
};
