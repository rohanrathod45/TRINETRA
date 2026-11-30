import { fetchExternal } from './httpClient.js';

const NVD_API_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';

export const connectorMeta = {
  id: 'nvd',
  name: 'NVD',
  description: 'NIST National Vulnerability Database API v2 (recent CVEs & CVSS severity).',
  accessMode: 'optional-key',
  envVar: 'NVD_API_KEY',
  isConfigured: () => true,
};

const mapSeverity = (raw) => {
  const level = String(raw || '').toLowerCase();
  if (['low', 'medium', 'high', 'critical'].includes(level)) return level;
  return 'medium';
};

export const fetchAndNormalize = async ({ limit = 15 } = {}) => {
  const endDate = new Date();
  const startDate = new Date(endDate.getTime() - 7 * 24 * 60 * 60 * 1000);

  const headers = {};
  if (process.env.NVD_API_KEY?.trim()) {
    headers.apiKey = process.env.NVD_API_KEY.trim();
  }

  const payload = await fetchExternal(connectorMeta.name, {
    method: 'GET',
    url: NVD_API_URL,
    headers,
    params: {
      lastModStartDate: startDate.toISOString(),
      lastModEndDate: endDate.toISOString(),
      resultsPerPage: Math.min(limit, 50),
    },
  });

  const vulnerabilities = Array.isArray(payload?.vulnerabilities) ? payload.vulnerabilities : [];
  const threats = [];
  const indicators = [];

  for (const entry of vulnerabilities) {
    const cve = entry?.cve;
    if (!cve?.id) continue;

    const cveId = String(cve.id).trim().toUpperCase();
    const engDesc =
      cve.descriptions?.find((d) => d.lang === 'en')?.value ||
      cve.descriptions?.[0]?.value ||
      'No description available.';

    const cvssV31 = cve.metrics?.cvssMetricV31?.[0]?.cvssData;
    const cvssV30 = cve.metrics?.cvssMetricV30?.[0]?.cvssData;
    const cvssV2 = cve.metrics?.cvssMetricV2?.[0];
    const baseSeverity = cvssV31?.baseSeverity || cvssV30?.baseSeverity || cvssV2?.baseSeverity;
    const baseScore = cvssV31?.baseScore ?? cvssV30?.baseScore ?? cvssV2?.cvssData?.baseScore ?? null;
    const severity = mapSeverity(baseSeverity);

    const firstSeen = cve.published ? new Date(cve.published) : new Date();
    const lastSeen = cve.lastModified ? new Date(cve.lastModified) : new Date();

    threats.push({
      title: `[${cveId}] NVD Vulnerability (${severity.toUpperCase()})`,
      description: engDesc.slice(0, 1000),
      category: 'vulnerability',
      severity,
      source: connectorMeta.name,
      externalId: cveId,
      stixType: 'vulnerability',
      tags: ['nvd', cve.vulnStatus || 'cve'].filter(Boolean),
      firstSeen,
      lastSeen,
      rawMetadata: {
        cvssScore: baseScore,
        vulnStatus: cve.vulnStatus,
      },
    });

    indicators.push({
      value: cveId,
      normalizedValue: cveId.toLowerCase(),
      type: 'cve',
      confidence: baseScore !== null ? Math.min(95, Math.round(baseScore * 10)) : 75,
      severity,
      sources: [connectorMeta.name],
      tags: ['nvd', baseScore !== null ? `cvss:${baseScore}` : 'cve'],
      isMalicious: severity === 'high' || severity === 'critical',
      firstSeen,
      lastSeen,
    });
  }

  return {
    threats,
    indicators,
    threatActors: [],
    summary: `Fetched ${threats.length} recently modified CVEs from NVD API v2.`,
  };
};
