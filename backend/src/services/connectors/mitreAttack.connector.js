import { fetchExternal } from './httpClient.js';

const MITRE_ENTERPRISE_URL =
  'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json';

export const connectorMeta = {
  id: 'mitre-attack',
  name: 'MITRE ATT&CK',
  description: 'Enterprise ATT&CK STIX 2.1 techniques and threat actor groups.',
  accessMode: 'public',
  envVar: null,
  isConfigured: () => true,
};

const getMitreExternalId = (stixObj) => {
  const ref = (stixObj.external_references || []).find(
    (r) => r.source_name === 'mitre-attack' && r.external_id
  );
  return ref ? ref.external_id : null;
};

const mapKillChainToCategory = (phases = []) => {
  const names = phases.map((p) => String(p.phase_name || '').toLowerCase());
  if (names.includes('command-and-control')) return 'c2';
  if (names.includes('reconnaissance')) return 'reconnaissance';
  if (names.includes('initial-access')) return 'phishing';
  return 'other';
};

export const fetchAndNormalize = async ({ limit = 20 } = {}) => {
  const payload = await fetchExternal(connectorMeta.name, {
    method: 'GET',
    url: MITRE_ENTERPRISE_URL,
    timeout: 45000,
  });

  const objects = Array.isArray(payload?.objects) ? payload.objects : [];
  const threats = [];
  const threatActors = [];
  const maxActors = Math.min(limit, 15);

  for (const obj of objects) {
    if (!obj || obj.revoked || obj.x_mitre_deprecated) continue;

    if (obj.type === 'attack-pattern' && threats.length < limit) {
      const mitreId = getMitreExternalId(obj);
      const phases = obj.kill_chain_phases || [];
      threats.push({
        title: mitreId ? `[${mitreId}] ${obj.name}` : obj.name,
        description: String(obj.description || '').slice(0, 1000),
        category: mapKillChainToCategory(phases),
        severity: 'medium',
        source: connectorMeta.name,
        externalId: mitreId || obj.id,
        stixType: 'attack-pattern',
        tags: phases.map((p) => p.phase_name).filter(Boolean),
        firstSeen: obj.created ? new Date(obj.created) : new Date(),
        lastSeen: obj.modified ? new Date(obj.modified) : new Date(),
        rawMetadata: {
          stixId: obj.id,
          platforms: obj.x_mitre_platforms || [],
        },
      });
    } else if (obj.type === 'intrusion-set' && threatActors.length < maxActors) {
      const mitreId = getMitreExternalId(obj);
      threatActors.push({
        name: obj.name,
        aliases: Array.isArray(obj.aliases) ? obj.aliases : [],
        mitreId,
        motivation: 'adversary-group',
        description: String(obj.description || '').slice(0, 1000),
        source: connectorMeta.name,
        stixType: 'threat-actor',
      });
    }

    if (threats.length >= limit && threatActors.length >= maxActors) {
      break;
    }
  }

  return {
    threats,
    indicators: [],
    threatActors,
    summary: `Fetched ${threats.length} attack patterns and ${threatActors.length} threat actors from MITRE ATT&CK STIX 2.1.`,
  };
};
