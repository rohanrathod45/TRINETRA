import { Indicator, IntelligenceEvent, Threat } from '../models/index.js';
import AppError from '../utils/AppError.js';

export const SUPPORTED_IOC_TYPES = ['ipv4', 'domain', 'url', 'md5', 'sha1', 'sha256', 'cve'];

const IPV4_EXACT_REGEX =
  /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const DOMAIN_EXACT_REGEX = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/i;
const MD5_EXACT_REGEX = /^[a-f0-9]{32}$/i;
const SHA1_EXACT_REGEX = /^[a-f0-9]{40}$/i;
const SHA256_EXACT_REGEX = /^[a-f0-9]{64}$/i;
const CVE_EXACT_REGEX = /^CVE-(?:1999|20\d{2})-\d{4,7}$/i;

// Common file extensions that look like domain TLDs in threat advisories & logs
const FILE_EXTENSION_TLDS = new Set([
  'exe', 'dll', 'sys', 'bat', 'cmd', 'ps1', 'sh', 'py', 'js', 'mjs', 'cjs', 'ts', 'jsx', 'tsx',
  'json', 'xml', 'yaml', 'yml', 'csv', 'txt', 'log', 'md', 'pdf', 'doc', 'docx', 'xls', 'xlsx',
  'ppt', 'pptx', 'zip', 'tar', 'gz', 'tgz', 'rar', '7z', 'png', 'jpg', 'jpeg', 'gif', 'svg',
  'ico', 'html', 'htm', 'css', 'php', 'asp', 'aspx', 'jsp', 'jar', 'war', 'bin', 'iso', 'img',
  'msi', 'apk', 'elf', 'so', 'dylib', 'conf', 'cfg', 'ini', 'env', 'tmp', 'bak', 'old',
]);

/**
 * Safely refangs defanged cybersecurity indicators (e.g., hxxps://evil[.]com -> https://evil.com).
 */
export const refangText = (rawText = '') => {
  return String(rawText)
    .replace(/hxxps(?:\[:\]|:)\/\//gi, 'https://')
    .replace(/hxxp(?:\[:\]|:)\/\//gi, 'http://')
    .replace(/https\[:\]\/\//gi, 'https://')
    .replace(/http\[:\]\/\//gi, 'http://')
    .replace(/\[\.\]/g, '.')
    .replace(/\(\.\)/g, '.')
    .replace(/\{\.\}/g, '.')
    .replace(/\[:\]/g, ':');
};

/**
 * Validates and normalizes a single IOC value according to its declared type.
 */
export const validateIoc = (rawValue, type) => {
  if (!SUPPORTED_IOC_TYPES.includes(type)) {
    return { valid: false, reason: `Unsupported IOC type: ${type}` };
  }

  const refanged = refangText(String(rawValue || '').trim());
  if (!refanged) {
    return { valid: false, reason: 'Indicator value cannot be empty.' };
  }

  if (type === 'ipv4') {
    if (!IPV4_EXACT_REGEX.test(refanged)) {
      return { valid: false, reason: `Invalid IPv4 address: ${rawValue}` };
    }
    return { valid: true, value: refanged, normalizedValue: refanged };
  }

  if (type === 'md5') {
    if (!MD5_EXACT_REGEX.test(refanged)) {
      return { valid: false, reason: 'Invalid MD5 hash (expected 32 hex characters).' };
    }
    const lower = refanged.toLowerCase();
    return { valid: true, value: lower, normalizedValue: lower };
  }

  if (type === 'sha1') {
    if (!SHA1_EXACT_REGEX.test(refanged)) {
      return { valid: false, reason: 'Invalid SHA-1 hash (expected 40 hex characters).' };
    }
    const lower = refanged.toLowerCase();
    return { valid: true, value: lower, normalizedValue: lower };
  }

  if (type === 'sha256') {
    if (!SHA256_EXACT_REGEX.test(refanged)) {
      return { valid: false, reason: 'Invalid SHA-256 hash (expected 64 hex characters).' };
    }
    const lower = refanged.toLowerCase();
    return { valid: true, value: lower, normalizedValue: lower };
  }

  if (type === 'cve') {
    if (!CVE_EXACT_REGEX.test(refanged)) {
      return { valid: false, reason: `Invalid CVE identifier: ${rawValue}` };
    }
    const upper = refanged.toUpperCase();
    return { valid: true, value: upper, normalizedValue: upper.toLowerCase() };
  }

  if (type === 'domain') {
    const cleanDomain = refanged.replace(/\.+$/, '').toLowerCase();
    if (cleanDomain.length < 3 || cleanDomain.length > 253 || !DOMAIN_EXACT_REGEX.test(cleanDomain)) {
      return { valid: false, reason: `Invalid domain format: ${rawValue}` };
    }
    const tld = cleanDomain.split('.').pop();
    if (FILE_EXTENSION_TLDS.has(tld)) {
      return { valid: false, reason: `Ignored file extension pseudo-domain: ${cleanDomain}` };
    }
    return { valid: true, value: cleanDomain, normalizedValue: cleanDomain };
  }

  if (type === 'url') {
    let parsed;
    try {
      parsed = new URL(refanged);
    } catch {
      return { valid: false, reason: `Invalid URL format: ${rawValue}` };
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { valid: false, reason: 'Only http:// and https:// URLs are supported.' };
    }

    const host = parsed.hostname.toLowerCase();
    if (!IPV4_EXACT_REGEX.test(host) && !DOMAIN_EXACT_REGEX.test(host)) {
      return { valid: false, reason: `URL does not contain a valid host: ${rawValue}` };
    }

    let normalizedUrl = parsed.href;
    if (parsed.pathname === '/' && !parsed.search && !parsed.hash && normalizedUrl.endsWith('/')) {
      normalizedUrl = normalizedUrl.slice(0, -1);
    }
    return { valid: true, value: refanged, normalizedValue: normalizedUrl.toLowerCase(), host };
  }

  return { valid: false, reason: 'Unsupported IOC type.' };
};

/**
 * Extracts, validates, normalizes, and deduplicates all 7 IOC types from arbitrary text.
 */
export const extractIocsFromText = (
  rawText,
  { source = 'manual-extract', confidence = 70, severity = 'medium', isMalicious = false } = {}
) => {
  if (!rawText || typeof rawText !== 'string') {
    return [];
  }

  const text = refangText(rawText);
  const dedupMap = new Map();

  const addCandidate = (rawValue, type, overrideConfidence = confidence) => {
    const check = validateIoc(rawValue, type);
    if (!check.valid) return null;

    const key = `${type}:${check.normalizedValue}`;
    if (!dedupMap.has(key)) {
      dedupMap.set(key, {
        value: check.value,
        normalizedValue: check.normalizedValue,
        type,
        confidence: overrideConfidence,
        severity,
        sources: [source],
        tags: ['ioc-extracted'],
        isMalicious: Boolean(isMalicious),
      });
    }
    return check;
  };

  // 1. CVEs
  for (const match of text.match(/\bCVE-(?:1999|20\d{2})-\d{4,7}\b/gi) || []) {
    addCandidate(match, 'cve', Math.max(confidence, 85));
  }

  // 2. Hashes in strict length order so SHA-256 never matches SHA-1/MD5
  for (const match of text.match(/(?<![a-f0-9])[a-f0-9]{64}(?![a-f0-9])/gi) || []) {
    addCandidate(match, 'sha256', Math.max(confidence, 85));
  }
  for (const match of text.match(/(?<![a-f0-9])[a-f0-9]{40}(?![a-f0-9])/gi) || []) {
    addCandidate(match, 'sha1', Math.max(confidence, 80));
  }
  for (const match of text.match(/(?<![a-f0-9])[a-f0-9]{32}(?![a-f0-9])/gi) || []) {
    addCandidate(match, 'md5', Math.max(confidence, 75));
  }

  // 3. URLs (plus extract underlying host as domain/IPv4), then mask URLs before raw host scan
  let maskedText = text;
  const urlMatches = text.match(/\bhttps?:\/\/[^\s"'<>()[\]]+/gi) || [];
  for (const rawUrl of urlMatches) {
    const cleanedUrl = rawUrl.replace(/[.,;:!?)\]}]+$/, '');
    const urlCheck = addCandidate(cleanedUrl, 'url', confidence);
    if (urlCheck?.host) {
      addCandidate(urlCheck.host, IPV4_EXACT_REGEX.test(urlCheck.host) ? 'ipv4' : 'domain', confidence);
    }
    maskedText = maskedText.replace(rawUrl, ' ');
  }

  // 4. Standalone IPv4 addresses (skip version-prefixed strings like v1.2.3.4)
  for (const match of maskedText.match(/(?<![a-zA-Z\d.])(?:\d{1,3}\.){3}\d{1,3}(?![a-zA-Z\d.])/g) || []) {
    addCandidate(match, 'ipv4', confidence);
  }

  // 5. Standalone Domains (skipping email addresses and common file extensions)
  for (const match of maskedText.match(/(?<![a-zA-Z0-9@._-])(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}(?![a-zA-Z0-9._-])/g) || []) {
    addCandidate(match, 'domain', confidence);
  }

  return Array.from(dedupMap.values());
};

export const persistExtractedIocs = async (extractedList, { relatedThreatId = null } = {}) => {
  let inserted = 0;
  let updated = 0;
  const indicatorIds = [];
  const savedDocs = [];

  for (const item of extractedList) {
    const existing = await Indicator.findOne({
      normalizedValue: item.normalizedValue,
      type: item.type,
    });

    if (existing) {
      existing.sources = [...new Set([...(existing.sources || []), ...(item.sources || [])])];
      existing.tags = [...new Set([...(existing.tags || []), ...(item.tags || [])])];
      existing.confidence = Math.max(existing.confidence || 0, item.confidence || 50);
      existing.isMalicious = existing.isMalicious || Boolean(item.isMalicious);
      existing.lastSeen = new Date();
      if (relatedThreatId && !existing.relatedThreats.some((id) => id.equals(relatedThreatId))) {
        existing.relatedThreats.push(relatedThreatId);
      }
      await existing.save();
      updated += 1;
      indicatorIds.push(existing._id);
      savedDocs.push(existing);
    } else {
      const created = await Indicator.create({
        ...item,
        firstSeen: new Date(),
        lastSeen: new Date(),
        relatedThreats: relatedThreatId ? [relatedThreatId] : [],
      });
      inserted += 1;
      indicatorIds.push(created._id);
      savedDocs.push(created);
    }
  }

  return { inserted, updated, indicatorIds, savedDocs };
};

/**
 * Extracts IOCs from supplied text and optionally persists them + an IntelligenceEvent.
 */
export const extractAndPersistFromText = async ({
  text,
  source = 'manual-text-extract',
  target = 'raw-intelligence-text',
  confidence = 75,
  severity = 'medium',
  isMalicious = false,
  save = true,
  userId = null,
}) => {
  if (!text || typeof text !== 'string' || text.trim().length < 3) {
    throw new AppError(400, 'Please provide valid text to extract IOCs from.');
  }

  const extracted = extractIocsFromText(text, { source, confidence, severity, isMalicious });

  if (!save) {
    return {
      saved: false,
      extractedCount: extracted.length,
      extracted,
      persistence: { inserted: 0, updated: 0 },
    };
  }

  const persistence = await persistExtractedIocs(extracted);

  const event = await IntelligenceEvent.create({
    mode: 'A',
    target: target.trim(),
    source,
    status: 'completed',
    rawSummary: `Extracted ${extracted.length} unique IOCs from submitted intelligence text.`,
    extractedIndicators: persistence.indicatorIds,
    metadata: {
      extractedCount: extracted.length,
      inserted: persistence.inserted,
      updated: persistence.updated,
    },
    createdBy: userId,
    eventTimestamp: new Date(),
  });

  return {
    saved: true,
    extractedCount: extracted.length,
    extracted,
    persistence: {
      inserted: persistence.inserted,
      updated: persistence.updated,
    },
    eventId: event._id,
  };
};

/**
 * Scans stored Threat records in MongoDB to extract and link embedded IOCs.
 */
export const extractIocsFromStoredThreats = async ({ limit = 50 } = {}) => {
  const safeLimit = Math.min(Math.max(Number.parseInt(limit, 10) || 50, 1), 200);
  const threats = await Threat.find().sort({ createdAt: -1 }).limit(safeLimit).lean();

  let totalExtracted = 0;
  let totalInserted = 0;
  let totalUpdated = 0;

  for (const threat of threats) {
    const combinedText = `${threat.title || ''}\n${threat.description || ''}`;
    const extracted = extractIocsFromText(combinedText, {
      source: threat.source || 'stored-threat',
      confidence: threat.severity === 'critical' ? 90 : threat.severity === 'high' ? 80 : 65,
      severity: threat.severity || 'medium',
      isMalicious: threat.severity === 'high' || threat.severity === 'critical',
    });

    if (extracted.length > 0) {
      const res = await persistExtractedIocs(extracted, { relatedThreatId: threat._id });
      totalExtracted += extracted.length;
      totalInserted += res.inserted;
      totalUpdated += res.updated;
    }
  }

  return {
    threatsScanned: threats.length,
    totalExtracted,
    inserted: totalInserted,
    updated: totalUpdated,
  };
};
