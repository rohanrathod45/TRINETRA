import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import axios from 'axios';
import Indicator from '../models/Indicator.model.js';
import IntelligenceEvent from '../models/IntelligenceEvent.model.js';
import NetworkEvent from '../models/NetworkEvent.model.js';
import Threat from '../models/Threat.model.js';
import AppError from '../utils/AppError.js';
import { runThreatCorrelation } from './correlation.service.js';
import { fuseTargetRisk } from './fusion.service.js';
import { analyzeAndStoreFlows } from './networkAnalysis.service.js';

const HOSTNAME_REGEX = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/i;

const isPrivateOrReservedIpv4 = (ip) => {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a >= 224) return true;
  return false;
};

export const normalizeTargetDomain = (rawInput, options = {}) => {
  const { allowLocal = false } = options;
  let text = String(rawInput || '').trim().toLowerCase();
  if (!text) {
    throw new AppError(400, 'Please enter a domain name or URL (e.g. example.com).');
  }

  let scheme = 'https';
  let port = null;
  let host = text;

  text = text.replace(/^hxxps:\/\//i, 'https://').replace(/^hxxp:\/\//i, 'http://');
  if (text.includes('://')) {
    try {
      const parsed = new URL(text);
      scheme = parsed.protocol === 'http:' ? 'http' : 'https';
      host = parsed.hostname.toLowerCase();
      port = parsed.port ? Number(parsed.port) : null;
    } catch {
      throw new AppError(400, 'Invalid website URL or domain format.');
    }
  } else {
    const firstPart = text.split('/')[0];
    const [rawHost, rawPort] = firstPart.split(':');
    host = rawHost.toLowerCase();
    if (rawPort && /^\d{1,5}$/.test(rawPort)) {
      port = Number(rawPort);
      if (allowLocal) scheme = 'http';
    }
  }

  host = host.replace(/\.+$/, '');
  const isIp = Boolean(net.isIP(host));
  const isLocalHost = host === 'localhost' || host === '127.0.0.1';

  if (!isIp && !(allowLocal && isLocalHost) && !HOSTNAME_REGEX.test(host)) {
    throw new AppError(400, `Invalid domain format: '${rawInput}'. Example: example.com`);
  }

  if (port !== null && (port < 1 || port > 65535)) {
    throw new AppError(400, `Invalid port number: ${port}`);
  }

  // Keep exact 2-field signature when allowLocal is false for backward compatibility
  if (!allowLocal) {
    return { target: host, isIp };
  }

  const targetId = port ? `${host}:${port}` : host;
  return {
    target: targetId,
    host,
    port,
    scheme,
    isIp,
    isLocal: isLocalHost,
  };
};

const inspectDnsPassive = async (host, isIp, isLocal) => {
  if (isIp || isLocal) {
    return {
      a: [isLocal ? '127.0.0.1' : host],
      mx: [],
      ns: [],
      txt: [],
      spfPresent: false,
      dmarcPresent: false,
    };
  }

  const safeResolve = async (fn) => {
    try {
      return await fn();
    } catch {
      return [];
    }
  };

  const [a, mx, ns, txt, dmarcTxt] = await Promise.all([
    safeResolve(() => dns.resolve4(host)),
    safeResolve(() => dns.resolveMx(host)),
    safeResolve(() => dns.resolveNs(host)),
    safeResolve(() => dns.resolveTxt(host)),
    safeResolve(() => dns.resolveTxt(`_dmarc.${host}`)),
  ]);

  const flatTxt = txt.map((chunks) => chunks.join('')).slice(0, 10);
  const flatDmarc = dmarcTxt.map((chunks) => chunks.join('')).slice(0, 5);

  return {
    a,
    mx: mx.map((m) => `${m.exchange} (prio ${m.priority})`).slice(0, 6),
    ns: ns.slice(0, 6),
    txt: flatTxt,
    spfPresent: flatTxt.some((line) => line.toLowerCase().includes('v=spf1')),
    dmarcPresent: flatDmarc.some((line) => line.toLowerCase().includes('v=dmarc1')),
  };
};

const inspectTlsCertificate = (host, port = 443, scheme = 'https') =>
  new Promise((resolve) => {
    if (scheme === 'http') {
      resolve({
        available: false,
        error: 'Plain HTTP transport (no TLS/SSL encryption)',
      });
      return;
    }

    const timer = setTimeout(() => {
      resolve({ available: false, error: 'TLS handshake timed out' });
    }, 5000);

    try {
      const socket = tls.connect(
        {
          host,
          port: port || 443,
          servername: net.isIP(host) ? undefined : host,
          rejectUnauthorized: false,
        },
        () => {
          clearTimeout(timer);
          try {
            const cert = socket.getPeerCertificate();
            const authorized = socket.authorized;
            const validTo = cert?.valid_to ? new Date(cert.valid_to) : null;
            const daysRemaining = validTo
              ? Math.floor((validTo.getTime() - Date.now()) / (1000 * 60 * 60 * 24))
              : null;

            resolve({
              available: Boolean(cert && Object.keys(cert).length > 0),
              authorized,
              issuer: cert?.issuer?.O || cert?.issuer?.CN || 'Unknown',
              subject: cert?.subject?.CN || host,
              validFrom: cert?.valid_from || null,
              validTo: cert?.valid_to || null,
              daysRemaining,
              expired: typeof daysRemaining === 'number' ? daysRemaining < 0 : false,
              protocol: socket.getProtocol?.() || null,
            });
          } catch {
            resolve({ available: false, error: 'Unable to parse peer certificate' });
          } finally {
            socket.destroy();
          }
        }
      );

      socket.on('error', (err) => {
        clearTimeout(timer);
        resolve({ available: false, error: err.message });
      });
    } catch (err) {
      clearTimeout(timer);
      resolve({ available: false, error: err.message });
    }
  });

const inspectHttpSecurityHeaders = async (probeUrl) => {
  try {
    const res = await axios.head(probeUrl, {
      timeout: 5000,
      maxRedirects: 2,
      proxy: false,
      validateStatus: () => true,
      headers: { 'User-Agent': 'TRINETRA-Passive-Inspector/1.0' },
    });

    const headers = res.headers || {};
    const checks = [
      {
        header: 'strict-transport-security',
        label: 'HSTS (Strict-Transport-Security)',
        present: Boolean(headers['strict-transport-security']),
      },
      {
        header: 'content-security-policy',
        label: 'CSP (Content-Security-Policy)',
        present: Boolean(headers['content-security-policy']),
      },
      {
        header: 'x-frame-options',
        label: 'X-Frame-Options',
        present: Boolean(headers['x-frame-options']),
      },
      {
        header: 'x-content-type-options',
        label: 'X-Content-Type-Options',
        present: Boolean(headers['x-content-type-options']),
      },
      {
        header: 'referrer-policy',
        label: 'Referrer-Policy',
        present: Boolean(headers['referrer-policy']),
      },
    ];

    const serverHeader = headers.server || null;
    const poweredByHeader = headers['x-powered-by'] || null;
    const leakyBannerDetected = Boolean(
      (serverHeader && /\d/.test(serverHeader)) || poweredByHeader
    );

    const passedCount = checks.filter((c) => c.present).length;
    return {
      reachable: true,
      statusCode: res.status,
      serverHeader,
      poweredByHeader,
      leakyBannerDetected,
      checks,
      passedCount,
      totalChecks: checks.length,
    };
  } catch (err) {
    return {
      reachable: false,
      error: err.message,
      serverHeader: null,
      poweredByHeader: null,
      leakyBannerDetected: false,
      checks: [],
      passedCount: 0,
      totalChecks: 5,
    };
  }
};

const inspectRdapPassive = async (host, isIp, isLocal) => {
  if (isIp || isLocal) return { available: false };
  try {
    const res = await axios.get(`https://rdap.org/domain/${encodeURIComponent(host)}`, {
      timeout: 4500,
      headers: { Accept: 'application/rdap+json' },
    });
    const data = res.data || {};
    const events = Array.isArray(data.events) ? data.events : [];
    const created = events.find((e) => e.eventAction === 'registration')?.eventDate || null;
    const expires = events.find((e) => e.eventAction === 'expiration')?.eventDate || null;

    let registrar = null;
    for (const ent of data.entities || []) {
      if (Array.isArray(ent.roles) && ent.roles.includes('registrar')) {
        const fnField = ent.vcardArray?.[1]?.find((entry) => entry[0] === 'fn');
        registrar = fnField?.[3] || ent.handle || null;
        if (registrar) break;
      }
    }

    return {
      available: true,
      registrar,
      status: Array.isArray(data.status) ? data.status.slice(0, 4) : [],
      registeredAt: created,
      expiresAt: expires,
    };
  } catch {
    return { available: false };
  }
};

const inspectModeBExposedArtifacts = async (baseUrl) => {
  const exposedFindings = [];
  try {
    const robots = await axios.get(`${baseUrl}/robots.txt`, {
      timeout: 2500,
      proxy: false,
      validateStatus: () => true,
    });
    if (robots.status === 200 && typeof robots.data === 'string' && robots.data.includes('/admin-legacy')) {
      exposedFindings.push('/robots.txt discloses legacy paths (/admin-legacy/, /debug-info)');
    }
  } catch {
    // Non-fatal
  }

  try {
    const dbg = await axios.get(`${baseUrl}/debug-info`, {
      timeout: 2500,
      proxy: false,
      validateStatus: () => true,
    });
    if (dbg.status === 200 && dbg.data?.referencedSampleCve) {
      exposedFindings.push(
        `/debug-info leaks version '${dbg.data.simulatedServerVersion}' referencing ${dbg.data.referencedSampleCve}`
      );
    }
  } catch {
    // Non-fatal
  }
  return exposedFindings;
};

const seedModeBDemoSignals = async ({ targetId, isVulnerableProfile }) => {
  if (!isVulnerableProfile) {
    try {
      await analyzeAndStoreFlows({
        flows: [
          {
            srcIp: '10.0.1.15',
            dstIp: targetId,
            dstPort: 6001,
            protocol: 'HTTPS',
            connectionCount: 5,
            bytesSent: 1420,
            bytesReceived: 11800,
            uniqueDestinations: 1,
            failedConnections: 0,
            connectionDuration: 0.9,
            requestFrequency: 2.8,
          },
        ],
        datasetSource: 'mode-b-hardened-demo',
        isSimulated: true,
        save: true,
      });
    } catch {
      // Fallback if Python AI service is offline
      await NetworkEvent.create({
        srcIp: '10.0.1.15',
        dstIp: targetId,
        dstPort: 6001,
        protocol: 'HTTPS',
        connectionCount: 5,
        bytesSent: 1420,
        bytesReceived: 11800,
        isAnomaly: false,
        anomalyScore: 0.05,
        predictedLabel: 'Benign',
        classificationConfidence: 0.98,
        datasetSource: 'mode-b-hardened-demo',
        isSimulated: true,
      });
    }
    return;
  }

  // Vulnerable Mode B profile: link simulated CVE advisory + malicious IOC + ML attack flow + correlation
  const vulnThreat = await Threat.findOneAndUpdate(
    { source: 'mode-b-website-demo', externalId: 'CVE-2021-41773' },
    {
      $set: {
        title: `Apache 2.4.49 Outdated Banner & Misconfiguration Exposure (${targetId})`,
        description:
          'Simulated Mode B academic vulnerability scenario: missing security headers (0/5), verbose server banners, and legacy CVE-2021-41773 signature.',
        category: 'vulnerability',
        severity: 'critical',
        source: 'mode-b-website-demo',
        externalId: 'CVE-2021-41773',
        tags: [targetId, 'CVE-2021-41773', 'T1190', 'T1041'],
        lastSeen: new Date(),
      },
      $setOnInsert: { firstSeen: new Date() },
    },
    { upsert: true, returnDocument: 'after', setDefaultsOnInsert: true }
  ).lean();

  await Indicator.findOneAndUpdate(
    { normalizedValue: targetId.toLowerCase(), type: 'domain' },
    {
      $set: {
        value: targetId,
        normalizedValue: targetId.toLowerCase(),
        type: 'domain',
        severity: 'critical',
        confidence: 92,
        isMalicious: true,
        lastSeen: new Date(),
      },
      $addToSet: {
        sources: { $each: ['mode-b-website-demo', 'mode-b-telemetry'] },
        relatedThreats: vulnThreat._id,
      },
      $setOnInsert: { firstSeen: new Date() },
    },
    { upsert: true, returnDocument: 'after', setDefaultsOnInsert: true }
  );

  try {
    await analyzeAndStoreFlows({
      flows: [
        {
          srcIp: '198.51.100.205',
          dstIp: targetId,
          dstPort: 6002,
          protocol: 'HTTP',
          connectionCount: 195,
          bytesSent: 860000,
          bytesReceived: 950,
          uniqueDestinations: 1,
          failedConnections: 110,
          connectionDuration: 58.2,
          requestFrequency: 112.0,
        },
      ],
      datasetSource: 'mode-b-vulnerable-demo',
      isSimulated: true,
      save: true,
    });
  } catch {
    await NetworkEvent.create({
      srcIp: '198.51.100.205',
      dstIp: targetId,
      dstPort: 6002,
      protocol: 'HTTP',
      connectionCount: 195,
      bytesSent: 860000,
      bytesReceived: 950,
      failedConnections: 110,
      isAnomaly: true,
      anomalyScore: 0.91,
      predictedLabel: 'DataExfiltration',
      classificationConfidence: 0.96,
      datasetSource: 'mode-b-vulnerable-demo',
      isSimulated: true,
    });
  }

  await runThreatCorrelation({ windowHours: 24 });
};

/**
 * Runs passive intelligence inspection for Mode A (external website) or controlled Mode B analysis.
 */
export const analyzeWebsiteTarget = async ({
  target,
  mode = 'A',
  runFusion = true,
  includeDemoTelemetry = false,
  userId = null,
}) => {
  const cleanMode = mode === 'B' ? 'B' : 'A';
  const parsed = normalizeTargetDomain(target, { allowLocal: cleanMode === 'B' });
  const targetId = parsed.target;
  const host = parsed.host || parsed.target;
  const port = parsed.port || null;
  const scheme = parsed.scheme || 'https';
  const isLocal = Boolean(parsed.isLocal);

  if (cleanMode === 'A') {
    if (host === 'localhost' || host.endsWith('.local')) {
      throw new AppError(400, 'Mode A only permits public domains. Use Mode B for local demo targets.');
    }
    if (parsed.isIp && isPrivateOrReservedIpv4(host)) {
      throw new AppError(400, 'Mode A blocks private/loopback IP addresses to prevent SSRF.');
    }
  }

  const dnsInfo = await inspectDnsPassive(host, parsed.isIp, isLocal);

  if (cleanMode === 'A' && dnsInfo.a.some((ip) => isPrivateOrReservedIpv4(ip))) {
    throw new AppError(400, 'Target resolves to a private/loopback IP address and is blocked in Mode A.');
  }

  const probeUrl = port ? `${scheme}://${host}:${port}` : `${scheme}://${host}`;
  const [tlsInfo, httpHeaders, rdapInfo, modeBArtifacts] = await Promise.all([
    inspectTlsCertificate(host, port || 443, scheme),
    inspectHttpSecurityHeaders(probeUrl),
    inspectRdapPassive(host, parsed.isIp, isLocal),
    cleanMode === 'B' && isLocal ? inspectModeBExposedArtifacts(probeUrl) : Promise.resolve([]),
  ]);

  // Compute defensive hygiene posture (0–100)
  let postureScore = 0;
  if (isLocal && scheme === 'http') {
    const headerPts = httpHeaders.passedCount || 0;
    const noLeakPt = httpHeaders.leakyBannerDetected ? 0 : 1;
    postureScore = Math.round(((headerPts + noLeakPt) / 6) * 100);
  } else {
    let posturePoints = 0;
    const postureMax = 8;
    if (tlsInfo.available && !tlsInfo.expired) posturePoints += 2;
    if (tlsInfo.authorized) posturePoints += 1;
    if (dnsInfo.spfPresent) posturePoints += 1;
    if (dnsInfo.dmarcPresent) posturePoints += 1;
    posturePoints += Math.min(3, Math.round(((httpHeaders.passedCount || 0) / 5) * 3));
    postureScore = Math.round((posturePoints / postureMax) * 100);
  }

  const isVulnerableProfile =
    httpHeaders.passedCount === 0 || httpHeaders.leakyBannerDetected || modeBArtifacts.length > 0;

  if (cleanMode === 'B' && includeDemoTelemetry) {
    await seedModeBDemoSignals({ targetId, isVulnerableProfile });
  }

  // Upsert target domain + public IPs as Indicators (skip setting low if malicious already flagged)
  const observedIndicators = [];
  const candidates = [
    { value: targetId, type: parsed.isIp && !port ? 'ipv4' : 'domain' },
    ...(!isLocal ? dnsInfo.a.slice(0, 3).map((ip) => ({ value: ip, type: 'ipv4' })) : []),
  ];

  for (const item of candidates) {
    const doc = await Indicator.findOneAndUpdate(
      { normalizedValue: item.value.toLowerCase(), type: item.type },
      {
        $setOnInsert: {
          value: item.value,
          normalizedValue: item.value.toLowerCase(),
          type: item.type,
          confidence: 40,
          severity: 'low',
          isMalicious: false,
          firstSeen: new Date(),
        },
        $addToSet: { sources: cleanMode === 'B' ? 'mode-b-website-check' : 'mode-a-passive-check' },
        $set: { lastSeen: new Date() },
      },
      { upsert: true, returnDocument: 'after', setDefaultsOnInsert: true }
    ).lean();
    observedIndicators.push(doc);
  }

  const lookupTargets = [
    targetId.toLowerCase(),
    ...(!isLocal ? [host.toLowerCase(), ...dnsInfo.a.map((v) => v.toLowerCase())] : []),
  ];

  const [matchedFeedIndicators, matchedThreats, matchedFlows] = await Promise.all([
    Indicator.find({ normalizedValue: { $in: lookupTargets }, isMalicious: true }).limit(10).lean(),
    Threat.find({
      $or: [
        { title: new RegExp(targetId.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i') },
        { tags: { $in: lookupTargets } },
      ],
    })
      .limit(10)
      .lean(),
    NetworkEvent.find({
      $or: [{ srcIp: { $in: lookupTargets } }, { dstIp: { $in: lookupTargets } }],
    })
      .limit(10)
      .lean(),
  ]);

  const summaryText = `Mode ${cleanMode} check for ${targetId}: posture ${postureScore}%, HTTP headers ${
    httpHeaders.passedCount
  }/${httpHeaders.totalChecks}${httpHeaders.leakyBannerDetected ? ', leaky server banner exposed' : ''}, malicious IOC hits: ${
    matchedFeedIndicators.length
  }.`;

  const intelEvent = await IntelligenceEvent.create({
    mode: cleanMode,
    target: targetId,
    source: cleanMode === 'B' ? 'website-demo-inspector' : 'website-passive-inspector',
    status: 'completed',
    rawSummary: summaryText,
    extractedIndicators: observedIndicators.map((i) => i._id),
    metadata: {
      postureScore,
      dnsInfo,
      tlsInfo,
      httpHeaders,
      rdapInfo,
      modeBArtifacts,
      maliciousHits: matchedFeedIndicators.length,
      threatHits: matchedThreats.length,
    },
    createdBy: userId || null,
    eventTimestamp: new Date(),
  });

  let fusionResult = null;
  if (runFusion) {
    fusionResult = await fuseTargetRisk({
      target: targetId,
      mode: cleanMode,
      autoAlert: true,
      userId,
    });
  }

  return {
    target: targetId,
    mode: cleanMode,
    postureScore,
    dnsInfo,
    tlsInfo,
    httpHeaders,
    rdapInfo,
    modeBArtifacts,
    feedMatches: {
      maliciousIndicators: matchedFeedIndicators,
      relatedThreats: matchedThreats,
      networkEvents: matchedFlows,
    },
    observedIndicators,
    intelligenceEvent: intelEvent.toObject(),
    fusion: fusionResult,
  };
};

export const listWebsiteChecks = async ({ limit = 10 } = {}) => {
  const items = await IntelligenceEvent.find({
    source: { $in: ['website-passive-inspector', 'website-demo-inspector'] },
  })
    .sort({ eventTimestamp: -1 })
    .limit(Math.max(1, Math.min(30, Number(limit) || 10)))
    .lean();

  return items;
};
