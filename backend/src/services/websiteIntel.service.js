import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import axios from 'axios';
import Indicator from '../models/Indicator.model.js';
import IntelligenceEvent from '../models/IntelligenceEvent.model.js';
import Threat from '../models/Threat.model.js';
import NetworkEvent from '../models/NetworkEvent.model.js';
import AppError from '../utils/AppError.js';
import { fuseTargetRisk } from './fusion.service.js';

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

export const normalizeTargetDomain = (rawInput) => {
  let text = String(rawInput || '').trim().toLowerCase();
  if (!text) {
    throw new AppError(400, 'Please enter a domain name or URL (e.g. example.com).');
  }
  text = text.replace(/^hxxps?:\/\//i, 'https://');
  if (text.includes('://')) {
    try {
      text = new URL(text).hostname;
    } catch {
      throw new AppError(400, 'Invalid website URL or domain format.');
    }
  } else {
    text = text.split('/')[0].split(':')[0];
  }
  text = text.replace(/\.+$/, '');

  if (net.isIP(text)) {
    return { target: text, isIp: true };
  }
  if (!HOSTNAME_REGEX.test(text)) {
    throw new AppError(400, `Invalid domain format: '${rawInput}'. Example: example.com`);
  }
  return { target: text, isIp: false };
};

const inspectDnsPassive = async (domain, isIp) => {
  if (isIp) {
    return { a: [domain], mx: [], ns: [], txt: [], spfPresent: false, dmarcPresent: false };
  }

  const safeResolve = async (fn) => {
    try {
      return await fn();
    } catch {
      return [];
    }
  };

  const [a, mx, ns, txt, dmarcTxt] = await Promise.all([
    safeResolve(() => dns.resolve4(domain)),
    safeResolve(() => dns.resolveMx(domain)),
    safeResolve(() => dns.resolveNs(domain)),
    safeResolve(() => dns.resolveTxt(domain)),
    safeResolve(() => dns.resolveTxt(`_dmarc.${domain}`)),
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

const inspectTlsCertificate = (host) =>
  new Promise((resolve) => {
    const timer = setTimeout(() => {
      resolve({ available: false, error: 'TLS handshake timed out' });
    }, 5000);

    try {
      const socket = tls.connect(
        {
          host,
          port: 443,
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

const inspectHttpSecurityHeaders = async (host) => {
  const url = `https://${host}`;
  try {
    const res = await axios.head(url, {
      timeout: 5000,
      maxRedirects: 2,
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

    const passedCount = checks.filter((c) => c.present).length;
    return {
      reachable: true,
      statusCode: res.status,
      serverHeader: headers.server || null,
      checks,
      passedCount,
      totalChecks: checks.length,
    };
  } catch (err) {
    return {
      reachable: false,
      error: err.message,
      checks: [],
      passedCount: 0,
      totalChecks: 5,
    };
  }
};

const inspectRdapPassive = async (domain, isIp) => {
  if (isIp) return { available: false };
  try {
    const res = await axios.get(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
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

/**
 * Runs passive intelligence inspection for Mode A (external website) or controlled Mode B analysis.
 */
export const analyzeWebsiteTarget = async ({
  target,
  mode = 'A',
  runFusion = true,
  userId = null,
}) => {
  const cleanMode = mode === 'B' ? 'B' : 'A';
  const { target: cleanHost, isIp } = normalizeTargetDomain(target);

  if (cleanMode === 'A') {
    if (cleanHost === 'localhost' || cleanHost.endsWith('.local')) {
      throw new AppError(400, 'Mode A only permits public domains. Use Mode B for local demo targets.');
    }
    if (isIp && isPrivateOrReservedIpv4(cleanHost)) {
      throw new AppError(400, 'Mode A blocks private/loopback IP addresses to prevent SSRF.');
    }
  }

  const dnsInfo = await inspectDnsPassive(cleanHost, isIp);

  if (cleanMode === 'A' && dnsInfo.a.some((ip) => isPrivateOrReservedIpv4(ip))) {
    throw new AppError(400, 'Target resolves to a private/loopback IP address and is blocked in Mode A.');
  }

  const [tlsInfo, httpHeaders, rdapInfo] = await Promise.all([
    inspectTlsCertificate(cleanHost),
    inspectHttpSecurityHeaders(cleanHost),
    inspectRdapPassive(cleanHost, isIp),
  ]);

  // Upsert target domain + public resolved IPs as Indicators (non-malicious unless existing feed flagged them)
  const observedIndicators = [];
  const candidates = [
    { value: cleanHost, type: isIp ? 'ipv4' : 'domain' },
    ...dnsInfo.a.slice(0, 3).map((ip) => ({ value: ip, type: 'ipv4' })),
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

  // Check matches against existing stored Threats, Indicators & NetworkEvents
  const hostAndIpValues = [cleanHost, ...dnsInfo.a].map((v) => v.toLowerCase());
  const [matchedFeedIndicators, matchedThreats, matchedFlows] = await Promise.all([
    Indicator.find({ normalizedValue: { $in: hostAndIpValues }, isMalicious: true }).limit(10).lean(),
    Threat.find({
      $or: [
        { title: new RegExp(cleanHost.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i') },
        { tags: { $in: hostAndIpValues } },
      ],
    })
      .limit(10)
      .lean(),
    NetworkEvent.find({
      $or: [{ srcIp: { $in: hostAndIpValues } }, { dstIp: { $in: hostAndIpValues } }],
    })
      .limit(10)
      .lean(),
  ]);

  // Compute passive security posture score (0–100, higher = better defensive hygiene)
  let posturePoints = 0;
  const postureMax = 8;
  if (tlsInfo.available && !tlsInfo.expired) posturePoints += 2;
  if (tlsInfo.authorized) posturePoints += 1;
  if (dnsInfo.spfPresent) posturePoints += 1;
  if (dnsInfo.dmarcPresent) posturePoints += 1;
  posturePoints += Math.min(3, Math.round(((httpHeaders.passedCount || 0) / 5) * 3));
  const postureScore = Math.round((posturePoints / postureMax) * 100);

  const summaryText = `Mode ${cleanMode} passive check for ${cleanHost}: resolved ${dnsInfo.a.length} A record(s), TLS ${
    tlsInfo.available ? (tlsInfo.expired ? 'EXPIRED' : 'valid') : 'unavailable'
  }, HTTP headers ${httpHeaders.passedCount}/${httpHeaders.totalChecks}, malicious IOC hits: ${matchedFeedIndicators.length}.`;

  const intelEvent = await IntelligenceEvent.create({
    mode: cleanMode,
    target: cleanHost,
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
      maliciousHits: matchedFeedIndicators.length,
      threatHits: matchedThreats.length,
    },
    createdBy: userId || null,
    eventTimestamp: new Date(),
  });

  let fusionResult = null;
  if (runFusion) {
    fusionResult = await fuseTargetRisk({
      target: cleanHost,
      mode: cleanMode,
      autoAlert: true,
      userId,
    });
  }

  return {
    target: cleanHost,
    mode: cleanMode,
    postureScore,
    dnsInfo,
    tlsInfo,
    httpHeaders,
    rdapInfo,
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
