import http from 'node:http';

const SECURE_PORT = Number(process.env.DEMO_SECURE_PORT || 6001);
const VULNERABLE_PORT = Number(process.env.DEMO_VULNERABLE_PORT || 6002);

const renderSiteHtml = ({
  badge,
  badgeClass,
  accentColor,
  title,
  subtitle,
  port,
  peerPort,
  peerLabel,
  postureLabel,
  findings,
  routesList,
}) => `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${title}</title>
  <style>
    * { box-sizing: border-box; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
    body { margin: 0; background: #020617; color: #e2e8f0; min-height: 100vh; padding: 32px 20px; }
    .wrap { max-width: 860px; margin: 0 auto; }
    .banner { border: 1px solid ${accentColor}55; background: ${accentColor}15; border-radius: 12px; padding: 14px 18px; margin-bottom: 24px; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; }
    .badge { display: inline-block; padding: 4px 12px; border-radius: 999px; font-size: 12px; font-weight: 700; letter-spacing: 0.04em; background: ${badgeClass}; color: #fff; }
    .card { background: #0f172a; border: 1px solid #1e293b; border-radius: 14px; padding: 24px; margin-bottom: 20px; }
    h1 { margin: 8px 0 6px; font-size: 26px; color: #f8fafc; }
    h2 { margin: 0 0 12px; font-size: 16px; color: #f8fafc; }
    p { margin: 0 0 12px; color: #94a3b8; line-height: 1.55; font-size: 14px; }
    ul { margin: 0; padding-left: 20px; color: #cbd5e1; font-size: 14px; line-height: 1.75; }
    code { background: #020617; border: 1px solid #334155; border-radius: 6px; padding: 2px 7px; font-size: 12px; color: #38bdf8; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin-top: 16px; }
    .stat { background: #020617; border: 1px solid #1e293b; border-radius: 10px; padding: 14px; }
    .stat-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: #64748b; }
    .stat-val { font-size: 20px; font-weight: 700; margin-top: 4px; color: ${accentColor}; }
    .links { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 14px; }
    a.btn { text-decoration: none; font-size: 13px; font-weight: 600; padding: 8px 14px; border-radius: 8px; border: 1px solid #334155; color: #e2e8f0; background: #1e293b; }
    a.btn:hover { border-color: #38bdf8; color: #38bdf8; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="banner">
      <div>
        <span class="badge">${badge}</span>
        <span style="margin-left:10px;font-size:13px;color:#cbd5e1;">Authorized TRINETRA Mode B Demo Target · Port <code>${port}</code></span>
      </div>
      <div class="links" style="margin-top:0;">
        <a class="btn" href="http://localhost:${peerPort}">${peerLabel} (:${peerPort})</a>
        <a class="btn" href="http://localhost:5173/website-intelligence">Open TRINETRA Analyzer</a>
      </div>
    </div>

    <div class="card">
      <h1>${title}</h1>
      <p>${subtitle}</p>
      <div class="grid">
        <div class="stat">
          <div class="stat-label">Target URL for Mode B</div>
          <div class="stat-val" style="font-size:15px;">http://localhost:${port}</div>
        </div>
        <div class="stat">
          <div class="stat-label">Configured Hygiene Profile</div>
          <div class="stat-val">${postureLabel}</div>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>Active Security Controls &amp; Intentional Findings</h2>
      <ul>
        ${findings.map((f) => `<li>${f}</li>`).join('\n        ')}
      </ul>
    </div>

    <div class="card">
      <h2>Inspectable Demo Endpoints</h2>
      <ul>
        ${routesList.map((r) => `<li><code>${r.path}</code> — ${r.desc}</li>`).join('\n        ')}
      </ul>
    </div>
  </div>
</body>
</html>`;

const SECURE_HEADERS = {
  'Content-Type': 'text/html; charset=utf-8',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'Content-Security-Policy': "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'",
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Cache-Control': 'no-store',
};

const createSecureServer = () =>
  http.createServer((req, res) => {
    if (req.url === '/health') {
      res.writeHead(200, {
        ...SECURE_HEADERS,
        'Content-Type': 'application/json',
      });
      res.end(JSON.stringify({ status: 'ok', profile: 'hardened-low-risk', port: SECURE_PORT }));
      return;
    }

    if (req.url === '/robots.txt') {
      res.writeHead(200, { ...SECURE_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('User-agent: *\nAllow: /\n');
      return;
    }

    const html = renderSiteHtml({
      badge: 'LOW VULNERABILITY · HARDENED',
      badgeClass: '#059669',
      accentColor: '#10b981',
      title: 'NovaTrust Secure Portal',
      subtitle:
        'Mode B reference website with defensive HTTP security headers enabled, suppressed server banners, and clean baseline traffic telemetry.',
      port: SECURE_PORT,
      peerPort: VULNERABLE_PORT,
      peerLabel: 'Switch to Vulnerable Site',
      postureLabel: '5/5 Headers Hardened',
      findings: [
        'HSTS (Strict-Transport-Security) enabled with max-age=31536000',
        'Content-Security-Policy (CSP) restricts scripts & prevents clickjacking',
        'X-Frame-Options: DENY & X-Content-Type-Options: nosniff enabled',
        'Referrer-Policy: strict-origin-when-cross-origin configured',
        'Server & X-Powered-By software version fingerprinting banners suppressed',
      ],
      routesList: [
        { path: '/', desc: 'Hardened portal homepage' },
        { path: '/health', desc: 'Clean JSON status check' },
        { path: '/robots.txt', desc: 'Clean crawler policy (no sensitive paths leaked)' },
      ],
    });

    res.writeHead(200, SECURE_HEADERS);
    res.end(req.method === 'HEAD' ? undefined : html);
  });

const createVulnerableServer = () =>
  http.createServer((req, res) => {
    // Deliberately leaks outdated server banners & omits ALL 5 security headers for Mode B demo
    const leakyHeaders = {
      Server: 'Apache/2.4.49 (Demo-Outdated)',
      'X-Powered-By': 'PHP/7.4.3-Legacy',
    };

    if (req.url === '/robots.txt') {
      res.writeHead(200, { ...leakyHeaders, 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(
        '# Simulated insecure robots.txt for academic demo\nUser-agent: *\nDisallow: /admin-legacy/\nDisallow: /debug-info\n'
      );
      return;
    }

    if (req.url === '/debug-info') {
      res.writeHead(200, { ...leakyHeaders, 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify(
          {
            demoNotice: 'Simulated non-sensitive debug payload for Mode B academic demo only',
            simulatedServerVersion: 'Apache/2.4.49',
            referencedSampleCve: 'CVE-2021-41773',
            securityHeadersPresent: 0,
          },
          null,
          2
        )
      );
      return;
    }

    const html = renderSiteHtml({
      badge: 'HIGH VULNERABILITY · MISCONFIGURED DEMO',
      badgeClass: '#e11d48',
      accentColor: '#f43f5e',
      title: 'LegacyShop Vulnerable Portal',
      subtitle:
        'Authorized Mode B demonstration target intentionally missing defensive HTTP headers, exposing legacy software banners, and simulating suspicious telemetry.',
      port: VULNERABLE_PORT,
      peerPort: SECURE_PORT,
      peerLabel: 'Switch to Hardened Site',
      postureLabel: '0/5 Headers + Legacy Banner',
      findings: [
        'Missing all 5 security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy)',
        'Exposes outdated software fingerprint headers: Server: Apache/2.4.49 & X-Powered-By: PHP/7.4.3-Legacy',
        'Simulated path/debug exposure (/robots.txt & /debug-info) referencing CVE-2021-41773',
        'Unencrypted plain HTTP transport without HTTPS/TLS certificate hardening',
        'Paired with Mode B simulated Scanning / DataExfiltration telemetry in TRINETRA',
      ],
      routesList: [
        { path: '/', desc: 'Misconfigured legacy portal homepage' },
        { path: '/robots.txt', desc: 'Simulated sensitive path disclosure (/admin-legacy/, /debug-info)' },
        { path: '/debug-info', desc: 'Simulated verbose JSON debug banner exposure (non-sensitive)' },
      ],
    });

    res.writeHead(200, { ...leakyHeaders, 'Content-Type': 'text/html; charset=utf-8' });
    res.end(req.method === 'HEAD' ? undefined : html);
  });

const secureServer = createSecureServer();
const vulnerableServer = createVulnerableServer();

secureServer.listen(SECURE_PORT, '127.0.0.1', () => {
  console.log(`[LOW RISK Demo Site]  Hardened Portal running  -> http://localhost:${SECURE_PORT}`);
});

vulnerableServer.listen(VULNERABLE_PORT, '127.0.0.1', () => {
  console.log(`[HIGH RISK Demo Site] Vulnerable Portal running -> http://localhost:${VULNERABLE_PORT}`);
});

const shutdown = () => {
  secureServer.close();
  vulnerableServer.close();
  process.exit(0);
};

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
