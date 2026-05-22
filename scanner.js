/**
 * WordPress-focused security scanner.
 * Use only on sites you own or have explicit permission to test.
 */

const FETCH_TIMEOUT_MS = 12000;
const MAX_PAGES = 40;
const MAX_DEPTH = 2;

const BACKDOOR_PATHS = [
  '/wp-content/uploads/shell.php',
  '/wp-content/uploads/temp.php',
  '/wp-content/uploads/cache.php',
  '/wp-content/uploads/backup.php',
  '/wp-content/uploads/wp-login.php',
  '/wp-content/uploads/index.php',
  '/wp-includes/wp-class.php',
  '/wp-includes/wp-tmp.php',
  '/wp-includes/class-wp.php',
  '/wp-content/plugins/hello.php',
  '/wp-content/themes/twenty/twenty.php',
  '/wp-content/mu-plugins/db.php',
  '/wp-content/mu-plugins/0.php',
  '/wp-content/backdoor.php',
  '/wp-content/shell.php',
  '/wp-content/1.php',
  '/wp-content/a.php',
  '/wp-content/cache/supercache.php',
  '/wp-admin/includes/class-wp-media-list-data.php',
  '/xmlrpc.php',
];

const BACKDOOR_PATTERNS = [
  { id: 'eval_base64', label: 'eval(base64_decode(...))', regex: /eval\s*\(\s*base64_decode/i },
  { id: 'gzinflate', label: 'gzinflate / str_rot13 obfuscation', regex: /gzinflate\s*\(|str_rot13\s*\(/i },
  { id: 'shell_exec', label: 'shell execution functions', regex: /\b(shell_exec|passthru|system|proc_open|popen)\s*\(/i },
  { id: 'assert_post', label: 'assert on POST/GET', regex: /assert\s*\(\s*\$_(GET|POST|REQUEST)/i },
  { id: 'preg_replace_e', label: 'preg_replace /e modifier', regex: /preg_replace\s*\([^)]*\/e/i },
  { id: 'create_function', label: 'create_function (deprecated, abused)', regex: /create_function\s*\(/i },
  { id: 'file_put_contents', label: 'dynamic file write', regex: /file_put_contents\s*\([^,]+,\s*\$_(GET|POST|REQUEST)/i },
  { id: 'c99_r57', label: 'known shell names (c99, r57, FilesMan)', regex: /\b(c99shell|r57shell|FilesMan|WSO\s*2\.|b374k)\b/i },
  { id: 'wp_fake_include', label: 'fake WordPress include path', regex: /wp-includes\/[^"'\s]+\.php['"]\s*;\s*@/i },
];

const WP_PROBE_PATHS = [
  '/wp-login.php',
  '/wp-admin/',
  '/wp-json/wp/v2/users',
  '/wp-json/',
  '/readme.html',
  '/license.txt',
  '/wp-config.php.bak',
  '/wp-config.php.old',
  '/wp-config.txt',
  '/.env',
  '/debug.log',
  '/wp-content/debug.log',
];

const XSS_PROBE_PARAMS = [
  { path: '/', param: 's', value: '<script>wpsec_xss_probe</script>' },
  { path: '/', param: 'q', value: '"><img src=x onerror=wpsec_xss_probe>' },
  { path: '/wp-login.php', param: 'redirect_to', value: 'javascript:wpsec_xss_probe' },
  { path: '/?author=1', param: '', value: '' },
];

function normalizeUrl(input) {
  let u = input.trim();
  if (!/^https?:\/\//i.test(u)) u = 'https://' + u;
  const parsed = new URL(u);
  parsed.hash = '';
  if (!parsed.pathname.endsWith('/')) {
    const last = parsed.pathname.split('/').pop() || '';
    if (!last.includes('.')) parsed.pathname += '/';
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, '') || parsed.origin;
}

function sameOrigin(baseUrl, href) {
  try {
    const base = new URL(baseUrl);
    const target = new URL(href, baseUrl);
    return target.origin === base.origin;
  } catch {
    return false;
  }
}

function resolveUrl(baseUrl, href) {
  try {
    return new URL(href, baseUrl).href;
  } catch {
    return null;
  }
}

async function fetchWithTimeout(url, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      ...options,
      signal: controller.signal,
      headers: {
        'User-Agent': 'WP-Security-Scanner/1.0 (authorized security audit)',
        Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        ...(options.headers || {}),
      },
      redirect: 'follow',
    });
    const contentType = res.headers.get('content-type') || '';
    const text = contentType.includes('text') || contentType.includes('json') || contentType.includes('xml')
      ? await res.text()
      : '';
    const headers = Object.fromEntries(res.headers);
    if (typeof res.headers.getSetCookie === 'function') {
      const cookies = res.headers.getSetCookie();
      if (cookies.length) headers['set-cookie'] = cookies.join('; ');
    }
    return { ok: res.ok, status: res.status, url: res.url, headers, body: text };
  } catch (err) {
    return { ok: false, status: 0, url, error: err.message, body: '' };
  } finally {
    clearTimeout(timer);
  }
}

function extractLinks(html, baseUrl) {
  const links = new Set();
  const re = /href\s*=\s*["']([^"']+)["']/gi;
  let m;
  while ((m = re.exec(html)) !== null) {
    const href = m[1].split('#')[0].trim();
    if (!href || href.startsWith('mailto:') || href.startsWith('javascript:')) continue;
    const abs = resolveUrl(baseUrl, href);
    if (abs && sameOrigin(baseUrl, abs)) links.add(abs);
  }
  return [...links];
}

function detectWordPress(html, headers) {
  const signals = [];
  if (/wp-content|wp-includes|wordpress/i.test(html)) signals.push('HTML references wp-content/wp-includes');
  if (/name=["']generator["'][^>]*wordpress/i.test(html)) signals.push('WordPress generator meta');
  if (/\/wp-json\//i.test(html)) signals.push('wp-json link in page');
  const powered = headers['x-powered-by'] || '';
  if (/wordpress/i.test(powered)) signals.push('X-Powered-By mentions WordPress');
  return { isWordPress: signals.length > 0, signals };
}

function scanBodyForBackdoors(body, url) {
  const hits = [];
  for (const p of BACKDOOR_PATTERNS) {
    if (p.regex.test(body)) hits.push({ type: 'pattern', id: p.id, label: p.label, url });
  }
  return hits;
}

function parseRobotsTxt(text, baseUrl) {
  const findings = [];
  const disallows = [];
  const allows = [];
  const lines = text.split('\n');
  let currentAgent = '*';

  for (const raw of lines) {
    const line = raw.split('#')[0].trim();
    if (!line) continue;
    const [key, ...rest] = line.split(':');
    const value = rest.join(':').trim();
    const k = key.toLowerCase();

    if (k === 'user-agent') currentAgent = value || '*';
    if (k === 'disallow' && value) disallows.push({ agent: currentAgent, path: value });
    if (k === 'allow' && value) allows.push({ agent: currentAgent, path: value });
    if (k === 'sitemap' && value) findings.push({ severity: 'info', message: `Sitemap: ${value}` });
  }

  const sensitive = [
    '/wp-admin',
    '/wp-login',
    '/wp-includes',
    '/wp-content/uploads',
    '/.git',
    '/backup',
    '/config',
  ];

  for (const d of disallows) {
    for (const s of sensitive) {
      if (d.path.includes(s)) {
        findings.push({
          severity: 'medium',
          message: `robots.txt hides sensitive path (${d.agent}): Disallow: ${d.path}`,
        });
      }
    }
    if (d.path === '/' || d.path === '/*') {
      findings.push({
        severity: 'info',
        message: `Full site disallow for ${d.agent}: ${d.path}`,
      });
    }
  }

  const wpAdminHidden = disallows.some((d) => d.path.includes('wp-admin') || d.path.includes('wp-login'));
  if (!wpAdminHidden) {
    findings.push({
      severity: 'low',
      message: 'wp-admin / wp-login not listed in Disallow (login may be discoverable via robots; this is normal for many sites)',
    });
  }

  return { disallows, allows, findings };
}

async function checkPathExists(baseUrl, path) {
  const url = resolveUrl(baseUrl, path);
  const res = await fetchWithTimeout(url, { method: 'GET' });
  const suspicious =
    res.ok &&
    res.status === 200 &&
    (path.endsWith('.php') || path.includes('uploads')) &&
    (res.body.length > 50 || /<\?php/i.test(res.body));
  return {
    path,
    url: res.url,
    status: res.status,
    exists: res.status > 0 && res.status < 500,
    accessible: res.ok,
    suspicious,
    snippet: res.body.slice(0, 200).replace(/\s+/g, ' '),
    backdoorPatterns: scanBodyForBackdoors(res.body, res.url),
  };
}

async function checkAdminExposure(baseUrl) {
  const findings = [];

  const login = await fetchWithTimeout(resolveUrl(baseUrl, '/wp-login.php'));
  if (login.status === 200 && /wp-login|user_login|log in/i.test(login.body)) {
    findings.push({
      severity: 'info',
      category: 'admin',
      message: 'wp-login.php is reachable (expected for WordPress; protect with 2FA, rate limits, IP allowlist)',
    });
  }

  const admin = await fetchWithTimeout(resolveUrl(baseUrl, '/wp-admin/'));
  if (admin.status === 200 && /wp-admin|dashboard|login/i.test(admin.body)) {
    findings.push({
      severity: 'medium',
      category: 'admin',
      message: 'wp-admin responds without authenticated session (redirects to login or exposes admin UI hints)',
    });
  }

  const usersApi = await fetchWithTimeout(resolveUrl(baseUrl, '/wp-json/wp/v2/users'));
  if (usersApi.ok) {
    try {
      const users = JSON.parse(usersApi.body);
      if (Array.isArray(users) && users.length > 0) {
        const names = users.map((u) => u.slug || u.name).filter(Boolean);
        findings.push({
          severity: 'high',
          category: 'admin',
          message: `REST user enumeration enabled — exposed usernames: ${names.slice(0, 5).join(', ')}${names.length > 5 ? '…' : ''}`,
        });
        if (names.some((n) => /^admin$/i.test(n))) {
          findings.push({
            severity: 'critical',
            category: 'admin',
            message: 'Default-style "admin" username appears in REST API — attackers can target password attacks',
          });
        }
      }
    } catch {
      findings.push({
        severity: 'medium',
        category: 'admin',
        message: 'REST /wp/v2/users endpoint returned 200 (possible user enumeration)',
      });
    }
  } else if (usersApi.status === 401 || usersApi.status === 403) {
    findings.push({
      severity: 'good',
      category: 'admin',
      message: 'REST user listing blocked or restricted (admin usernames harder to enumerate)',
    });
  }

  const author1 = await fetchWithTimeout(resolveUrl(baseUrl, '/?author=1'));
  if (author1.status === 301 || author1.status === 302 || /author\//i.test(author1.url)) {
    findings.push({
      severity: 'high',
      category: 'admin',
      message: `Author archive enumeration: ?author=1 redirects to ${author1.url}`,
    });
  }

  const xmlrpc = await fetchWithTimeout(resolveUrl(baseUrl, '/xmlrpc.php'), { method: 'POST', body: '<?xml version="1.0"?><methodCall></methodCall>' });
  if (xmlrpc.ok && /XML-RPC|methodCall|fault/i.test(xmlrpc.body)) {
    findings.push({
      severity: 'medium',
      category: 'admin',
      message: 'xmlrpc.php is enabled — brute force / pingback abuse risk; disable if unused',
    });
  }

  const loginWeak = await probeLoginForm(baseUrl);
  findings.push(...loginWeak);

  return findings;
}

async function probeLoginForm(baseUrl) {
  const findings = [];
  const loginUrl = resolveUrl(baseUrl, '/wp-login.php');

  const weakCreds = [
    { user: 'admin', pass: 'admin' },
    { user: 'admin', pass: 'password' },
    { user: 'administrator', pass: 'admin' },
  ];

  for (const { user, pass } of weakCreds) {
    const body = new URLSearchParams({
      log: user,
      pwd: pass,
      'wp-submit': 'Log In',
      redirect_to: baseUrl + '/wp-admin/',
      testcookie: '1',
    });
    const res = await fetchWithTimeout(loginUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });

    const loggedIn =
      res.ok &&
      (res.headers['set-cookie']?.includes('wordpress_logged_in') ||
        /wp-admin\/profile\.php|dashboard/i.test(res.body) ||
        (res.url && res.url.includes('wp-admin') && !res.url.includes('wp-login')));

    if (loggedIn) {
      findings.push({
        severity: 'critical',
        category: 'admin',
        message: `CRITICAL: Login accepted weak credentials for user "${user}" — change password immediately`,
      });
      return findings;
    }
  }

  const probe = await fetchWithTimeout(loginUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ log: 'nonexistent_wpsec_user_xyz', pwd: 'wrong', 'wp-submit': 'Log In' }).toString(),
  });

  if (/invalid username|incorrect password|unknown/i.test(probe.body)) {
    findings.push({
      severity: 'good',
      category: 'admin',
      message: 'Login form rejects invalid credentials (no trivial bypass observed in probe)',
    });
  }

  if (/wordpress_logged_in/i.test(JSON.stringify(probe.headers))) {
    findings.push({
      severity: 'high',
      category: 'admin',
      message: 'Unexpected session cookie on failed login — review authentication plugins',
    });
  }

  return findings;
}

async function checkXss(baseUrl) {
  const findings = [];
  const probeToken = 'wpsec_xss_probe';

  for (const { path, param, value } of XSS_PROBE_PARAMS) {
    if (!param) continue;
    const u = new URL(resolveUrl(baseUrl, path));
    u.searchParams.set(param, value);
    const res = await fetchWithTimeout(u.href);
    if (!res.body) continue;

    const reflected =
      res.body.includes(probeToken) ||
      res.body.includes('<script>wpsec_xss_probe</script>') ||
      res.body.includes('onerror=wpsec_xss_probe');

    if (reflected) {
      findings.push({
        severity: 'high',
        category: 'xss',
        message: `Reflected input in response for ?${param}= (possible XSS) — ${u.href}`,
      });
    }
  }

  const searchUrl = new URL(resolveUrl(baseUrl, '/'));
  searchUrl.searchParams.set('s', probeToken);
  const searchRes = await fetchWithTimeout(searchUrl.href);
  if (searchRes.body.includes(probeToken) && !searchRes.body.includes('&lt;')) {
    findings.push({
      severity: 'medium',
      category: 'xss',
      message: 'Search parameter reflected without obvious encoding — review output escaping',
    });
  }

  if (findings.length === 0) {
    findings.push({
      severity: 'good',
      category: 'xss',
      message: 'Basic reflected XSS probes did not echo raw payload (limited coverage)',
    });
  }

  return findings;
}

export async function runScan(targetInput, onProgress) {
  const baseUrl = normalizeUrl(targetInput);
  const report = {
    target: baseUrl,
    startedAt: new Date().toISOString(),
    wordPress: { detected: false, signals: [] },
    robots: null,
    crawledPages: [],
    backdoorPaths: [],
    backdoorPatterns: [],
    probes: [],
    admin: [],
    xss: [],
    errors: [],
    summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0, good: 0 },
  };

  const progress = (msg) => onProgress?.({ message: msg });

  progress('Fetching homepage…');
  const home = await fetchWithTimeout(baseUrl);
  if (home.error) {
    report.errors.push(`Could not reach site: ${home.error}`);
    return finalize(report);
  }

  const wpDetect = detectWordPress(home.body, home.headers);
  report.wordPress = { detected: wpDetect.isWordPress, signals: wpDetect.signals };
  report.crawledPages.push({ url: home.url, status: home.status });

  const patternHits = scanBodyForBackdoors(home.body, home.url);
  report.backdoorPatterns.push(...patternHits);

  progress('Checking robots.txt…');
  const robotsRes = await fetchWithTimeout(resolveUrl(baseUrl, '/robots.txt'));
  if (robotsRes.ok && robotsRes.body) {
    const parsed = parseRobotsTxt(robotsRes.body, baseUrl);
    report.robots = { raw: robotsRes.body.slice(0, 4000), ...parsed };
    for (const f of parsed.findings) bumpSummary(report, f.severity);
  } else {
    report.robots = { findings: [{ severity: 'info', message: 'No robots.txt or not accessible' }] };
  }

  progress('Probing known backdoor paths…');
  for (const p of BACKDOOR_PATHS) {
    const r = await checkPathExists(baseUrl, p);
    report.probes.push(r);
    if (r.accessible && (r.suspicious || r.backdoorPatterns.length > 0)) {
      report.backdoorPaths.push({
        path: p,
        url: r.url,
        status: r.status,
        patterns: r.backdoorPatterns,
      });
      bumpSummary(report, 'high');
    } else if (r.accessible && p.endsWith('.php')) {
      report.backdoorPaths.push({
        path: p,
        url: r.url,
        status: r.status,
        note: 'PHP reachable under web root — verify legitimacy',
      });
      bumpSummary(report, 'medium');
    }
    for (const bp of r.backdoorPatterns) {
      if (!report.backdoorPatterns.some((x) => x.id === bp.id && x.url === bp.url)) {
        report.backdoorPatterns.push(bp);
      }
    }
  }

  progress('WordPress-specific probes…');
  for (const p of WP_PROBE_PATHS) {
    const r = await checkPathExists(baseUrl, p);
    if (r.accessible && (p.includes('config') || p.includes('.env') || p.includes('debug'))) {
      report.probes.push(r);
      bumpSummary(report, 'critical');
      report.errors.push(`Sensitive file may be exposed: ${p}`);
    }
  }

  progress('Admin / login exposure…');
  report.admin = await checkAdminExposure(baseUrl);
  for (const f of report.admin) bumpSummary(report, f.severity);

  progress('XSS reflection checks…');
  report.xss = await checkXss(baseUrl);
  for (const f of report.xss) bumpSummary(report, f.severity);

  progress('Crawling internal links…');
  const queue = [{ url: home.url, depth: 0 }];
  const visited = new Set([home.url]);

  while (queue.length > 0 && report.crawledPages.length < MAX_PAGES) {
    const { url, depth } = queue.shift();
    if (depth >= MAX_DEPTH) continue;

    const page = url === home.url ? home : await fetchWithTimeout(url);
    if (!page.body) continue;

    const hits = scanBodyForBackdoors(page.body, url);
    for (const h of hits) {
      if (!report.backdoorPatterns.some((x) => x.id === h.id && x.url === h.url)) {
        report.backdoorPatterns.push(h);
        bumpSummary(report, 'high');
      }
    }

    const links = extractLinks(page.body, baseUrl);
    for (const link of links) {
      if (visited.has(link) || report.crawledPages.length >= MAX_PAGES) continue;
      visited.add(link);
      report.crawledPages.push({ url: link, depth: depth + 1 });
      queue.push({ url: link, depth: depth + 1 });
    }
  }

  return finalize(report);
}

function bumpSummary(report, severity) {
  if (severity && report.summary[severity] !== undefined) report.summary[severity]++;
}

function finalize(report) {
  report.finishedAt = new Date().toISOString();
  report.summary.totalFindings =
    report.summary.critical +
    report.summary.high +
    report.summary.medium +
    report.summary.low;
  return report;
}
