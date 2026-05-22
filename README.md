# WordPress Security Scanner

A local web app that crawls a WordPress (or WordPress-like) site and runs **read-only security checks**: known backdoor paths, suspicious PHP patterns, `robots.txt` analysis, basic reflected XSS probes, and admin/login exposure (including REST user enumeration and a small set of **failed** login probes).

## Legal disclaimer

**Only scan sites you own or have explicit written permission to test.** Unauthorized port scanning, crawling, or login attempts may violate computer misuse laws and site terms of service. This tool is for education and authorized audits—not for attacking third parties.

## Requirements

- Node.js 18+ (uses native `fetch`)

## Run

```bash
cd C:\Users\fo\wp-security-scanner
node server.js
```

Open [http://localhost:3847](http://localhost:3847), enter a URL, and click **Scan**.

### API

```bash
curl -X POST http://localhost:3847/api/scan ^
  -H "Content-Type: application/json" ^
  -d "{\"url\":\"https://example.com\"}"
```

Streaming progress (NDJSON):

```bash
curl -X POST http://localhost:3847/api/scan ^
  -H "Content-Type: application/json" ^
  -H "Accept: application/x-ndjson" ^
  -d "{\"url\":\"https://example.com\"}"
```

## What it checks

| Area | Checks |
|------|--------|
| **Crawl** | Homepage + same-origin links (depth 2, max 40 pages) |
| **WordPress** | Generator meta, `wp-content` / `wp-json` signals |
| **Backdoors** | Common malicious paths under `wp-content`, `wp-includes`, uploads |
| **Patterns** | `eval(base64_decode)`, `gzinflate`, shell functions, known shell names |
| **robots.txt** | Disallow rules for sensitive paths, sitemaps |
| **XSS** | Reflected probes on `s`, `q`, `redirect_to` parameters |
| **Admin** | `wp-login.php`, `wp-admin`, REST `/wp/v2/users`, `?author=1`, `xmlrpc.php`, weak-credential **rejection** probes (does not brute force) |
| **Sensitive files** | `.env`, `wp-config` backups, `debug.log` |

## Limitations

- **Not a professional pentest** — shallow crawl, signature-based detection, no authenticated scanning, no plugin CVE database, no stored XSS or CSRF testing.
- **False positives/negatives** — many legitimate sites expose `wp-login.php`; unreachable paths may be blocked by WAF/CDN.
- **Rate limits & blocking** — aggressive probing may trigger firewalls; scans are sequential with timeouts.
- **Server-side only** — the UI talks to your local Node server so scans are not blocked by browser CORS; the server fetches the target directly.
- **Login probes** — only tests a few obviously weak passwords to detect catastrophic misconfiguration; stops on first hit.

## Project layout

```
wp-security-scanner/
  server.js       # HTTP server + /api/scan
  scanner.js      # Scan engine
  public/
    index.html
    app.js
    styles.css
```
