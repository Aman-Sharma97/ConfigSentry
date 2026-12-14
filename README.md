# ConfigSentry

A small, **passive** web security configuration checker written in Python (standard library only).
Give it a website address and it reports, in plain language, which security headers, cookie flags,
public files and risky paths it found, and how much you can trust the result.

> **Not a vulnerability scanner.** ConfigSentry only sends ordinary `GET` requests. It does no
> exploitation, fuzzing, brute-forcing or login attempts. It is a quick configuration and
> information-gathering check.

## What it checks

| Area | What is looked at |
|---|---|
| Security headers | `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options` (or CSP `frame-ancestors`), `Referrer-Policy`; optional: `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy` |
| Weak header values | HSTS `max-age` too short or 0, CSP with `unsafe-inline`/`unsafe-eval` scripts, CSP in Report-Only mode only, wrong `nosniff` / `X-Frame-Options` values |
| Server info leak | `Server` (only when it shows a version number), `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version` |
| Cookies (homepage) | `Secure`, `HttpOnly`, `SameSite` (CSRF-token cookies are exempt from `HttpOnly`) |
| Public files (10) | `robots.txt`, `sitemap.xml`, `security.txt` (+ `.well-known`), `humans.txt`, `ads.txt`, `app-ads.txt`, `manifest.json`, `crossdomain.xml`, `clientaccesspolicy.xml` |
| Risky paths (13) | `/.env`, `/.git/config`, `/openapi.json`, `/swagger.json`, `/server-status`, `/debug`, `/backup.zip`, `/config.php.bak`, `/phpinfo.php`, `/.DS_Store`, `/db.sql`, `/actuator/env`, `/.htpasswd` |

A run sends about 25 requests, with a short pause between them and one retry on temporary errors.

## Why it tries to avoid false results

Simple scripts often say "all clear" when they could not really check, or raise alarms on harmless pages.
ConfigSentry handles these cases on purpose:

- **Catch-all (SPA) pages:** sites that answer `200 OK` for every URL are detected by comparing against the
  homepage and a random URL that cannot exist, so a fake page is not reported as an exposed file.
- **Real leaks are still caught:** a file with real secrets is not hidden just because the site has a catch-all page.
- **Ordinary webpages:** an article that only *mentions* words like "PHP version" or "create table" is not an alert.
- **Bot protection:** challenge pages (e.g. Cloudflare) are reported as "scanner was stopped", not as "file not found".
- **HTTP 403 / 406:** treated as "denied/refused", and if almost every path is refused the scan is marked unreliable.
- **Redirects:** `example.com` to `www.example.com` and `http` to `https` are followed. Redirects to another
  site, another port, or a downgrade to plain HTTP are **not** followed, and the output says so.
- **Honest summary:** if many checks could not run, the result says **SCAN INCOMPLETE** instead of "looks fine".

## Requirements and usage

- Python 3 (tested on 3.12 and 3.13). No third-party packages.

```bash
python configsentry.py
```

Then enter a base URL when asked, for example `https://example.com` or `http://127.0.0.1:8000`
(no page path; if you leave out `https://`, it is added for you).

## Reading the output

| Tag | Meaning |
|---|---|
| `[OK]` | Looks fine |
| `[CHECK]` | Look at it manually |
| `[ALERT]` | Serious sign (e.g. an open `.env` or `.git/config`) |
| `[INFO]` | Just information |

Example (trimmed):

```
1. SECURITY HEADERS  (extra protection inside the browser)
  [OK]    Set correctly (5): Strict-Transport-Security,
          X-Content-Type-Options, X-Frame-Options, Referrer-Policy,
          Cross-Origin-Opener-Policy
  [CHECK] Content-Security-Policy: present but weak. Allows 'unsafe-inline' or
          'unsafe-eval' scripts, which weakens it.
  [INFO]  Optional, not set (2): Permissions-Policy,
          Cross-Origin-Resource-Policy
...
SUMMARY  OK: 28   CHECK: 1   ALERT: 0   INFO: 4
```

## Tests

The tests start small fake websites on `localhost` whose problems are known, run the tool against each,
and check that the output matches. No internet is needed.

```bash
python test_configsentry.py
```

It runs 68 checks (clean site, catch-all site, hidden real leaks, server errors, HTTP 406, bot-protection page,
cross-site redirect, unreachable site, redirect rules, TLS error messages). The expected result is
`RESULT: 68/68 checks passed`.

Results were also cross-checked by hand against `curl -I` on several public sites.

## Limitations

- Looks at the **homepage only** for headers and cookies; other pages may differ.
- Does not run JavaScript, so content added by scripts is not seen.
- Checks a **fixed list** of paths. Files with other names (for example `site.zip` or `dump.sql.gz`) are missed.
- Sites behind bot protection may block the scanner, so some paths cannot be checked.
- No TLS/certificate analysis (expiry, protocol versions, ciphers). A certificate error is only reported as "cannot reach".
- No CVE matching, port scanning, subdomain discovery or authenticated scanning.
- Output goes to the screen only (no JSON/HTML report) and one site is scanned at a time.
- Pattern checks are heuristics. A `[CHECK]` or `[ALERT]` is a hint, so confirm it yourself (for example with a browser or `curl`).

## Responsible use

Run this tool **only on websites you own or have written permission to test**, or on sites made for testing.
Unauthorized scanning may be illegal. The authors take no responsibility for misuse.

## About this project

Built with AI assistance (Claude). I reviewed the code, tested it, and validated the output against `curl`
on public sites.
