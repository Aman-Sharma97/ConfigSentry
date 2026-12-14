#!/usr/bin/env python3
"""ConfigSentry - a beginner-friendly, passive web security configuration checker (v3).

Standard-library only. Use only on websites you own or are authorized to test.
"""
import os
import re
import sys
import ssl
import json
import time
import socket
import random
import hashlib
import textwrap
import urllib.request
import urllib.error
import urllib.parse
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from html.parser import HTMLParser

# ANSI colors work in most modern terminals. Set NO_COLOR=1 to disable.
COLOR_ON = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
C = {
    "reset": "\033[0m", "bold": "\033[1m", "cyan": "\033[96m",
    "blue": "\033[94m", "green": "\033[92m", "yellow": "\033[93m",
    "red": "\033[91m", "gray": "\033[90m", "magenta": "\033[95m",
}

def color(text, name="reset"):
    text = str(text)
    return f"{C.get(name, '')}{text}{C['reset']}" if COLOR_ON else text

TIMEOUT = 7
MAX_BYTES = 200_000
TOOL_NAME = "ConfigSentry"      # change the name here and it changes everywhere in the output
USER_AGENT = f"{TOOL_NAME}/3.0"
REQUEST_DELAY = 0.3      # small pause between requests, so we do not look like an attack
RETRY_WAIT = 1.5         # wait before retrying a timeout / 429 / 5xx once
HSTS_MIN_AGE = 15_552_000  # 180 days

# ---------- header rules ----------
SECURITY_HEADERS = {
    "Content-Security-Policy": "Controls which scripts and resources may load.",
    "Strict-Transport-Security": "Forces browsers to use HTTPS.",
    "X-Content-Type-Options": "Should be exactly: nosniff.",
    "X-Frame-Options": "Stops other sites from framing yours (DENY or SAMEORIGIN).",
    "Referrer-Policy": "Limits what info is sent to other sites.",
    "Permissions-Policy": "Turns off browser features you do not use.",
    "Cross-Origin-Opener-Policy": "Isolates your page from other windows.",
    "Cross-Origin-Resource-Policy": "Controls who may load your files.",
}
IMPORTANT_HEADERS = ("Content-Security-Policy", "Strict-Transport-Security",
                     "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy")
OPTIONAL_HEADERS = ("Permissions-Policy", "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy")
DISCLOSURE_HEADERS = ("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version")
VERSION_RE = re.compile(r"\d+\.\d+|/\d")
# CSRF cookies are meant to be readable by JavaScript, so missing HttpOnly is normal for them.
HTTPONLY_EXEMPT = {"xsrf-token", "csrftoken", "csrf-token", "_csrf", "csrf"}

# ---------- files and paths ----------
PUBLIC_FILES = [
    ("/robots.txt", "Crawler instructions"),
    ("/sitemap.xml", "Search-engine URL map"),
    ("/security.txt", "Security contact policy"),
    ("/.well-known/security.txt", "Security contact policy"),
    ("/humans.txt", "Website credits"),
    ("/ads.txt", "Authorized ad sellers"),
    ("/app-ads.txt", "Authorized app ad sellers"),
    ("/manifest.json", "Web app metadata"),
    ("/crossdomain.xml", "Old Flash cross-domain policy"),
    ("/clientaccesspolicy.xml", "Old Silverlight cross-domain policy"),
]
EXPOSURE_PATHS = [
    ("/.env", "Environment/configuration file"),
    ("/.git/config", "Git repository metadata"),
    ("/openapi.json", "OpenAPI specification"),
    ("/swagger.json", "Swagger specification"),
    ("/server-status", "Server status page"),
    ("/debug", "Debug endpoint"),
    ("/backup.zip", "Possible backup archive"),
    ("/config.php.bak", "Possible configuration backup"),
    ("/phpinfo.php", "PHP information page"),
    ("/.DS_Store", "macOS folder-listing file"),
    ("/db.sql", "Possible database dump"),
    ("/actuator/env", "Spring Boot settings page"),
    ("/.htpasswd", "Password file"),
]
# These markers are indicators only, not proof that a secret is valid.
SENSITIVE_MARKERS = (
    "BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN EC PRIVATE KEY", "AWS_SECRET_ACCESS_KEY",
)
SECRET_VALUE_RE = re.compile(
    r"(?im)^\s*[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|DATABASE_URL|DB_PASS)"
    r"[A-Z0-9_]*\s*=\s*\S+"
)
ENV_LINE_RE = re.compile(r"(?m)^\s*[A-Z][A-Z0-9_]{2,}\s*=\s*\S")
AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")

SOFT_404_PHRASES = (
    "page not found", "404 not found", "404 error", "this page doesn't exist",
    "this page does not exist", "the requested url was not found",
    "nothing here", "page you are looking for could not be found",
)
GENERIC_HTML_TITLES = ("404", "not found", "error", "page unavailable", "access denied")
# Pages shown by bot-protection systems (Cloudflare etc.) instead of the real content.
CHALLENGE_PHRASES = (
    "just a moment", "attention required", "cf-browser-verification", "checking your browser",
    "enable javascript and cookies to continue", "verify you are human", "captcha",
    "request blocked", "access denied", "you have been blocked",
)
HTTP_HINTS = {
    400: "bad request", 405: "method not allowed", 406: "server refused the request type", 429: "rate-limited (too many requests)",
    500: "server error", 502: "bad gateway", 503: "server busy or blocking the scanner",
    504: "gateway timeout",
}

class TitleParser(HTMLParser):
    """Extract a page title to help spot custom 404 pages."""
    def __init__(self):
        super().__init__()
        self.in_title = False
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "title":
            self.in_title = True

    def handle_endtag(self, tag):
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.parts.append(data)

    @property
    def title(self):
        return " ".join(self.parts).strip().lower()

def page_title(text):
    parser = TitleParser()
    try:
        parser.feed(text[:20000])
    except Exception:
        pass
    return parser.title

def response_looks_like_html(headers, body):
    content_type = (headers.get("Content-Type", "") or "").lower()
    sample = body[:1500].lower()
    return ("text/html" in content_type or "application/xhtml" in content_type
            or any(tag in sample for tag in (b"<!doctype html", b"<html", b"<head", b"<body")))

def looks_like_soft_404(headers, body):
    """Catches HTML error pages that answer with HTTP 200 (and tiny 'not found' text replies)."""
    text = body.decode("utf-8", errors="replace").lower()
    if response_looks_like_html(headers, body):
        if any(phrase in text[:12000] for phrase in SOFT_404_PHRASES):
            return True, "common not-found message"
        title = page_title(text)
        if title and any(word in title for word in GENERIC_HTML_TITLES):
            return True, f"error-like page title ({title[:50]!r})"
    elif len(body) < 300 and any(phrase in text for phrase in SOFT_404_PHRASES):
        return True, "tiny not-found reply"
    return False, ""

def is_bot_challenge(status, headers, body):
    if headers.get("cf-mitigated"):
        return True
    if status in (403, 429, 503):
        text = body[:6000].decode("utf-8", errors="replace").lower()
        return any(phrase in text for phrase in CHALLENGE_PHRASES)
    return False

def has_secret(text):
    return bool(SECRET_VALUE_RE.search(text) or AWS_KEY_RE.search(text)
                or any(m.lower() in text.lower() for m in SENSITIVE_MARKERS))

def tls_detail(error):
    """Short reason from Python's TLS error, e.g. 'self-signed certificate in certificate chain'."""
    detail = (getattr(error, "verify_message", "") or "").strip()
    return f" ({detail[:80]})" if detail else ""

def classify_request_error(error):
    """Turn low-level network errors into short, actionable messages."""
    if isinstance(error, (TimeoutError, socket.timeout)):
        return "request timed out"
    if isinstance(error, ssl.SSLCertVerificationError):
        return "TLS certificate verification failed" + tls_detail(error)
    if isinstance(error, ssl.SSLError):
        return "TLS/SSL connection failed"
    if isinstance(error, urllib.error.URLError):
        reason = error.reason
        if isinstance(reason, (TimeoutError, socket.timeout)):
            return "request timed out"
        if isinstance(reason, ssl.SSLCertVerificationError):
            return "TLS certificate verification failed" + tls_detail(reason)
        if isinstance(reason, socket.gaierror):
            return "DNS lookup failed (check the hostname or network)"
        return f"connection failed ({str(reason)[:120]})"
    if isinstance(error, socket.gaierror):
        return "DNS lookup failed (check the hostname or network)"
    return f"request failed ({str(error)[:120]})"

# ---------- redirects ----------
def origin_of(url):
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    return scheme, (parsed.hostname or "").lower(), parsed.port or (443 if scheme == "https" else 80)

def same_site(old, new):
    """True for harmless redirects: example.com <-> www.example.com and http -> https upgrade."""
    old_scheme, old_host, old_port = old
    new_scheme, new_host, new_port = new
    strip = lambda h: h[4:] if h.startswith("www.") else h
    if strip(old_host) != strip(new_host):
        return False
    if old_scheme == "https" and new_scheme == "http":
        return False                      # never follow a downgrade
    if (old_scheme, old_port) == ("http", 80) and (new_scheme, new_port) == ("https", 443):
        return True
    return old_scheme == new_scheme and old_port == new_port

class SameSiteRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow same-site redirects only; block anything that leaves the site."""
    def __init__(self, origin):
        super().__init__()
        self.origin = origin

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            new_origin = origin_of(newurl)
        except ValueError:
            new_origin = None
        if new_origin is None or not same_site(self.origin, new_origin):
            raise urllib.error.HTTPError(
                newurl, code, "Redirect to another site blocked", headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)

LABELS = {"PASS": "OK", "REVIEW": "CHECK", "ALERT": "ALERT", "INFO": "INFO"}
PALETTE = {"PASS": "green", "REVIEW": "yellow", "ALERT": "red", "INFO": "cyan"}

def short_list(items):
    return ", ".join(items)

class Checker:
    def __init__(self, base_url):
        self.base_url = base_url.rstrip("/")
        self.set_origin()
        self.counts = {"PASS": 0, "REVIEW": 0, "INFO": 0, "ALERT": 0}
        self.baselines = []          # fingerprints of "catch-all" pages (see is_fallback)
        self.homepage_ok = True
        self.total_checks = 0
        self.skipped = 0             # checks that could not really be done
        self.first_request = True

    def set_origin(self):
        self.origin = origin_of(self.base_url)
        self.opener = urllib.request.build_opener(
            SameSiteRedirectHandler(self.origin),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        )

    # ---------- network ----------
    def request_once(self, path):
        url = self.base_url + path
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        try:
            with self.opener.open(req, timeout=TIMEOUT) as res:
                data = res.read(MAX_BYTES + 1)
                return res.status, res.headers, data[:MAX_BYTES], len(data) > MAX_BYTES, None, res.geturl()
        except urllib.error.HTTPError as exc:
            # HTTP status errors (403, 404, 500, etc.) are responses, not transport failures.
            try:
                data = exc.read(MAX_BYTES + 1)
            except (OSError, ValueError):
                data = b""
            return exc.code, exc.headers or {}, data[:MAX_BYTES], len(data) > MAX_BYTES, None, exc.geturl()
        except (urllib.error.URLError, TimeoutError, socket.timeout, ssl.SSLError,
                socket.gaierror, OSError, ValueError) as exc:
            return None, {}, b"", False, classify_request_error(exc), url
        except Exception as exc:
            return None, {}, b"", False, f"unexpected request error ({type(exc).__name__})", url

    def request(self, path):
        """Return status, headers, bytes, truncated, error, final_url. Retries once on temporary errors."""
        if not self.first_request:
            time.sleep(REQUEST_DELAY)
        self.first_request = False
        result = self.request_once(path)
        status, headers, data, _, error, _ = result
        temporary = status in (429, 500, 502, 503, 504) or (status is None and error and "timed out" in error)
        if temporary and not is_bot_challenge(status, headers, data):
            wait = RETRY_WAIT
            if status == 429:
                try:
                    wait = min(5, max(wait, int(headers.get("Retry-After", ""))))
                except (ValueError, TypeError):
                    pass
            time.sleep(wait)
            result = self.request_once(path)
        return result

    # ---------- fallback ("catch-all") detection ----------
    @staticmethod
    def fingerprint(headers, data):
        html = response_looks_like_html(headers, data)
        title = page_title(data.decode("utf-8", errors="replace")) if html else ""
        return hashlib.md5(data[:4000]).hexdigest(), len(data), title, html

    def is_fallback(self, headers, data):
        """True if this is the same page the site shows for ANY unknown address (homepage / SPA shell)."""
        digest, length, title, html = self.fingerprint(headers, data)
        for ref_digest, ref_len, ref_title, ref_html in self.baselines:
            if digest == ref_digest:
                return True
            if html and ref_html and title and title == ref_title and abs(length - ref_len) <= max(300, ref_len // 10):
                return True
        return False

    def probe(self, path):
        """Fetch a path and label what came back: missing / blocked / challenge / redirect / error / fallback / content."""
        status, headers, data, truncated, error, final_url = self.request(path)
        p = {"path": path, "status": status, "headers": headers, "data": data,
             "truncated": truncated, "info": None}
        if status is None:
            p.update(kind="error", info=error)
            return p
        if is_bot_challenge(status, headers, data):
            p.update(kind="challenge")
        elif status in (404, 410):
            p.update(kind="missing")
        elif status in (401, 403):
            p.update(kind="blocked")
        elif status == 406:
            p.update(kind="refused")
        elif 200 <= status < 300:
            text = data.decode("utf-8", errors="replace")
            html = response_looks_like_html(headers, data)
            strong_secret = (not html) and has_secret(text)   # a real secret file is never treated as a fallback page
            if len(data) == 0:
                p.update(kind="fallback", info="empty response")
            elif not strong_secret and self.is_fallback(headers, data):
                p.update(kind="fallback", info="site's normal page")
            elif not strong_secret and looks_like_soft_404(headers, data)[0]:
                p.update(kind="fallback", info="error page shown with HTTP 200")
            else:
                p.update(kind="content")
        elif 300 <= status < 400:
            dest = urllib.parse.urljoin(self.base_url + path, headers.get("Location", "") or "")
            p.update(kind="redirect", info=dest or "unknown")
        else:
            p.update(kind="error", info=f"HTTP {status}")
        return p

    # ---------- printing ----------
    def result(self, level, message, n=1):
        """Print one line. n = how many items this line covers (for the summary count)."""
        self.counts[level] += n
        tag = f"[{LABELS[level]}]"
        line = textwrap.fill(f"  {tag:<7} {message}", width=78, subsequent_indent=" " * 10,
                             break_long_words=False, break_on_hyphens=False)
        print(line.replace(tag, color(tag, PALETTE[level]), 1))

    def redirect_label(self, dest):
        """Say WHERE a blocked redirect goes: another site, plain HTTP, or another port."""
        parsed = urllib.parse.urlparse(dest)
        strip = lambda h: h[4:] if h.startswith("www.") else h
        if parsed.hostname and strip(parsed.hostname.lower()) == strip(self.origin[1]):
            if self.origin[0] == "https" and parsed.scheme == "http":
                return "plain HTTP (not followed, unsafe)"
            return "a different port"
        return "another site"

    def detail(self, text):
        print(textwrap.fill(text, width=78, initial_indent="      ", subsequent_indent="      ",
                            break_long_words=False, break_on_hyphens=False))

    def heading(self, number, title, hint=""):
        print("\n" + color(f"{number}. {title}", "bold") + (color(f"  ({hint})", "gray") if hint else ""))

    def report_unchecked(self, total, blocked, cannot, challenge, redirects, refused=None):
        """Print the 'could not really check' groups and update the reliability counters."""
        refused = refused or []
        self.total_checks += total
        if blocked:
            self.result("PASS", f"Access denied, so not public ({len(blocked)}): {short_list(blocked)}", len(blocked))
        if refused:
            self.result("INFO", f"Server refused the request - HTTP 406 ({len(refused)}): {short_list(refused)}", len(refused))
            self.detail("Usually means there is no such file here, but some firewalls also use 406 to block scanners.")
        if redirects:
            groups = {}
            for path, dest in redirects:
                p = urllib.parse.urlparse(dest)
                groups.setdefault(f"{p.scheme}://{p.netloc}" if p.netloc else dest, []).append(path)
            for dest, paths in groups.items():
                self.result("INFO", f"Redirected to {self.redirect_label(dest)} ({dest}), not checked ({len(paths)}): {short_list(paths)}", len(paths))
            self.skipped += len(redirects)
        if challenge:
            self.result("INFO", f"Bot protection stopped the scanner ({len(challenge)}): {short_list(challenge)}", len(challenge))
            self.skipped += len(challenge)
        if cannot:
            reasons = {}
            for path, why in cannot:
                reasons.setdefault(why, []).append(path)
            for why, paths in reasons.items():
                self.result("INFO", f"Could not check - {why} ({len(paths)}): {short_list(paths)}", len(paths))
            codes = sorted({int(m.group(1)) for why in reasons for m in [re.search(r"HTTP (\d{3})", why)] if m})
            hints = [f"{c} = {HTTP_HINTS[c]}" for c in codes if c in HTTP_HINTS]
            if hints:
                self.detail("Meaning: " + "; ".join(hints) + ".")
            if len(cannot) >= 3:
                self.detail("Tip: the site may be slow, busy, or blocking scanners. Try again later.")
            self.skipped += len(cannot)
        denied = len(blocked) + len(refused)
        if total >= 4 and denied >= 0.6 * total:
            self.result("INFO", "Almost every path was denied or refused. The site may be blocking scanners, "
                                "so these results are not reliable.")
            self.skipped += denied

    # ---------- 1. headers ----------
    def judge_header(self, name, headers, is_https):
        """Return (state, reason). state: ok / weak / missing."""
        value = (headers.get(name) or "").strip()
        low = value.lower()
        csp = headers.get("Content-Security-Policy") or ""
        if name == "Content-Security-Policy":
            if not value:
                if headers.get("Content-Security-Policy-Report-Only"):
                    return "weak", "only in Report-Only mode, so it is not enforced."
                return "missing", None
            for directive in csp.split(";"):
                parts = directive.strip().lower().split()
                if (parts and parts[0] in ("script-src", "default-src")
                        and ("'unsafe-inline'" in parts or "'unsafe-eval'" in parts)
                        and not any(x.startswith("'nonce-") or x == "'strict-dynamic'" for x in parts)):
                    return "weak", "allows 'unsafe-inline' or 'unsafe-eval' scripts, which weakens it."
            return "ok", None
        if name == "Strict-Transport-Security":
            if not value:
                return "missing", None
            match = re.search(r"max-age\s*=\s*(\d+)", low)
            age = int(match.group(1)) if match else 0
            if age == 0:
                return "weak", "max-age is missing or 0, so it does nothing."
            if age < HSTS_MIN_AGE:
                return "weak", f"max-age is short ({age}s). Use at least {HSTS_MIN_AGE} (180 days)."
            return "ok", None
        if name == "X-Content-Type-Options":
            if not value:
                return "missing", None
            return ("ok", None) if low == "nosniff" else ("weak", "value should be exactly: nosniff.")
        if name == "X-Frame-Options":
            if value:
                return ("ok", None) if value.upper() in ("DENY", "SAMEORIGIN") else ("weak", "use DENY or SAMEORIGIN.")
            if "frame-ancestors" in csp.lower():
                return "ok", None          # CSP frame-ancestors already does this job
            return "missing", None
        if name == "Referrer-Policy":
            if not value:
                return "missing", None
            last = low.split(",")[-1].strip()
            if last in ("unsafe-url", "no-referrer-when-downgrade"):
                return "weak", f"'{last}' leaks full URLs to other sites."
            return "ok", None
        return ("ok", None) if value else ("missing", None)

    def scan_headers(self, status, headers):
        self.heading(1, "SECURITY HEADERS", "extra protection inside the browser")
        if status is None:
            self.result("INFO", "Homepage not reachable, so this part was skipped.")
            return
        is_https = urllib.parse.urlparse(self.base_url).scheme == "https"
        good, optional_missing, problems = [], [], []
        for name in IMPORTANT_HEADERS + OPTIONAL_HEADERS:
            optional = name in OPTIONAL_HEADERS
            if name == "Strict-Transport-Security" and not is_https:
                self.result("INFO", "HSTS skipped (site is using plain HTTP).")
                continue
            state, why = self.judge_header(name, headers, is_https)
            if state == "ok":
                good.append(name)
            elif optional:
                optional_missing.append(name)
            elif state == "weak":
                problems.append(f"{name}: present but weak. {why[0].upper() + why[1:]}")
            else:
                problems.append(f"{name}: missing. {SECURITY_HEADERS[name]}")
        if good:
            self.result("PASS", f"Set correctly ({len(good)}): {short_list(good)}", len(good))
        for text in problems:
            self.result("REVIEW", text)
        if optional_missing:
            self.result("INFO", f"Optional, not set ({len(optional_missing)}): {short_list(optional_missing)}",
                        len(optional_missing))

    # ---------- 2. disclosure ----------
    def scan_disclosure(self, headers, status):
        self.heading(2, "SERVER INFO LEAK", "does the site reveal its software version?")
        if status is None:
            self.result("INFO", "Skipped (homepage not reachable).")
            return
        leaks, harmless = [], []
        for name in DISCLOSURE_HEADERS:
            value = (headers.get(name) or "").strip()
            if not value:
                continue
            # "Server: cloudflare" tells an attacker almost nothing; a version number does.
            if name != "Server" or VERSION_RE.search(value):
                leaks.append(f"{name}: {value[:60]}")
            else:
                harmless.append(f"{name}: {value[:60]}")
        for leak in leaks:
            self.result("REVIEW", f"{leak}. This reveals your technology/version. Hide it if you can.")
        if not leaks:
            extra = f" (only shows: {harmless[0]})" if harmless else ""
            self.result("PASS", "No version details are shown" + extra + ".")

    # ---------- 3. cookies ----------
    def scan_cookies(self, headers, status):
        self.heading(3, "COOKIES", "homepage only")
        if status is None:
            self.result("INFO", "Skipped (homepage not reachable).")
            return
        cookies = headers.get_all("Set-Cookie") if hasattr(headers, "get_all") else None
        if not cookies:
            self.result("INFO", "Homepage sets no cookies (other pages may).")
            return
        good, any_missing = [], False
        for cookie in cookies:
            first = cookie.split(";", 1)[0].strip()
            name = first.split("=", 1)[0] if "=" in first else "unknown"
            attrs = [x.strip().lower() for x in cookie.split(";")[1:]]
            flags = {x.split("=", 1)[0].strip() for x in attrs}
            samesite = next((x.split("=", 1)[1].strip() for x in attrs if x.startswith("samesite=")), None)
            missing = []
            if "secure" not in flags:
                missing.append("Secure")
            if "httponly" not in flags and name.lower() not in HTTPONLY_EXEMPT:
                missing.append("HttpOnly")
            if samesite is None:
                missing.append("SameSite")
            problems = []
            if missing:
                problems.append("missing " + ", ".join(missing))
            if samesite == "none" and "secure" not in flags:
                problems.append("SameSite=None only works together with Secure")
            if problems:
                any_missing = True
                self.result("REVIEW", f"Cookie '{name}': " + "; ".join(problems) + ".")
            else:
                good.append(name)
        if good:
            self.result("PASS", f"Cookies fully protected ({len(good)}): {short_list(good)}", len(good))
        if any_missing:
            self.detail("Secure = only sent over HTTPS. HttpOnly = hidden from JavaScript. "
                        "SameSite = limits sending to other sites.")

    # ---------- 4. public files ----------
    def check_public_file(self, path, description, p):
        """Return None (this is really a webpage, not the file) or (level, message, details)."""
        headers, data = p["headers"], p["data"]
        body = data.decode("utf-8", errors="replace")
        html = response_looks_like_html(headers, data)
        level, message, details = "INFO", f"Found: {path} ({description}).", []
        if path == "/robots.txt":
            rules = [x.strip() for x in body.splitlines()
                     if re.match(r"^\s*(user-agent|allow|disallow|sitemap|crawl-delay)\s*:", x, re.I)]
            if rules:
                details = [f"{len(rules)} rules, for example:"] + rules[:3]
            elif html:
                return None
        elif path == "/sitemap.xml":
            try:
                root = ET.fromstring(data)
                urls = [n.text.strip() for n in root.iter()
                        if n.tag.rsplit("}", 1)[-1].lower() == "loc" and n.text and n.text.strip()]
                details = [f"{len(urls)} URLs or child sitemaps listed."]
            except ET.ParseError:
                if p["truncated"]:
                    details = ["Large file; only the first part was read."]
                elif html:
                    return None
                else:
                    return "REVIEW", f"{path} responded but is not valid XML. Check it manually.", []
            except (ValueError, TypeError):
                return "INFO", f"{path} was found but could not be read.", []
        elif path.endswith("security.txt"):
            contact = re.findall(r"(?im)^\s*Contact\s*:\s*(\S.*)$", body)
            expires = re.findall(r"(?im)^\s*Expires\s*:\s*(\S.*)$", body)
            if not contact:
                if html:
                    return None
                return "REVIEW", f"{path} found, but it has no 'Contact:' line.", []
            level, message = "PASS", f"Found: {path}. Good: researchers know where to report problems."
            details = [f"Contact: {contact[0].strip()[:100]}"]
            if expires:
                try:
                    when = datetime.fromisoformat(expires[0].strip().replace("Z", "+00:00"))
                    if when.tzinfo is None:
                        when = when.replace(tzinfo=timezone.utc)
                    if when < datetime.now(timezone.utc):
                        level, message = "REVIEW", f"{path} found, but it has EXPIRED ({expires[0].strip()[:30]}). Renew it."
                except ValueError:
                    pass
            else:
                details.append("Note: no 'Expires:' line (the standard requires one).")
        elif path == "/manifest.json":
            try:
                json.loads(body)
            except ValueError:
                if html:
                    return None
                if not p["truncated"]:
                    return "INFO", f"{path} responded but is not valid JSON.", []
        elif path in ("/crossdomain.xml", "/clientaccesspolicy.xml"):
            if html:
                return None
            if re.search(r"""(?:domain|uri)\s*=\s*["']\*["']""", body, re.I):
                level, message = "REVIEW", f"{path} lets ANY site access your data (wildcard *). Remove it if unused."
        elif html:
            return None
        return level, message, details

    def scan_public_files(self):
        self.heading(4, "PUBLIC FILES", "files anyone can open; usually harmless")
        found, not_public, blocked, cannot, challenge, redirects, refused = [], [], [], [], [], [], []
        for path, description in PUBLIC_FILES:
            p = self.probe(path)
            kind = p["kind"]
            if kind in ("missing", "fallback"):
                not_public.append(path)
            elif kind == "refused":
                refused.append(path)
            elif kind == "blocked":
                blocked.append(path)
            elif kind == "challenge":
                challenge.append(path)
            elif kind == "redirect":
                redirects.append((path, p["info"]))
            elif kind == "error":
                cannot.append((path, p["info"]))
            else:
                checked = self.check_public_file(path, description, p)
                if checked is None:
                    not_public.append(path)
                else:
                    found.append((path,) + checked)
        for path, level, message, details in found:
            self.result(level, message)
            for line in details:
                self.detail(line)
        if not_public:
            self.result("PASS", f"Not public ({len(not_public)}): {short_list(not_public)}", len(not_public))
        self.report_unchecked(len(PUBLIC_FILES), blocked, cannot, challenge, redirects, refused)
        if {"/security.txt", "/.well-known/security.txt"} <= set(not_public):
            self.result("INFO", "No security.txt (optional). It tells researchers where to report bugs.")

    # ---------- 5. risky paths ----------
    def analyze_exposure(self, path, label, p):
        """Return None if nothing risky, else (level, message)."""
        headers, data = p["headers"], p["data"]
        body = data.decode("utf-8", errors="replace")
        low = body.lower()
        html = response_looks_like_html(headers, data)
        ctype = (headers.get("Content-Type", "") or "").lower()
        secret = has_secret(body)

        if path in ("/.env", "/config.php.bak"):
            if not html and (secret or (path == "/.env" and len(ENV_LINE_RE.findall(body)) >= 2)):
                return "ALERT", f"{path} is OPEN and looks like it holds secrets/settings! Remove it and change any exposed password or key."
            if path == "/config.php.bak" and not html and "<?php" in body[:300]:
                return "ALERT", f"{path} is OPEN and shows your source code! Remove it now."
            if html and secret:
                return "REVIEW", f"{path} is a webpage that mentions secret-like words (e.g. PASSWORD). Check it manually."
            return None if html else ("REVIEW", f"{path} responds, but real content is not confirmed. Check manually.")
        if path == "/.git/config":
            if not html and ("[core]" in low or "repositoryformatversion" in low):
                return "ALERT", f"{path} is OPEN. Your Git data may be exposed! Fix now."
            return None if html else ("REVIEW", f"{path} responds, but real content is not confirmed. Check manually.")
        if path in ("/openapi.json", "/swagger.json"):
            try:
                doc = json.loads(body)
            except ValueError:
                doc = None
            if isinstance(doc, dict) and ("openapi" in doc or "swagger" in doc or "paths" in doc):
                return "REVIEW", f"{path} is public: it lists all your API endpoints. Fine only if meant to be public."
            if doc is not None:
                return "REVIEW", f"{path} answers with JSON, but it does not look like an API spec. Check manually."
            return None if html else ("REVIEW", f"{path} responds, but real content is not confirmed. Check manually.")
        if path == "/server-status":
            if "apache server status" in low or "server version:" in low:
                return "ALERT", f"{path} is OPEN and shows live server details. Restrict it."
            if html:
                return "INFO", f"{path} shows a normal webpage, not a server-status page (no problem confirmed)."
            return "REVIEW", f"{path} responds, but real content is not confirmed. Check manually."
        if path == "/debug":
            if any(k in low for k in ("traceback (most recent", "stack trace", "phpinfo()", "werkzeug", "debug mode", "php version")):
                return "ALERT", f"{path} is OPEN and shows debug information. Turn debug off."
            if html:
                return "INFO", f"{path} shows a normal webpage, no debug details seen (no problem confirmed)."
            return "REVIEW", f"{path} responds with content. Check what it shows."
        if path == "/backup.zip":
            if data.startswith(b"PK\x03\x04") or data[:2] == b"\x1f\x8b" or "zip" in ctype:
                return "ALERT", f"{path} looks like a downloadable backup! Remove it now."
            return None if html else ("REVIEW", f"{path} responds, but real content is not confirmed. Check manually.")
        unconfirmed = ("REVIEW", f"{path} responds, but real content is not confirmed. Check manually.")
        if path == "/phpinfo.php":
            if "phpinfo()" in low or ("php version" in low and "build date" in low):
                return "ALERT", f"{path} is OPEN and shows PHP/server details. Remove it."
            return None if html else unconfirmed
        if path == "/.DS_Store":
            if not html and data.startswith(b"\x00\x00\x00\x01Bud1"):
                return "ALERT", f"{path} is OPEN. It lists file names inside your folders. Remove it."
            return None if html else unconfirmed
        if path == "/db.sql":
            if not html and re.search(r"(?i)\b(create table|insert into|mysqldump|pg_dump)\b", body):
                return "ALERT", f"{path} looks like a database dump! Remove it now and change any exposed passwords."
            return None if html else unconfirmed
        if path == "/actuator/env":
            try:
                doc = json.loads(body)
            except ValueError:
                doc = None
            if isinstance(doc, dict) and ("propertySources" in doc or "activeProfiles" in doc):
                return "ALERT", f"{path} is OPEN and shows the app's environment settings. Restrict it."
            return None if html else unconfirmed
        if path == "/.htpasswd":
            if not html and re.search(r"(?m)^[^\s:]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$[156]\$)", body):
                return "ALERT", f"{path} is OPEN and contains password hashes! Remove it now."
            return None if html else unconfirmed
        return "REVIEW", f"{path} responds ({label}). Check manually."

    def scan_exposure(self):
        self.heading(5, "RISKY PATHS", "files that should never be public")
        safe, blocked, cannot, challenge, redirects, capped, findings, refused = [], [], [], [], [], [], [], []
        fallback_seen = False
        for path, label in EXPOSURE_PATHS:
            p = self.probe(path)
            kind = p["kind"]
            if kind == "missing":
                safe.append(path)
            elif kind == "fallback":
                safe.append(path)
                fallback_seen = True
            elif kind == "refused":
                refused.append(path)
            elif kind == "blocked":
                blocked.append(path)
            elif kind == "challenge":
                challenge.append(path)
            elif kind == "redirect":
                redirects.append((path, p["info"]))
            elif kind == "error":
                cannot.append((path, p["info"]))
            else:
                verdict = self.analyze_exposure(path, label, p)
                if verdict is None:
                    safe.append(path)
                else:
                    findings.append(verdict)
                if p["truncated"]:
                    capped.append(path)
        for level, message in sorted(findings, key=lambda f: f[0] != "ALERT"):
            self.result(level, message)
        if safe:
            if len(safe) == len(EXPOSURE_PATHS):
                self.result("PASS", f"Nothing exposed. All {len(safe)} risky paths are closed.", len(safe))
            else:
                self.result("PASS", f"Closed ({len(safe)}): {short_list(safe)}", len(safe))
            if fallback_seen:
                self.detail("Note: this site shows its normal page for missing URLs; those were treated as 'closed'.")
        self.report_unchecked(len(EXPOSURE_PATHS), blocked, cannot, challenge, redirects, refused)
        if capped:
            self.result("INFO", f"Large response, checked only partly: {short_list(capped)}")

    # ---------- run ----------
    def run(self):
        print("\n" + color(f"== {TOOL_NAME} - web security config checker ==", "cyan"))
        print(f"Target: {color(self.base_url, 'blue')}")
        status, headers, body, truncated, error, final_url = self.request("/")
        if status is not None and 200 <= status < 400 or status in (401, 403):
            final = urllib.parse.urlparse(final_url)
            new_base = f"{final.scheme}://{final.netloc}"
            if final.netloc and new_base != self.base_url and same_site(self.origin, origin_of(new_base)):
                print(f"Redirect followed. Now scanning: {color(new_base, 'blue')}")
                self.base_url = new_base
                self.set_origin()

        if status is None:
            print(color(f"Homepage: cannot reach ({error})", "red"))
            if error and "certificate" in error:
                print(color("Tip: this can happen if your antivirus/proxy scans HTTPS, or your PC date/time is wrong. "
                            "Compare with: curl -I <url>", "yellow"))
            self.homepage_ok = False
        elif is_bot_challenge(status, headers, body):
            print(color("Homepage: bot protection showed a challenge page. Results will be incomplete.", "yellow"))
            self.homepage_ok = False
        elif 300 <= status < 400:
            dest = urllib.parse.urljoin(self.base_url + "/", headers.get("Location", "") or "unknown")
            print(color(f"Homepage: redirects to {self.redirect_label(dest)} ({dest}).", "yellow"))
            print(color("Run this tool again with that address for a real result.", "yellow"))
            self.homepage_ok = False
        elif 200 <= status < 300:
            print("Homepage: reached OK")
            if response_looks_like_html(headers, body):
                self.baselines.append(self.fingerprint(headers, body))
        else:
            print(color(f"Homepage: HTTP {status}. Results may be less reliable.", "yellow"))
            self.homepage_ok = False

        if status is not None and 200 <= status < 300:
            # Ask for a page that cannot exist. If the site says "200 OK", it has a catch-all page.
            fake = "/scan-check-" + "".join(random.choice("abcdef0123456789") for _ in range(10))
            b_status, b_headers, b_data, _, _, _ = self.request(fake)
            if b_status is not None and 200 <= b_status < 300 and b_data:
                self.baselines.append(self.fingerprint(b_headers, b_data))

        try:
            if status is None:
                self.heading(1, "ALL CHECKS")
                self.result("INFO", "Skipped: the site could not be reached, so nothing was checked.")
            else:
                if self.homepage_ok:
                    self.scan_headers(status, headers)
                    self.scan_disclosure(headers, status)
                    self.scan_cookies(headers, status)
                else:
                    self.heading(1, "HEADERS, SERVER INFO, COOKIES")
                    self.result("INFO", "Skipped: the homepage did not give a normal page, so its headers "
                                        "would be misleading.")
                self.scan_public_files()
                self.scan_exposure()
        except KeyboardInterrupt:
            print(color("\nStopped by user.", "yellow"))
            self.homepage_ok = False
        except Exception as exc:
            print(color(f"\nUnexpected error: {type(exc).__name__}: {str(exc)[:160]}", "red"))
            print(color("Results may be incomplete.", "yellow"))
            self.homepage_ok = False
        finally:
            c = self.counts
            incomplete = (not self.homepage_ok) or (self.total_checks and self.skipped >= 0.5 * self.total_checks)
            print("\n" + color("-" * 60, "gray"))
            print(color("SUMMARY  ", "bold") +
                  f"{color('OK', 'green')}: {c['PASS']}   {color('CHECK', 'yellow')}: {c['REVIEW']}   "
                  f"{color('ALERT', 'red')}: {c['ALERT']}   {color('INFO', 'cyan')}: {c['INFO']}")
            if c["ALERT"]:
                print(color("Fix the ALERT items first: remove the exposed files, then change any password/key shown in them.", "red"))
            if incomplete:
                print(color("SCAN INCOMPLETE: many checks could not run. Do NOT treat this as a clean result.", "yellow"))
            elif not c["ALERT"] and c["REVIEW"]:
                print(color("No serious problem found. Go through the CHECK items when you can.", "yellow"))
            elif not c["ALERT"]:
                print(color("Everything that was checked looks fine.", "green"))
            print(color("OK = fine | CHECK = look manually | ALERT = serious sign | INFO = just info", "gray"))
            print(color("Quick check only, not a full security test. Use only on sites you own.\n", "gray"))

def normalize_url(raw):
    raw = raw.strip()
    if not raw:
        raise ValueError("URL cannot be empty.")
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parsed = urllib.parse.urlparse(raw)
        # Accessing .port can raise ValueError for malformed ports.
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid URL or port. Example: https://example.com:8443") from None
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("Enter a valid website URL, e.g. https://example.com")
    if parsed.username or parsed.password:
        raise ValueError("Do not put a username or password in the URL.")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Enter only the base URL, e.g. https://example.com (no page path or query).")
    try:
        parsed.hostname.encode("idna")
    except UnicodeError:
        raise ValueError("Hostname is invalid.") from None
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Port must be between 1 and 65535.")
    # Keep an explicitly supplied port, but discard an empty path.
    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host + (f":{port}" if port is not None else "")
    return f"{parsed.scheme.lower()}://{netloc}"

def main():
    print(color("Enter only a website you own or are authorized to test.\n", "yellow"))
    try:
        target = normalize_url(input("Website URL: "))
        Checker(target).run()
    except (ValueError, EOFError) as exc:
        print(color(f"Input error: {exc}", "red"))
        sys.exit(1)
    except KeyboardInterrupt:
        print(color("\nCancelled.", "yellow"))
        sys.exit(130)

if __name__ == "__main__":
    main()
