#!/usr/bin/env python3
"""Self-test for ConfigSentry (configsentry.py).

Starts small fake websites on localhost whose problems are KNOWN, runs the checker on each,
and checks that the output matches the expected answer. Put this file in the same folder
as configsentry.py and run:   python test_configsentry.py
Nothing here touches the internet.
"""
import os
import subprocess
import sys
import threading
import importlib.util
import ssl
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "configsentry.py")

SPA = b"<!doctype html><html><head><title>My App</title></head><body><div id=root></div></body></html>"
GOOD_HEADERS = {
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin", "Content-Security-Policy": "default-src 'self'",
    "Strict-Transport-Security": "max-age=31536000", "Permissions-Policy": "camera=()",
    "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin",
}

def make_server(mode):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"
        def log_message(self, *a): pass
        def reply(self, code, body=b"", ctype="text/plain", headers=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)
        def do_GET(self):
            p = self.path
            if mode == "clean":                      # everything fine, real 404s
                if p == "/":
                    return self.reply(200, b"<html><head><title>Clean</title></head><body>hi</body></html>", "text/html", GOOD_HEADERS)
                if p == "/robots.txt":
                    return self.reply(200, b"User-agent: *\nAllow: /\n")
                return self.reply(404, b"nope")
            if mode == "spa_clean":                  # catch-all page, nothing exposed (false-positive test)
                if p == "/":
                    return self.reply(200, SPA, "text/html", GOOD_HEADERS)
                return self.reply(200, SPA, "text/html")
            if mode == "vulnerable":                 # real exposures hidden among a catch-all page
                if p == "/.env":
                    return self.reply(200, b"APP_NAME=x\nDB_PASSWORD=secret123\nMAIL_HOST=smtp\n")
                if p == "/.git/config":
                    return self.reply(200, b"[core]\n\trepositoryformatversion = 0\n")
                if p == "/backup.zip":
                    return self.reply(200, b"PK\x03\x04data", "application/zip")
                return self.reply(200, SPA, "text/html", GOOD_HEADERS if p == "/" else None)
            if mode == "errors":                     # server errors on some files
                if p == "/":
                    return self.reply(200, b"<html><head><title>E</title></head></html>", "text/html", GOOD_HEADERS)
                if p in ("/humans.txt", "/ads.txt", "/app-ads.txt"):
                    return self.reply(500, b"boom")
                return self.reply(404, b"nope")
            if mode == "profile_pages":              # /debug and /server-status are ordinary webpages (like user profiles)
                if p == "/":
                    return self.reply(200, b"<html><head><title>Home</title></head><body>Welcome to the home page of this site.</body></html>", "text/html", GOOD_HEADERS)
                if p in ("/debug", "/server-status"):
                    return self.reply(200, b"<html><head><title>Profile page: a user with this name</title></head><body>" + b"x" * 600 + b"</body></html>", "text/html")
                return self.reply(404, b"nope")
            if mode == "debug_real":                 # real debug / server-status pages
                if p == "/":
                    return self.reply(200, b"<html><head><title>Home</title></head><body>Welcome to the home page of this site.</body></html>", "text/html", GOOD_HEADERS)
                if p == "/debug":
                    return self.reply(200, b"<html><body>Traceback (most recent call last): File app.py</body></html>", "text/html")
                if p == "/server-status":
                    return self.reply(200, b"<html><body>Apache Server Status for host. Server Version: Apache/2.4</body></html>", "text/html")
                return self.reply(404, b"nope")
            if mode == "needs_accept":               # answers 406 unless the request has an Accept header
                if self.headers.get("Accept") is None:
                    return self.reply(406, b"Not Acceptable")
                if p == "/":
                    return self.reply(200, b"<html><head><title>Home</title></head><body>Welcome to the home page of this site.</body></html>", "text/html", GOOD_HEADERS)
                if p == "/robots.txt":
                    return self.reply(200, b"User-agent: *\nAllow: /\n")
                return self.reply(404, b"nope")
            if mode == "leaks":                      # real leaks hidden behind a catch-all page
                if p == "/phpinfo.php":
                    return self.reply(200, b"<html><head><title>phpinfo()</title></head><body>PHP Version 8.1.2 Build Date Jan 1</body></html>", "text/html")
                if p == "/.DS_Store":
                    return self.reply(200, b"\x00\x00\x00\x01Bud1\x00\x00", "application/octet-stream")
                if p == "/db.sql":
                    return self.reply(200, b"-- MySQL dump 10.13\nCREATE TABLE users (id int);\nINSERT INTO users VALUES (1);\n")
                if p == "/actuator/env":
                    return self.reply(200, b'{"activeProfiles":[],"propertySources":[]}', "application/json")
                if p == "/.htpasswd":
                    return self.reply(200, b"admin:$apr1$abc$xyz\n")
                return self.reply(200, SPA, "text/html", GOOD_HEADERS if p == "/" else None)
            if mode == "html_lookalikes":            # ordinary articles that merely MENTION php / sql words
                if p == "/":
                    return self.reply(200, b"<html><head><title>Home</title></head><body>Welcome to the home page of this site.</body></html>", "text/html", GOOD_HEADERS)
                if p in ("/phpinfo.php", "/db.sql", "/actuator/env", "/.htpasswd", "/.DS_Store"):
                    return self.reply(200, b"<html><head><title>Blog article</title></head><body>Learn the PHP version rules, how to create table and insert into it, and more. " + b"y" * 500 + b"</body></html>", "text/html")
                return self.reply(404, b"nope")
            if mode == "refused406":                 # 406 on a few paths, normal 404 elsewhere
                if p == "/":
                    return self.reply(200, b"<html><head><title>Home</title></head><body>Welcome to the home page of this site.</body></html>", "text/html", GOOD_HEADERS)
                if p in ("/sitemap.xml", "/ads.txt", "/backup.zip"):
                    return self.reply(406, b"Not Acceptable")
                return self.reply(404, b"nope")
            if mode == "refuse_all":                 # a firewall that answers 406 to everything except the homepage
                if p == "/":
                    return self.reply(200, b"<html><head><title>Home</title></head><body>Welcome to the home page of this site.</body></html>", "text/html", GOOD_HEADERS)
                return self.reply(406, b"Not Acceptable")
            if mode == "challenge":                  # bot protection on everything
                return self.reply(403, b"<html><title>Just a moment...</title></html>", "text/html", {"cf-mitigated": "challenge"})
            if mode == "cross_redirect":
                return self.reply(301, b"", headers={"Location": "https://example.org/"})
    server = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server

def run_tool(url):
    r = subprocess.run([sys.executable, TOOL], input=url + "\n", capture_output=True, text=True,
                       timeout=200, env={**os.environ, "NO_COLOR": "1"})
    return r.stdout + r.stderr

# (name, server mode or fixed url, strings that MUST appear, strings that must NOT appear)
CASES = [
    ("Clean site: no false alarms", "clean",
     ["Nothing exposed. All 13 risky paths are closed.", "Found: /robots.txt", "Set correctly (7)"],
     ["[ALERT]", "SCAN INCOMPLETE"]),
    ("Catch-all (SPA) site, nothing exposed: no false positive", "spa_clean",
     ["Nothing exposed. All 13 risky paths are closed.", "treated as 'closed'"],
     ["[ALERT]", "/debug responds", "Found: /robots.txt"]),
    ("Real exposures hidden behind a catch-all page: must be caught", "vulnerable",
     ["[ALERT] /.env is OPEN", "[ALERT] /.git/config is OPEN", "[ALERT] /backup.zip looks like"],
     ["SCAN INCOMPLETE"]),
    ("Server errors (HTTP 500) on some files", "errors",
     ["Could not check - HTTP 500 (3)", "500 = server error"],
     ["[ALERT]"]),
    ("Ordinary webpage at /debug and /server-status: no false CHECK", "profile_pages",
     ["/debug shows a normal webpage", "/server-status shows a normal webpage"],
     ["[CHECK] /debug", "[CHECK] /server-status", "[ALERT]"]),
    ("Real debug / server-status pages are still caught", "debug_real",
     ["[ALERT] /debug is OPEN", "[ALERT] /server-status is OPEN"],
     ["SCAN INCOMPLETE"]),
    ("Server that answers 406 unless an Accept header is sent", "needs_accept",
     ["Found: /robots.txt"],
     ["HTTP 406", "SCAN INCOMPLETE"]),
    ("Real leaks (phpinfo, .DS_Store, SQL dump, actuator, .htpasswd) behind a catch-all page", "leaks",
     ["[ALERT] /phpinfo.php is OPEN", "[ALERT] /.DS_Store is OPEN", "[ALERT] /db.sql looks like a database dump",
      "[ALERT] /actuator/env is OPEN", "[ALERT] /.htpasswd is OPEN"],
     ["SCAN INCOMPLETE"]),
    ("Normal articles that only mention php/sql words: no false ALERT", "html_lookalikes",
     ["Nothing exposed. All 13 risky paths are closed."],
     ["[ALERT]", "[CHECK] /"]),
    ("HTTP 406 on a few paths is explained, not treated as an error", "refused406",
     ["Server refused the request - HTTP 406 (", "no such file here"],
     ["Could not check - HTTP 406", "SCAN INCOMPLETE", "[ALERT]"]),
    ("Firewall that refuses (406) almost everything: scan marked unreliable", "refuse_all",
     ["Almost every path was denied or refused", "SCAN INCOMPLETE"],
     ["Nothing exposed"]),
    ("Bot-protection challenge page", "challenge",
     ["bot protection showed a challenge page", "Bot protection stopped the scanner", "SCAN INCOMPLETE"],
     ["Set correctly", "Nothing exposed"]),
    ("Redirect to a DIFFERENT site is not followed", "cross_redirect",
     ["redirects to another site", "SCAN INCOMPLETE"],
     ["Nothing exposed"]),
    ("Site that does not exist", "http://127.0.0.1:1",
     ["cannot reach", "SCAN INCOMPLETE"],
     ["Nothing exposed"]),
]

def unit_tests():
    spec = importlib.util.spec_from_file_location("tool", TOOL)
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    o = tool.origin_of
    redirect_cases = [
        ("https://a.com", "https://www.a.com/", True), ("https://www.a.com", "https://a.com/", True),
        ("http://a.com", "https://a.com/", True), ("https://a.com", "http://a.com/", False),
        ("https://a.com", "https://evil.com/", False), ("https://a.com", "https://a.com.evil.com/", False),
    ]
    results = []
    for old, new, expected in redirect_cases:
        results.append((f"same_site {old} -> {new} should be {expected}", tool.same_site(o(old), o(new)) == expected))
    tls = ssl.SSLCertVerificationError(1, "certificate verify failed")
    tls.verify_message = "self-signed certificate in certificate chain"
    results.append(("TLS error shows the reason (direct)", "self-signed certificate" in tool.classify_request_error(tls)))
    results.append(("TLS error shows the reason (wrapped)", "self-signed certificate" in tool.classify_request_error(urllib.error.URLError(tls))))
    checker = tool.Checker("https://www.python.org")
    label_cases = [("http://www.python.org", "plain HTTP"), ("http://python.org", "plain HTTP"),
                   ("https://evil.com", "another site"), ("https://www.python.org:8443", "different port")]
    for dest, expected in label_cases:
        results.append((f"redirect label {dest} should mention '{expected}'", expected in checker.redirect_label(dest)))
    return results

def main():
    total = failed = 0
    for name, target, must, must_not in CASES:
        server = None
        url = target
        if not target.startswith("http"):
            server = make_server(target)
            url = f"http://127.0.0.1:{server.server_address[1]}"
        print(f"\n--- {name}")
        out = run_tool(url)
        for text in must:
            total += 1
            ok = text in out
            failed += not ok
            print(f"   {'PASS' if ok else 'FAIL'}  should contain:     {text!r}")
        for text in must_not:
            total += 1
            ok = text not in out
            failed += not ok
            print(f"   {'PASS' if ok else 'FAIL'}  should NOT contain: {text!r}")
        if server:
            server.shutdown()
    print("\n--- Redirect rule (unit tests)")
    for name, ok in unit_tests():
        total += 1
        failed += not ok
        print(f"   {'PASS' if ok else 'FAIL'}  {name}")
    print(f"\nRESULT: {total - failed}/{total} checks passed" + ("" if not failed else f"  ({failed} FAILED)"))
    sys.exit(1 if failed else 0)

if __name__ == "__main__":
    main()
