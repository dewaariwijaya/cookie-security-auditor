#!/usr/bin/env python3
"""Cookie Security Auditor - audit Set-Cookie flags on a site you own.

Fetches one URL (following redirects, recording cookies set at every hop)
or reads saved response headers from a file, then checks every Set-Cookie
header for the flags that keep cookies safe:

  Secure     - cookie is only sent over HTTPS
  HttpOnly   - JavaScript cannot read the cookie (blunts XSS theft)
  SameSite   - limits cross-site sending (CSRF defence)
  __Host- / __Secure- name prefixes and their strict requirements
  Domain / Path scope, and overly long lifetimes

Cookie values are never printed in full: only a short masked preview,
because a session cookie value is a credential.

Standard library only. No dependencies, nothing to install.

Authorised use only: run this against sites you own or are authorised
to test. It sends a single ordinary GET request, like a browser would.
"""

import argparse
import json
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlparse

SESSION_HINTS = ("session", "sess", "auth", "token", "login", "sid", "jwt")
MAX_LIFETIME_DAYS = 400  # Chrome caps cookie lifetime at 400 days


# ---------------------------------------------------------------- parsing

def parse_set_cookie(raw):
    """Parse one Set-Cookie header value into a dict."""
    parts = [p.strip() for p in raw.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name, value = parts[0].split("=", 1)
    cookie = {
        "name": name.strip(),
        "value_preview": mask(value.strip()),
        "attributes": {},
        "flags": [],
    }
    for part in parts[1:]:
        if not part:
            continue
        if "=" in part:
            key, val = part.split("=", 1)
            cookie["attributes"][key.strip().lower()] = val.strip()
        else:
            cookie["flags"].append(part.lower())
    return cookie


def mask(value):
    if len(value) <= 4:
        return "****" if value else "(empty)"
    return value[:2] + "..." + f"({len(value)} chars)"


def parse_header_text(text):
    """Extract Set-Cookie values from saved response-header text."""
    cookies = []
    for line in text.splitlines():
        if line.lower().startswith("set-cookie:"):
            parsed = parse_set_cookie(line.split(":", 1)[1].strip())
            if parsed:
                cookies.append(parsed)
    return cookies


# ---------------------------------------------------------------- auditing

def audit_cookie(cookie, scheme):
    """Return a list of (severity, message) findings for one cookie."""
    findings = []
    name = cookie["name"]
    lower = name.lower()
    attrs = cookie["attributes"]
    flags = cookie["flags"]
    secure = "secure" in flags
    httponly = "httponly" in flags
    samesite = attrs.get("samesite", "").lower() or None
    session_like = any(hint in lower for hint in SESSION_HINTS)

    if not secure:
        if scheme == "https":
            findings.append(("high",
                "Missing Secure: this cookie can also be sent over plain "
                "HTTP, where anyone on the network can read it."))
        else:
            findings.append(("high",
                "Missing Secure, and the page itself was served over "
                "plain HTTP: the cookie travels unencrypted."))
    if not httponly:
        # Some cookies (theme, language) are meant to be read by
        # JavaScript, so only session-like names make this serious.
        severity = "high" if session_like else "low"
        findings.append((severity,
            "Missing HttpOnly: JavaScript on the page can read this "
            "cookie, so one XSS bug can steal it."
            + (" The name looks like a session/auth cookie, which makes "
               "this worse." if session_like else "")))
    if samesite is None:
        findings.append(("medium",
            "Missing SameSite: browsers default to Lax, but stating it "
            "explicitly (Lax or Strict) is safer and clearer."))
    elif samesite == "none" and not secure:
        findings.append(("high",
            "SameSite=None without Secure: modern browsers reject this "
            "combination, and cross-site cookies must be Secure."))
    elif samesite == "none":
        findings.append(("low",
            "SameSite=None: this cookie is sent on cross-site requests. "
            "Fine for embedded widgets, risky for session cookies."))
    elif samesite not in ("lax", "strict"):
        findings.append(("medium",
            f"Unrecognised SameSite value '{samesite}': browsers may "
            "ignore it. Use Lax, Strict or None."))

    if name.startswith("__Host-"):
        problems = []
        if not secure:
            problems.append("no Secure flag")
        if attrs.get("path", "/") != "/":
            problems.append("Path is not /")
        if "domain" in attrs:
            problems.append("a Domain attribute is set")
        if problems:
            findings.append(("high",
                "__Host- prefix requirements violated (" +
                ", ".join(problems) +
                "): browsers will reject this cookie outright."))
    if name.startswith("__Secure-") and not secure:
        findings.append(("high",
            "__Secure- prefix without the Secure flag: browsers will "
            "reject this cookie outright."))

    if "partitioned" in flags and not secure:
        findings.append(("high",
            "Partitioned without Secure: CHIPS partitioned cookies "
            "require Secure and SameSite=None."))

    domain = attrs.get("domain")
    if domain:
        findings.append(("low",
            f"Domain={domain}: the cookie is shared with subdomains. "
            "Omit Domain to scope it to this exact host only."))

    days = lifetime_days(attrs)
    if days is not None and days > MAX_LIFETIME_DAYS:
        findings.append(("medium",
            f"Lifetime is about {days} days: longer than the 400-day "
            "cap Chrome enforces, and a long-lived cookie is a "
            "long-lived credential if stolen."))
    return findings


def lifetime_days(attrs):
    if "max-age" in attrs:
        try:
            return int(attrs["max-age"]) // 86400
        except ValueError:
            return None
    if "expires" in attrs:
        try:
            when = parsedate_to_datetime(attrs["expires"])
        except (TypeError, ValueError):
            return None
        if when is None:
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return (when - datetime.now(timezone.utc)).days
    return None


SEVERITY_POINTS = {"high": 25, "medium": 10, "low": 3}


def build_report(source, scheme, cookies):
    audited = []
    total_points = 0
    for cookie in cookies:
        findings = audit_cookie(cookie, scheme)
        total_points += sum(SEVERITY_POINTS[s] for s, _ in findings)
        audited.append({**cookie, "findings": [
            {"severity": s, "message": m} for s, m in findings]})
    if cookies:
        score = max(0, 100 - total_points // len(cookies))
    else:
        score = None
    return {
        "source": source,
        "scheme": scheme,
        "cookie_count": len(cookies),
        "score": score,
        "grade": grade(score),
        "cookies": audited,
    }


def grade(score):
    if score is None:
        return "n/a (no cookies set)"
    for cutoff, letter in ((90, "A"), (75, "B"), (60, "C"), (40, "D")):
        if score >= cutoff:
            return letter
    return "F"


def has_serious_findings(report):
    return any(f["severity"] in ("high", "medium")
               for c in report["cookies"] for f in c["findings"])


# ---------------------------------------------------------------- fetching

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch_cookies(url, max_hops=5):
    """GET url, following redirects manually so cookies from every hop
    are recorded. Returns (final_url, [cookie, ...])."""
    opener = urllib.request.build_opener(_NoRedirect)
    cookies = []
    current = url
    for _ in range(max_hops + 1):
        request = urllib.request.Request(
            current, headers={"User-Agent": "cookie-security-auditor/1.0"})
        try:
            response = opener.open(request, timeout=15)
            headers, status = response.headers, response.status
        except urllib.error.HTTPError as err:
            headers, status = err.headers, err.code
        for raw in headers.get_all("Set-Cookie") or []:
            parsed = parse_set_cookie(raw)
            if parsed:
                cookies.append(parsed)
        location = headers.get("Location")
        if status in (301, 302, 303, 307, 308) and location:
            current = urllib.request.urljoin(current, location)
            continue
        return current, cookies
    raise ValueError(f"too many redirects (more than {max_hops})")


# ---------------------------------------------------------------- samples

SAMPLE_BAD = """\
HTTP/2 200 OK
Content-Type: text/html
Set-Cookie: session_id=abc123secretvalue; Path=/
Set-Cookie: prefs=dark-mode; Path=/; Max-Age=63072000
Set-Cookie: tracker=xyz789; Domain=.example.com; Path=/; SameSite=None
Set-Cookie: __Host-id=id4567; Path=/app
"""

SAMPLE_CLEAN = """\
HTTP/2 200 OK
Content-Type: text/html
Set-Cookie: __Host-session=abc123secretvalue; Path=/; Secure; HttpOnly; SameSite=Lax
Set-Cookie: prefs=dark-mode; Path=/; Secure; SameSite=Lax; Max-Age=2592000
"""


# ---------------------------------------------------------------- output

def print_report(report):
    print(f"Cookie audit: {report['source']}")
    if report["cookie_count"] == 0:
        print("No Set-Cookie headers found. Nothing to audit - which is "
              "itself good privacy hygiene if the site needs no cookies.")
        return
    noun = "cookie" if report["cookie_count"] == 1 else "cookies"
    print(f"{report['cookie_count']} {noun} set. "
          f"Score: {report['score']}/100 (grade {report['grade']})")
    for cookie in report["cookies"]:
        attrs = ", ".join(
            [f"{k}={v}" for k, v in cookie["attributes"].items()]
            + cookie["flags"]) or "no attributes"
        print(f"\n  {cookie['name']}={cookie['value_preview']}  [{attrs}]")
        if not cookie["findings"]:
            print("    OK: no findings.")
        for finding in cookie["findings"]:
            print(f"    [{finding['severity'].upper()}] {finding['message']}")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Audit Set-Cookie flags (Secure, HttpOnly, SameSite) "
                    "on a site you own or are authorised to test.")
    parser.add_argument("url", nargs="?",
                        help="URL to fetch, e.g. https://example.com")
    parser.add_argument("--file", metavar="PATH",
                        help="audit saved response headers from a file "
                             "instead of fetching")
    parser.add_argument("--sample", action="store_true",
                        help="audit a built-in sample with weak cookies")
    parser.add_argument("--sample-clean", action="store_true",
                        help="audit a built-in sample with strong cookies")
    parser.add_argument("--json", action="store_true",
                        help="print the report as JSON")
    args = parser.parse_args(argv)

    modes = sum([bool(args.url), bool(args.file),
                 args.sample, args.sample_clean])
    if modes != 1:
        parser.error("give exactly one of: a URL, --file, --sample, "
                     "--sample-clean")

    if args.sample or args.sample_clean:
        text = SAMPLE_CLEAN if args.sample_clean else SAMPLE_BAD
        label = "built-in clean sample" if args.sample_clean \
            else "built-in weak sample"
        report = build_report(label, "https", parse_header_text(text))
    elif args.file:
        try:
            with open(args.file, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as err:
            print(f"error: cannot read {args.file}: {err}", file=sys.stderr)
            return 2
        report = build_report(args.file, "https", parse_header_text(text))
    else:
        url = args.url
        if "://" not in url:
            url = "https://" + url
        if urlparse(url).scheme not in ("http", "https"):
            print("error: only http:// and https:// URLs are supported",
                  file=sys.stderr)
            return 2
        try:
            final_url, cookies = fetch_cookies(url)
        except (urllib.error.URLError, ValueError, TimeoutError) as err:
            print(f"error: could not fetch {url}: {err}", file=sys.stderr)
            return 2
        report = build_report(final_url, urlparse(final_url).scheme, cookies)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)
    return 1 if has_serious_findings(report) else 0


if __name__ == "__main__":
    sys.exit(main())
