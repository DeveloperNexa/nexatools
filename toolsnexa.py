#!/usr/bin/env python3

import argparse
import json
import os
import re
import sys
import time
import uuid
import threading
from functools import wraps
from collections import deque
from dataclasses import asdict, dataclass
from html.parser import HTMLParser
from urllib.error import HTTPError
from urllib.parse import (
    parse_qsl, urlencode, urljoin, urlparse, urlunparse, urldefrag
)
from urllib.request import Request, build_opener

VERSION = "6.3"
UA = f"Nexa-XSS-Analyzer/{VERSION}"
MAX_BODY = 2_000_000

# Terminal color. On by default when stdout is a real terminal and the
# user hasn't opted out; main() may flip this off via --no-color or the
# NO_COLOR env var (https://no-color.org) before anything is printed.
_GREEN = "\033[92m"
_RESET = "\033[0m"
COLOR_ENABLED = sys.stdout.isatty() and "NO_COLOR" not in os.environ


def green(text):
    """Wrap text in green ANSI codes when color is enabled, else return
    it unchanged -- so output still reads fine when piped to a file."""
    return f"{_GREEN}{text}{_RESET}" if COLOR_ENABLED else text


class LoadingSpinner:
    """Small animated status indicator; detailed per-item progress stays hidden."""
    FRAMES = ("|", "/", "-", "\\")

    def __init__(self, message):
        self.message = message
        self.stop_event = threading.Event()
        self.thread = None

    def __enter__(self):
        if sys.stdout.isatty():
            self.thread = threading.Thread(target=self._animate, daemon=True)
            self.thread.start()
        else:
            print(green(f"[+] {self.message} — Loading..."), flush=True)
        return self

    def _animate(self):
        index = 0
        while not self.stop_event.is_set():
            frame = self.FRAMES[index % len(self.FRAMES)]
            sys.stdout.write("\r" + green(f"[{frame}] {self.message} — Loading..."))
            sys.stdout.flush()
            index += 1
            self.stop_event.wait(0.12)

    def __exit__(self, exc_type, exc, tb):
        self.stop_event.set()
        status = "failed" if exc_type else "completed"
        mark = "!" if exc_type else "+"
        if self.thread:
            self.thread.join()
            sys.stdout.write("\r\033[K" + green(f"[{mark}] {self.message} {status}.") + "\n")
            sys.stdout.flush()
        else:
            print(green(f"[{mark}] {self.message} {status}."), flush=True)
        return False


def with_loading(message):
    """Run a scan stage behind a compact animated Loading... indicator."""
    def decorate(function):
        @wraps(function)
        def wrapped(self, *args, **kwargs):
            with LoadingSpinner(message):
                return function(self, *args, **kwargs)
        return wrapped
    return decorate

# Characters that matter for telling "escaped" from "exploitable". These are
# syntax probes, not a functional payload: nothing here executes anything,
# it only reveals whether the app encodes these characters on output.
PROBE_CHARS = ["<", ">", '"', "'"]

SECURITY_HEADERS = {
    "content-security-policy": "Mitigates impact of DOM/reflected XSS by restricting script sources.",
    "x-content-type-options": "Prevents MIME-sniffing that can turn non-script responses into script contexts.",
    "x-frame-options": "Mitigates clickjacking; not XSS-specific but commonly reviewed alongside it.",
    "strict-transport-security": "Forces HTTPS; relevant to session/cookie protection, not XSS directly.",
    "x-xss-protection": "Legacy browser XSS filter header (deprecated in modern browsers, still worth noting).",
}

# Secret/credential patterns commonly leaked in frontend JS. The full
# matched value is shown in the findings; nothing is sent anywhere.
SECRET_PATTERNS = {
    "AWS Access Key ID": r"\bAKIA[0-9A-Z]{16}\b",
    "Google API Key": r"\bAIza[0-9A-Za-z\-_]{35}\b",
    "Stripe Live Secret Key": r"\bsk_live_[0-9a-zA-Z]{24,}\b",
    "Slack Token": r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b",
    "JWT": r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
    "Private Key Block": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----",
    "Generic API key/secret assignment": (
        r"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|client[_-]?secret)"
        r"\s*[:=]\s*[\"']([A-Za-z0-9_\-/+]{16,})[\"']"
    ),
}

# A small, standard set of commonly-checked sensitive paths. Only a bare
# GET is sent to each; this is passive recon (does it respond, with what),
# never an attack, and only against the one target the user supplies.
COMMON_SENSITIVE_PATHS = [
    "/.env", "/.git/HEAD", "/.git/config", "/.DS_Store", "/.htpasswd",
    "/wp-config.php.bak", "/config.php.bak", "/backup.sql", "/backup.zip",
    "/server-status", "/phpinfo.php", "/.aws/credentials",
]

# Selectable scan modules, shown in the interactive menu and accepted by
# --modules. Order here is the order they're listed/run in.
MODULE_INFO = {
    "headers": "Security response headers (CSP, X-Frame-Options, HSTS, ...)",
    "paths":   "Common sensitive paths probe (.env, .git, backups, ...)",
    "xss":     "Reflected-input / XSS parameter testing",
    "js":      "JS source/sink mapping & frontend API route inventory",
    "cookies": "Cookie security flags (Secure / HttpOnly / SameSite)",
    "secrets": "Exposed secret/credential pattern scan",
    "mixed":   "Mixed content detection (http:// assets on an https:// page)",
}
MODULE_ORDER = ["headers", "paths", "xss", "js", "cookies", "secrets", "mixed"]
# Modules that depend on the crawler having discovered pages/forms/JS first.
MODULES_NEEDING_CRAWL = {"xss", "js", "cookies", "secrets", "mixed"}
# Finding kinds whose evidence (secret value, file contents, Set-Cookie
# header) is printed directly in the terminal report.
SHOW_EVIDENCE_KINDS = {
    "Exposed secret/credential pattern",
    "Potentially exposed sensitive path",
    "Cookie missing security flag(s)",
}


SKIP_EXT = re.compile(
    r"\.(?:png|jpe?g|gif|svg|webp|ico|css|pdf|zip|gz|woff2?|ttf|eot|"
    r"mp[34]|avi|mov|docx?|xlsx?|pptx?)$", re.I
)

SOURCES = {
    "location.search": r"\blocation\s*\.\s*search\b",
    "location.hash": r"\blocation\s*\.\s*hash\b",
    "location.href": r"\blocation\s*\.\s*href\b",
    "document.URL": r"\bdocument\s*\.\s*URL\b",
    "document.documentURI": r"\bdocument\s*\.\s*documentURI\b",
    "document.referrer": r"\bdocument\s*\.\s*referrer\b",
    "window.name": r"\bwindow\s*\.\s*name\b",
    "URLSearchParams": r"\bURLSearchParams\b",
    "postMessage event data": r"\bevent\s*\.\s*data\b",
    "message event data": r"\bdata\s*\.\s*data\b",
}
SINKS = {
    "innerHTML": r"\.innerHTML\s*=",
    "outerHTML": r"\.outerHTML\s*=",
    "insertAdjacentHTML": r"\.insertAdjacentHTML\s*\(",
    "document.write": r"\bdocument\s*\.\s*write(?:ln)?\s*\(",
    "eval": r"\beval\s*\(",
    "new Function": r"\bnew\s+Function\s*\(",
    "setTimeout": r"\bsetTimeout\s*\(",
    "setInterval": r"\bsetInterval\s*\(",
    "jQuery html": r"\.html\s*\(",
}
API_ROUTE = re.compile(
    r"""(?P<q>["'`])(?P<path>(?:https?://[^"'`\s]+|/[^"'`\s]{1,180}))(?P=q)"""
)
API_HINT = re.compile(r"/(?:api|graphql|rest|v[0-9]+)(?:/|$)", re.I)


@dataclass
class Finding:
    kind: str
    severity: str
    page: str
    asset: str
    line: int
    column: int
    source: str
    sink: str
    evidence: str
    confidence: str
    explanation: str
    exploitability: str = ""
    location_detail: str = ""
    exploit_detail: str = ""
    poc_url: str = ""


class HTMLDiscoverer(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.links = []
        self.scripts = []
        self.forms = []
        self.form = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag.lower() in ("a", "area") and a.get("href"):
            self.links.append(a["href"])
        if tag.lower() == "script" and a.get("src"):
            self.scripts.append(a["src"])
        if tag.lower() == "form":
            self.form = {"method": a.get("method", "get").lower(),
                         "action": a.get("action", ""), "fields": []}
        elif self.form is not None and tag.lower() in ("input", "textarea", "select"):
            name = a.get("name")
            typ = a.get("type", "text").lower()
            if name and typ not in ("submit", "button", "reset", "file", "image"):
                self.form["fields"].append(name)

    def handle_endtag(self, tag):
        if tag.lower() == "form" and self.form is not None:
            self.forms.append(self.form)
            self.form = None


class MarkerParser(HTMLParser):
    """Finds where a marker lands in the parsed document, including which
    tag/attribute it sits in and the raw quote style of that attribute, so
    the caller can tell whether an unescaped quote in the marker would
    actually break out of it."""

    def __init__(self, marker):
        super().__init__(convert_charrefs=False)
        self.marker = marker
        self.hit = None
        self.in_script = False
        self.quote_char = None

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "script":
            self.in_script = True
        for name, value in attrs:
            if value and self.marker in value and self.hit is None:
                raw_tag_text = self.get_starttag_text() or ""
                m = re.search(re.escape(name) + r"""\s*=\s*(["']?)""", raw_tag_text, re.I)
                quote = m.group(1) if m and m.group(1) else None
                self.hit = ("HTML attribute", tag, name)
                self.quote_char = quote

    def handle_endtag(self, tag):
        if tag.lower() == "script":
            self.in_script = False

    def handle_data(self, data):
        if self.marker in data and self.hit is None:
            ctx = "Inline <script> text" if self.in_script else "HTML text node"
            self.hit = (ctx, "script" if self.in_script else "-", "-")

    def handle_comment(self, data):
        if self.marker in data and self.hit is None:
            self.hit = ("HTML comment", "-", "-")


def classify_exploitability(context, quote_char, raw_hits):
    """Given where the marker landed and which probe characters (<,>,",')
    survived un-encoded, judge how likely this reflection is to be a real,
    exploitable XSS -- vs. just an escaped/harmless reflection -- and
    return the manual-verification payload(s) a tester would try next,
    kept as clean literal strings (separate from the impact description)
    so the caller can drop one straight into a test URL. This is still a
    heuristic: always confirm manually in a browser before reporting as a
    confirmed finding -- these payloads are suggestions for a human to try
    by hand; this tool never sends or executes them itself.
    Returns (verdict, note, [payload, ...], impact_text)."""
    has_lt = "<" in raw_hits
    has_gt = ">" in raw_hits
    has_dq = '"' in raw_hits
    has_sq = "'" in raw_hits

    if context in ("HTML text node", "HTML comment") and has_lt and has_gt:
        return ("Likely exploitable",
                "HTML tags are not encoded here; a crafted tag could be "
                "injected into page markup. Confirm by rendering the page "
                "with a tag-based probe in a browser.",
                ["<script>alert(document.domain)</script>",
                 "<img src=x onerror=alert(document.domain)>"],
                "If it fires: arbitrary JS execution in the victim's "
                "session (cookie/session theft, UI redress, keylogging, "
                "forced actions).")
    if context == "Inline <script> text" and (has_sq or has_dq):
        q = quote_char or ("'" if has_sq else '"')
        return ("Likely exploitable",
                "Reflected inside an inline <script> block with an "
                "unescaped quote; may allow breaking out of a JS string "
                "literal. Confirm the surrounding JS syntax by hand.",
                [f"{q}-alert(document.domain)-{q}", f"{q};alert(document.domain);//"],
                "Adjust to the exact surrounding JS statement; if it "
                "fires: arbitrary JS execution in page context.")
    if context == "HTML attribute":
        if quote_char == '"' and has_dq:
            return ("Likely exploitable",
                    "Reflected inside a double-quoted attribute and the "
                    "double quote is not encoded; a crafted attribute value "
                    "could close the attribute and inject new markup. "
                    "Confirm the resulting attribute boundary by hand.",
                    ['"><script>alert(document.domain)</script>',
                     '" onmouseover="alert(document.domain)'],
                    "If it fires: arbitrary JS execution via injected "
                    "attribute/markup.")
        if quote_char == "'" and has_sq:
            return ("Likely exploitable",
                    "Reflected inside a single-quoted attribute and the "
                    "single quote is not encoded; a crafted attribute value "
                    "could close the attribute. Confirm by hand.",
                    ["'><script>alert(document.domain)</script>",
                     "' onmouseover='alert(document.domain)"],
                    "If it fires: arbitrary JS execution via injected "
                    "attribute/markup.")
        if quote_char is None and (has_sq or has_dq or (has_lt and has_gt)):
            return ("Possibly exploitable",
                    "Attribute appears unquoted; unencoded whitespace/"
                    "angle-bracket characters could terminate the attribute "
                    "early. Needs manual confirmation.",
                    ["x onmouseover=alert(document.domain) x"],
                    "Leading space may terminate the unquoted attribute, "
                    "then add a new event-handler attribute; if it fires: "
                    "arbitrary JS execution.")
    if has_lt or has_gt or has_dq or has_sq:
        return ("Needs manual review",
                "Some syntax characters are reflected un-encoded, but not "
                "in a context this tool can confirm breaks out. Review the "
                "surrounding markup by hand.",
                ["<>"],
                "Try a minimal <> or quote probe by hand to see what "
                "actually terminates the current context.")
    return ("Low / escaped",
            "Reflected value appears HTML-encoded; no obvious breakout "
            "with the probe characters tested.", [], None)


def line_col(text, offset):
    line = text.count("\n", 0, offset) + 1
    start = text.rfind("\n", 0, offset) + 1
    end = text.find("\n", offset)
    if end == -1:
        end = len(text)
    col = offset - start + 1
    row = text[start:end]
    if len(row) > 260:
        # Minified file: show a window around the match, not the start
        # of a multi-kilobyte line.
        lo = max(0, col - 1 - 100)
        row = row[lo:lo + 260]
    return line, col, row.strip()


class Nexa:
    def __init__(self, target, args, modules=None):
        self.target = target
        self.parts = urlparse(target)
        self.opener = build_opener()
        self.args = args
        # Which checks the user picked (menu or --modules). Defaults to
        # everything, so calling this programmatically with no `modules`
        # keeps the old full-scan behavior.
        self.modules = set(modules) if modules is not None else set(MODULE_ORDER)
        self.queue = deque([target])
        self.pages = set()
        self.assets = set()
        self.inputs = set()
        self.findings = []
        self.api_routes = set()
        # JavaScript exposure inventory is informational: references alone
        # do not prove that a secret or vulnerability is exposed.
        self.js_cookie_refs = set()
        self.js_storage_refs = set()
        self.js_api_calls = set()
        self.errors = []
        self.requests = 0
        self.cookies_seen = set()

    def normalize(self, url):
        url, _ = urldefrag(url)
        p = urlparse(url)
        if p.scheme not in ("http", "https") or not p.netloc:
            return None
        # Compare host only: a site that redirects http -> https must not
        # make every discovered link look "off-site".
        if p.netloc.lower() != self.parts.netloc.lower():
            return None
        if SKIP_EXT.search(p.path):
            return None
        return url

    def _request(self, url):
        """Fetch one URL. Returns (final_url, text, status, headers)."""
        if self.requests:
            time.sleep(self.args.delay)
        self.requests += 1
        req = Request(url, headers={"User-Agent": UA})
        try:
            response = self.opener.open(req, timeout=self.args.timeout)
        except HTTPError as err:
            # HTTP 4xx/5xx responses are still useful scan results (for example,
            # a denied path or a page protected by an access-control rule).
            # NOTE: `except ... as name` deletes `name` when the block ends,
            # so the error must be copied to another variable here.
            response = err
        with response:
            raw = response.read(MAX_BODY)
            charset = response.headers.get_content_charset() or "utf-8"
            final = response.geturl()
            self._check_cookies(response.headers, final)
            try:
                text = raw.decode(charset, errors="replace")
            except LookupError:  # server announced an unknown charset
                text = raw.decode("utf-8", errors="replace")
            return final, text, response.code, response.headers

    def get(self, url):
        final, text, status, headers = self._request(url)
        return final, text, status, headers.get("Content-Type", "")

    def _check_cookies(self, headers, page_url):
        """Review Set-Cookie flags. The full Set-Cookie header (name and
        value) is shown as evidence in the report."""
        if "cookies" not in self.modules:
            return
        try:
            raw_cookies = headers.get_all("Set-Cookie") or []
        except AttributeError:
            single = headers.get("Set-Cookie")
            raw_cookies = [single] if single else []
        for raw in raw_cookies:
            name = raw.split("=", 1)[0].strip()
            if not name or name in self.cookies_seen:
                continue
            self.cookies_seen.add(name)
            # Parse real attributes (after the first ';') instead of
            # substring-searching, so a cookie NAME/VALUE containing
            # "secure" can't hide a missing flag.
            attrs = {a.strip().split("=", 1)[0].lower() for a in raw.split(";")[1:]}
            missing = []
            if "secure" not in attrs:
                missing.append("Secure")
            if "httponly" not in attrs:
                missing.append("HttpOnly")
            if "samesite" not in attrs:
                missing.append("SameSite")
            if not missing:
                continue
            looks_sensitive = any(
                kw in name.lower()
                for kw in ("session", "auth", "token", "sid", "jwt", "login")
            )
            severity = "High" if looks_sensitive and ("Secure" in missing or "HttpOnly" in missing) else "Medium"
            self.findings.append(Finding(
                kind="Cookie missing security flag(s)", severity=severity,
                page=page_url, asset=page_url, line=0, column=0,
                source="Set-Cookie response header", sink=f"cookie: {name}",
                evidence=f"Set-Cookie: {raw}", confidence="Direct observation",
                exploitability="N/A" if not looks_sensitive else "Increases XSS/session-theft impact",
                location_detail=f"{page_url} -- cookie '{name}' set without {', '.join(missing)}",
                exploit_detail=(
                    "Without HttpOnly, any XSS finding above can read this cookie via "
                    "document.cookie and exfiltrate it. Without Secure, it can be sent "
                    "over plain HTTP and intercepted. Without SameSite, it is more "
                    "exposed to CSRF." if missing else ""
                ),
                explanation=f"Cookie '{name}' is missing: {', '.join(missing)}."
            ))

    def _check_mixed_content(self, page_url, resource_url):
        if "mixed" not in self.modules:
            return
        if urlparse(page_url).scheme == "https" and urlparse(resource_url).scheme == "http":
            self.findings.append(Finding(
                kind="Mixed content (insecure resource on HTTPS page)",
                severity="Medium", page=page_url, asset=resource_url,
                line=0, column=0, source="HTML <script src>",
                sink=resource_url, evidence=resource_url,
                confidence="Direct observation",
                exploitability="Allows network MITM to tamper with the loaded script",
                location_detail=f"{page_url} loads {resource_url} over plain HTTP",
                exploit_detail=(
                    "A network attacker (e.g. on shared Wi-Fi) could intercept this "
                    "plain-HTTP request and inject malicious JavaScript, which would "
                    "then run with the privileges of the HTTPS page. Verify by "
                    "intercepting the request with a proxy on a test network."
                ),
                explanation="Script loaded over http:// on an https:// page; most browsers block or warn on this, but it should still be fixed."
            ))

    def scan_secrets(self, content, location_url):
        if "secrets" not in self.modules:
            return
        for name, pattern in SECRET_PATTERNS.items():
            for m in re.finditer(pattern, content):
                # Use the LAST matched group (the actual secret value), not
                # group(1) -- for patterns like the generic key/value one,
                # group(1) is the key NAME ("api_key") and the value is a
                # later group. Falls back to the whole match for patterns
                # with no groups at all.
                value = m.group(m.lastindex) if m.lastindex else m.group(0)
                ln, col, excerpt = line_col(content, m.start())
                self.findings.append(Finding(
                    kind="Exposed secret/credential pattern", severity="High",
                    page=location_url, asset=location_url, line=ln, column=col,
                    source="Static pattern match in response body", sink=name,
                    evidence=f"{name}: {value}  |  {excerpt}", confidence="Pattern match; verify the key is live/real before reporting",
                    exploitability="Depends on validity/scope of the key",
                    location_detail=f"{location_url} -- {name} found at line {ln}, column {col}",
                    exploit_detail=(
                        f"If this {name} is valid and not revoked/scoped-down, it could allow "
                        "unauthorized API calls, data access, or service abuse under the "
                        "application's credentials. Confirm validity out-of-band (e.g. with the "
                        "service owner) before including impact claims in the report -- never "
                        "test the key against the live service without separate authorization."
                    ),
                    explanation=f"Matched pattern for {name}; full value shown in evidence."
                ))

    @with_loading("Crawling pages")
    def crawl(self):
        while self.queue and len(self.pages) < self.args.max_pages:
            url = self.queue.popleft()
            if url in self.pages:
                continue
            self.pages.add(url)
            try:
                final, body, status, ctype = self.get(url)
                if status < 200 or status >= 300:
                    continue
                if "html" not in ctype.lower() and not re.search(r"<html|<form|<a\s", body[:2500], re.I):
                    continue
                self.scan_secrets(body, final)
                parser = HTMLDiscoverer()
                parser.feed(body)
                for link in parser.links:
                    candidate = self.normalize(urljoin(final, link))
                    if candidate and candidate not in self.pages and candidate not in self.queue:
                        self.queue.append(candidate)
                for src in parser.scripts:
                    resolved = urljoin(final, src)
                    self._check_mixed_content(final, resolved)
                    asset = self.normalize(resolved)
                    if asset:
                        self.assets.add(asset)
                for form in parser.forms:
                    action = self.normalize(urljoin(final, form["action"] or final))
                    if not action:
                        continue
                    if form["method"] == "get":
                        for field in form["fields"]:
                            self.inputs.add((action, field))
                for key, _ in parse_qsl(urlparse(final).query, keep_blank_values=True):
                    self.inputs.add((final, key))
            except Exception as e:
                self.errors.append(f"{url}: {e}")

    @staticmethod
    def _classify_probe_window(window):
        """Sequentially match PROBE_CHARS against the text right after the
        token, in the order they were sent. Each char is either reflected
        literally (raw -> returned in raw_hits), reflected as an HTML
        entity (safe, skipped), or missing/altered (stops the walk, since
        the remaining characters can no longer be matched positionally)."""
        entities = {
            "<": ["&lt;"],
            ">": ["&gt;"],
            '"': ["&quot;", "&#34;", "&#x22;"],
            "'": ["&#39;", "&#x27;", "&apos;"],
        }
        raw_hits = []
        pos = 0
        for c in PROBE_CHARS:
            if window[pos:pos + 1] == c:
                raw_hits.append(c)
                pos += 1
                continue
            matched = False
            for ent in entities.get(c, []):
                if window[pos:pos + len(ent)] == ent:
                    pos += len(ent)
                    matched = True
                    break
            if not matched:
                break  # character stripped, re-ordered, or escaped another way
        return raw_hits

    @with_loading("XSS analysis")
    def test_reflection(self):
        for url, field in sorted(self.inputs):
            token = "nexa" + uuid.uuid4().hex[:10]
            # The probe is still inert: a random token plus the four syntax
            # characters needed to detect escaping. No tag/script payload,
            # nothing that executes if rendered.
            probe = token + "".join(PROBE_CHARS)
            p = urlparse(url)
            pairs = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True) if k != field]
            pairs.append((field, probe))
            test_url = urlunparse(p._replace(query=urlencode(pairs)))
            try:
                final, body, status, _ = self.get(test_url)
                if token not in body:
                    continue  # not reflected at all

                offset = body.find(token)
                line, col, excerpt = line_col(body, offset)

                # Walk the bytes right after the token, in the exact order
                # the probe characters were sent, and classify each one as
                # "raw" (reflected literally -> not encoded) or "entity"
                # (HTML-encoded -> safe) or "dropped" (stripped/altered,
                # stops the walk since order is no longer guaranteed).
                raw_hits = self._classify_probe_window(
                    body[offset + len(token):offset + len(token) + 80]
                )

                parser = MarkerParser(token)
                try:
                    parser.feed(body)
                except Exception:
                    pass
                context, tag, attr = parser.hit or ("Unclassified", "-", "-")
                quote_char = getattr(parser, "quote_char", None)

                verdict, note, payloads, impact = classify_exploitability(context, quote_char, raw_hits)
                severity = {
                    "Likely exploitable": "High",
                    "Possibly exploitable": "Medium",
                    "Needs manual review": "Medium",
                    "Low / escaped": "Informational",
                }.get(verdict, "Informational")

                location_detail = (
                    f"GET parameter '{field}' on {url} -> reflected in response from "
                    f"{final}, line {line}, column {col}, context: {context}"
                    + (f" (tag=<{tag}> attribute='{attr}')" if context == "HTML attribute" else "")
                )

                # Build a ready-to-open PoC URL from the first suggested
                # payload, so a tester can paste it straight into a browser
                # to confirm by hand -- this only constructs a URL string,
                # it is never requested or rendered by this tool itself.
                poc_url = ""
                if payloads:
                    poc_pairs = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True) if k != field]
                    poc_pairs.append((field, payloads[0]))
                    poc_url = urlunparse(urlparse(url)._replace(query=urlencode(poc_pairs)))

                exploit_detail = (
                    f"Suggested payload(s) to try by hand: {' | '.join(payloads)}. {impact}"
                    if payloads else
                    "No exploitation path identified by this heuristic; value appears encoded on output."
                )

                self.findings.append(Finding(
                    kind="Reflected input", severity=severity, page=url, asset=final,
                    line=line, column=col, source=f"GET parameter: {field}",
                    sink=f"{context}; tag={tag}; attribute={attr}; quote={quote_char or 'n/a'}",
                    evidence=excerpt, confidence="Heuristic; confirm manually before reporting",
                    exploitability=verdict,
                    location_detail=location_detail,
                    exploit_detail=exploit_detail,
                    poc_url=poc_url,
                    explanation=f"Un-encoded probe characters found: {raw_hits or 'none'}. {note}"
                ))
            except Exception as e:
                self.errors.append(f"Reflection {url} [{field}]: {e}")

    def check_headers(self):
        try:
            final, _, _, resp_headers = self._request(self.target)
            headers = {k.lower(): v for k, v in resp_headers.items()}
        except Exception as e:
            self.errors.append(f"Header check: {e}")
            return
        for name, note in SECURITY_HEADERS.items():
            value = headers.get(name)
            if not value:
                self.findings.append(Finding(
                    kind="Missing security header", severity="Informational",
                    page=self.target, asset=self.target, line=0, column=0,
                    source="HTTP response headers", sink=name,
                    evidence="(header absent)", confidence="Direct observation",
                    exploitability="N/A",
                    location_detail=f"{self.target} -- response header '{name}' not present",
                    exploit_detail="Not directly exploitable on its own; weakens defense-in-depth against XSS findings above.",
                    explanation=note
                ))

    @with_loading("Sensitive path checks")
    def probe_sensitive_paths(self):
        # No internal gate needed here: main() only calls this method at
        # all when the "paths" module was selected.
        base = urlparse(self.target)
        root = f"{base.scheme}://{base.netloc}"
        # Some applications return HTTP 200 for every unknown URL. Compare
        # candidate bodies against a random, nonexistent path to reduce false positives.
        baseline_body = None
        baseline_status = None
        try:
            nonce_path = "/.nexa-not-found-" + uuid.uuid4().hex
            _, baseline_body, baseline_status, _ = self.get(root + nonce_path)
        except Exception:
            pass
        baseline_fingerprint = re.sub(r"\s+", " ", (baseline_body or "").strip())[:500]
        for path in COMMON_SENSITIVE_PATHS:
            url = root + path
            try:
                final, body, status, ctype = self.get(url)
            except HTTPError:
                continue
            except Exception as e:
                self.errors.append(f"Path probe {path}: {e}")
                continue
            fingerprint = re.sub(r"\s+", " ", body.strip())[:500]
            is_generic_200 = (
                status == 200 and baseline_status == 200 and baseline_fingerprint
                and fingerprint == baseline_fingerprint
            )
            if status == 200 and body.strip() and not is_generic_200:
                excerpt = body[:200].replace("\n", " ")
                self.findings.append(Finding(
                    kind="Potentially exposed sensitive path", severity="High",
                    page=url, asset=url, line=0, column=0,
                    source="Direct path request", sink=path,
                    evidence=excerpt, confidence="Verify: some sites return 200 for everything (custom 404 pages) -- check the body before reporting",
                    exploitability="Depends on content; config/credential files here are typically a direct, serious finding",
                    location_detail=f"{url} responded 200",
                    exploit_detail=(
                        "Open the URL directly (or re-request it) and review the full body. "
                        "If it is a real .env, .git, or backup file, it may expose database "
                        "credentials, API keys, or source code -- do not publish the contents "
                        "in the report, reference the path and redact/summarize what it contains."
                    ),
                    explanation=f"Path {path} returned HTTP 200 with a non-empty body."
                ))

    @with_loading("JavaScript / DOM-XSS analysis")
    def inspect_assets(self):
        selected_assets = sorted(self.assets)[:self.args.max_js]
        for asset in selected_assets:
            try:
                final, js, status, ctype = self.get(asset)
                if status < 200 or status >= 300:
                    continue
                if ctype and not any(t in ctype.lower() for t in ("javascript", "ecmascript", "text/plain", "application/octet-stream")):
                    # Some hosts serve JS with generic content types; keep text/plain
                    # and octet-stream, but skip obvious HTML/image responses.
                    if "html" in ctype.lower() or "image/" in ctype.lower():
                        continue
                self.scan_secrets(js, final)
                if "js" not in self.modules:
                    continue  # secrets-only run: skip DOM/API analysis
                src_hits = []
                sink_hits = []
                for name, pattern in SOURCES.items():
                    for m in re.finditer(pattern, js, re.I):
                        ln, col, excerpt = line_col(js, m.start())
                        src_hits.append((ln, col, name, excerpt))
                for name, pattern in SINKS.items():
                    for m in re.finditer(pattern, js, re.I):
                        ln, col, excerpt = line_col(js, m.start())
                        sink_hits.append((ln, col, name, excerpt))

                # Inventory API-looking route strings and common request calls.
                # This is passive source inspection; no endpoint is invoked.
                for m in API_ROUTE.finditer(js):
                    route = m.group("path")
                    if API_HINT.search(urlparse(route).path) or "graphql" in route.lower():
                        ln, col, excerpt = line_col(js, m.start("path"))
                        self.api_routes.add((final, route[:180], ln, col, excerpt[:180]))

                # Record cookie API references without reading cookie values.
                cookie_patterns = {
                    "document.cookie": r"\bdocument\s*\.\s*cookie\b",
                    "Cookie Store API": r"\bcookieStore\s*\.",
                }
                for label, pattern in cookie_patterns.items():
                    for m in re.finditer(pattern, js, re.I):
                        ln, col, excerpt = line_col(js, m.start())
                        self.js_cookie_refs.add((final, label, ln, col, excerpt[:180]))

                # Record Web Storage API usage (keys/values are not read).
                storage_patterns = {
                    "localStorage": r"\blocalStorage\s*\.",
                    "sessionStorage": r"\bsessionStorage\s*\.",
                    "IndexedDB": r"\bindexedDB\s*\.",
                }
                for label, pattern in storage_patterns.items():
                    for m in re.finditer(pattern, js, re.I):
                        ln, col, excerpt = line_col(js, m.start())
                        self.js_storage_refs.add((final, label, ln, col, excerpt[:180]))

                # Note common fetch/axios/XHR request call sites. The route
                # inventory above supplies literal endpoint paths when present.
                request_pattern = re.compile(r"\b(fetch|axios\s*\.\s*(?:get|post|put|patch|delete)|XMLHttpRequest)\s*\(", re.I)
                for m in request_pattern.finditer(js):
                    ln, col, excerpt = line_col(js, m.start())
                    self.js_api_calls.add((final, m.group(1), ln, col, excerpt[:180]))

                # Heuristic proximity: source and sink occur in same file within N lines.
                for sl, sc, sname, sexcerpt in src_hits:
                    nearby = [x for x in sink_hits if abs(x[0] - sl) <= self.args.proximity]
                    if nearby:
                        dl, dc, dname, dexcerpt = min(nearby, key=lambda x: abs(x[0] - sl))
                        self.findings.append(Finding(
                            kind="DOM-XSS source/sink proximity",
                            severity="Medium",
                            page=asset, asset=final, line=dl, column=dc,
                            source=f"{sname} at line {sl}, column {sc}",
                            sink=f"{dname} at line {dl}, column {dc}",
                            evidence=f"SOURCE: {sexcerpt} | SINK: {dexcerpt}",
                            confidence="Low; static heuristic",
                            exploitability="Unconfirmed; requires manual data-flow trace",
                            location_detail=(
                                f"{final} -- source '{sname}' at line {sl}, column {sc}; "
                                f"sink '{dname}' at line {dl}, column {dc}"
                            ),
                            exploit_detail=(
                                f"If '{sname}' truly flows unsanitized into '{dname}', "
                                f"manually verify in a browser by controlling '{sname}' "
                                "(e.g. via the URL fragment/hash, referrer header, "
                                "window.name, or a postMessage, whichever matches this "
                                "source) with a payload such as "
                                "<img src=x onerror=alert(document.domain)>, then check "
                                f"whether it executes at the '{dname}' sink. "
                                "Impact if confirmed: arbitrary JS execution client-side."
                            ),
                            explanation="Same-file proximity does not prove data flow. Trace assignments, sanitizers, framework escaping, and runtime values manually."
                        ))
            except Exception as e:
                self.errors.append(f"JS {asset}: {e}")

    def show_results(self):
        print(green("\n" + "=" * 52))
        print(green(" NEXA — ANALYSIS RESULTS"))
        print(green("=" * 52))

        if not self.findings:
            print("No findings detected.")
        else:
            # Compact report: only finding type, affected URL and status.
            # De-duplicate only exact repeats (same kind, same exact spot,
            # same sink) so distinct findings that happen to share a
            # severity/status -- e.g. five different missing headers on
            # the same page -- are never collapsed into one line.
            shown = set()
            count = 0
            for finding in self.findings:
                url = finding.page or finding.asset or self.target
                status = finding.exploitability or "-"
                key = (finding.kind, url, finding.line, finding.column, finding.sink, finding.source)
                if key in shown:
                    continue
                shown.add(key)
                count += 1
                print(green(f"\n[{count}] {finding.kind}"))
                print(f"    URL      : {url}")
                print(f"    Severity : {finding.severity}")
                print(f"    Status   : {status}")
                if finding.kind in SHOW_EVIDENCE_KINDS:
                    print(f"    Evidence : {finding.evidence}")
            print(green(f"\nTotal findings: {count}"))

        # JavaScript exposure inventory is deliberately informational.
        if self.api_routes or self.js_api_calls or self.js_cookie_refs or self.js_storage_refs:
            print(green("\n[+] JAVASCRIPT EXPOSURE INVENTORY"))
            print(f"    API endpoint strings : {len(self.api_routes)}")
            print(f"    API request callsites: {len(self.js_api_calls)}")
            print(f"    Cookie API references: {len(self.js_cookie_refs)}")
            print(f"    Storage references   : {len(self.js_storage_refs)}")
            secret_matches = sum(1 for f in self.findings if f.kind == "Exposed secret/credential pattern")
            print(f"    Secret pattern alerts: {secret_matches} (values shown in findings)")
            for asset, route, ln, col, excerpt in sorted(self.api_routes):
                print(f"    [API] {route} at {ln}:{col}\n          File: {asset}\n          Code: {excerpt}")
            for asset, label, ln, col, excerpt in sorted(self.js_cookie_refs):
                print(f"    [COOKIE REF] {label} at {ln}:{col}\n          File: {asset}\n          Code: {excerpt}")
            for asset, label, ln, col, excerpt in sorted(self.js_storage_refs):
                print(f"    [STORAGE] {label} at {ln}:{col}\n          File: {asset}\n          Code: {excerpt}")
            for asset, label, ln, col, excerpt in sorted(self.js_api_calls):
                print(f"    [REQUEST] {label} at {ln}:{col}\n          File: {asset}\n          Code: {excerpt}")
            print("    Note: references are not proof of exposed credentials or a vulnerability.")

        if self.args.json:
            payload = {
                "tool": "Nexa XSS Analyzer",
                "version": VERSION,
                "target": self.target,
                "pages_crawled": len(self.pages),
                "inputs_tested": len(self.inputs),
                "findings": [asdict(x) for x in self.findings],
                "frontend_api_routes": [
                    {"asset": a, "route": r, "line": ln, "column": col, "excerpt": ex}
                    for a, r, ln, col, ex in sorted(self.api_routes)
                ],
                "javascript_exposure_inventory": {
                    "cookie_references": [
                        {"asset": a, "api": label, "line": ln, "column": col, "excerpt": ex}
                        for a, label, ln, col, ex in sorted(self.js_cookie_refs)
                    ],
                    "storage_references": [
                        {"asset": a, "api": label, "line": ln, "column": col, "excerpt": ex}
                        for a, label, ln, col, ex in sorted(self.js_storage_refs)
                    ],
                    "request_callsites": [
                        {"asset": a, "call": label, "line": ln, "column": col, "excerpt": ex}
                        for a, label, ln, col, ex in sorted(self.js_api_calls)
                    ]
                },
                "warnings": self.errors,
                "limitations": [
                    "Same-origin bounded crawl",
                    "GET inputs only; non-GET forms are not submitted",
                    "Reflection probing uses inert syntax characters, not functional payloads",
                    "DOM source/sink detection is heuristic (static regex, no JS execution)",
                    "API inventory lists route strings only; no credentials are collected",
                    "Cookie review checks Set-Cookie flags; the full header (including value) is shown in the report",
                    "Secret/credential matches are pattern-based and shown in full; validity is not tested",
                    "Sensitive-path probe only sends plain GET to a fixed path list; no bruteforce",
                    "'Likely exploitable' is a heuristic verdict -- always confirm by hand",
                    "No exploit execution, browser automation, or data exfiltration"
                ]
            }
            with open(self.args.json, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, ensure_ascii=False)
            print(f"\n[JSON] Saved: {self.args.json}")

        print(green("\n[END] Findings are leads for manual validation."))


def _parse_module_list(raw):
    """Turn a comma-separated --modules value into a validated set of
    module keys, or None if the string doesn't resolve to anything usable
    (caller decides what to do then)."""
    raw = raw.strip().lower()
    if raw in ("all", "*"):
        return set(MODULE_ORDER)
    keys = {part.strip() for part in raw.split(",") if part.strip()}
    if keys and keys.issubset(MODULE_INFO):
        return keys
    return None


def prompt_for_target():
    """Ask the user for a target URL, looping until they give a valid
    http:// or https:// one, or quit with 'q'/Ctrl-D/Ctrl-C."""
    while True:
        try:
            raw = input(green("Target URL (e.g. https://example.com), or 'q' to quit: ")).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return None
        if raw.lower() in ("q", "quit", "exit"):
            return None
        p = urlparse(raw)
        if p.scheme not in ("http", "https") or not p.netloc:
            print("That doesn't look like a full http:// or https:// URL. Try again.")
            continue
        return raw


def select_modules_interactively():
    """Show the numbered menu and let the user pick which checks to run,
    by number (comma-separated), 'all', or 'q' to quit. Loops until it
    gets a usable answer."""
    print(green("\nSelect which checks to run:"))
    for i, key in enumerate(MODULE_ORDER, start=1):
        print(green(f"  {i}) {key:<8} - {MODULE_INFO[key]}"))
    print(green(f"  {len(MODULE_ORDER) + 1}) all      - run every check above"))
    print(green("  q) quit"))

    while True:
        try:
            choice = input(green("\nEnter numbers separated by commas (e.g. 1,3,5), 'all', or 'q': ")).strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return None
        if choice in ("q", "quit", "exit"):
            return None
        if choice in ("all", str(len(MODULE_ORDER) + 1)):
            return set(MODULE_ORDER)
        picked = set()
        bad = []
        for part in choice.split(","):
            part = part.strip()
            if not part:
                continue
            if part.isdigit() and 1 <= int(part) <= len(MODULE_ORDER):
                picked.add(MODULE_ORDER[int(part) - 1])
            elif part in MODULE_INFO:
                picked.add(part)
            else:
                bad.append(part)
        if bad:
            print(f"Didn't recognize: {', '.join(bad)}. Try again.")
            continue
        if not picked:
            print("Pick at least one option, or 'q' to quit.")
            continue
        return picked


def post_scan_menu():
    """Shown after every completed scan. Returns "same" (back to the
    check selection menu, keeping the same target), "menu" (back to the
    start: enter a new target, then pick checks) or None (quit)."""
    print(green("\nWhat next?"))
    print(green("  1) Continue  - back to the check menu, same target"))
    print(green("  2) Main menu - back to the start (new target)"))
    print(green("  q) Quit"))
    while True:
        try:
            choice = input(green("\nChoose 1, 2 or 'q': ")).strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return None
        if choice in ("1", "continue", "c"):
            return "same"
        if choice in ("2", "menu", "m"):
            return "menu"
        if choice in ("q", "quit", "exit", ""):
            return None
        print("Pick 1, 2 or 'q'.")


def main():
    ap = argparse.ArgumentParser(
        prog="nexa.py",
        description=f"Nexa v{VERSION} — automatic XSS and frontend code-path analyzer"
    )
    ap.add_argument("target", nargs="?", default=None,
                     help="Target URL, e.g. https://example.com (omit it to be prompted)")
    ap.add_argument("--max-pages", type=int, default=60)
    ap.add_argument("--max-js", type=int, default=50)
    ap.add_argument("--proximity", type=int, default=35,
                    help="Maximum source/sink line distance for heuristic matching")
    ap.add_argument("--delay", type=float, default=0.2,
                    help="Minimum pause between requests in seconds (default: 0.2; be respectful of the target)")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--json", help="Optional JSON output file (raw findings data, no formatted report)")
    ap.add_argument(
        "--modules",
        help=(
            "Comma-separated checks to run without the interactive menu, e.g. "
            "'xss,headers' or 'all'. Choices: " + ", ".join(MODULE_ORDER)
        ),
    )
    ap.add_argument("--no-color", action="store_true", help="Disable colored output")
    args = ap.parse_args()
    if args.no_color:
        global COLOR_ENABLED
        COLOR_ENABLED = False
    if args.max_pages < 1 or args.max_js < 0 or args.proximity < 1:
        ap.error("Invalid scan limits")
    if args.delay < 0.05:
        ap.error("--delay must be at least 0.05 seconds")
    if args.target:
        p = urlparse(args.target)
        if p.scheme not in ("http", "https") or not p.netloc:
            ap.error("Provide a full http:// or https:// target URL")

    banner_width = 72
    logo = (
        "███╗   ██╗███████╗██╗  ██╗ █████╗",
        "████╗  ██║██╔════╝╚██╗██╔╝██╔══██╗",
        "██╔██╗ ██║█████╗   ╚███╔╝ ███████║",
        "██║╚██╗██║██╔══╝   ██╔██╗ ██╔══██║",
        "██║ ╚████║███████╗██╔╝ ██╗██║  ██║",
        "╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝",
    )
    print(green("=" * banner_width))
    for line in logo:
        print(green(line.center(banner_width)))
    print(green("PENETRATION TOOLS".center(banner_width)))
    print(green(f"Version {VERSION}".center(banner_width)))
    print(green("=" * banner_width))
    print(green("[!] Use only on systems you own or are authorized to assess."))

    # --modules runs stay one-shot (safe for scripts/automation). Every
    # other run offers a "what next?" menu after each completed scan.

    def run_scan(target, modules):
        args.target = target
        print(green(f"[*] Target: {args.target}"))
        print(green(f"[*] Running: {', '.join(sorted(modules))}\n"))
        scanner = Nexa(args.target, args, modules=modules)

        if "headers" in modules:
            scanner.check_headers()
        if "paths" in modules:
            scanner.probe_sensitive_paths()
        if modules & MODULES_NEEDING_CRAWL:
            scanner.crawl()
        if "xss" in modules:
            scanner.test_reflection()
        if modules & {"js", "secrets"}:
            scanner.inspect_assets()
        scanner.show_results()

    if args.modules:
        modules = _parse_module_list(args.modules)
        if modules is None:
            ap.error(f"--modules must be 'all' or a comma list from: {', '.join(MODULE_ORDER)}")
        target = args.target or prompt_for_target()
        if target is None:
            print("No target entered -- exiting.")
            return
        run_scan(target, modules)
        return

    target = args.target or prompt_for_target()
    if target is None:
        print("No target entered -- exiting.")
        return

    modules = None
    while True:
        if modules is None:
            modules = select_modules_interactively()
            if modules is None:
                print("No checks selected -- exiting.")
                return
        run_scan(target, modules)

        choice = post_scan_menu()
        if choice == "same":
            modules = None  # same target, pick checks again
            continue
        if choice == "menu":
            target = prompt_for_target()  # back to the start
            if target is None:
                print("No target entered -- exiting.")
                break
            modules = None
            continue
        print(green("Exiting NEXA. Goodbye!"))
        break


if __name__ == "__main__":
    main()
