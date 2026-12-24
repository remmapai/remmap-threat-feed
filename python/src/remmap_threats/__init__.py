"""remmap-threats: zero-dependency Python SDK and CLI for the public RemMap AI & MCP Security Threat Feed.

    from remmap_threats import fetch_feed, filter_advisories
    feed = fetch_feed(window="15d")
    severe = filter_advisories(feed["advisories"], min_severity="high")

CLI: remmap-threats list | check --fail-on critical | url --format stix | stix (prints the STIX 2.1 bundle)
"""
from __future__ import annotations

import json
import ssl
import urllib.parse
import urllib.request

__version__ = "0.1.1"
DEFAULT_BASE = "https://remmap.com"
FORMATS = {"json": "/threats.json", "atom": "/threats.atom", "rss": "/threats.xml", "jsonfeed": "/threats.feed.json",
           "stix": "/threats.stix.json", "opml": "/threats.opml"}
SEVERITY_ORDER = ["unknown", "low", "medium", "high", "critical"]


def feed_url(fmt: str = "json", base: str = DEFAULT_BASE, severity: str | None = None, region: str | None = None,
             source: str | None = None, window: str | None = None, kev: bool = False) -> str:
    if fmt not in FORMATS:
        raise ValueError("unknown format: " + str(fmt))
    q = {k: v for k, v in (("severity", severity), ("region", region), ("source", source), ("window", window)) if v}
    if kev:
        q["kev"] = "1"
    qs = urllib.parse.urlencode(q)
    return base.rstrip("/") + FORMATS[fmt] + ("?" + qs if qs else "")


def fetch_text(url: str, timeout: float = 20.0) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "remmap-threats/" + __version__, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as r:
        return r.read().decode("utf-8")


def fetch_feed(timeout: float = 20.0, **kw) -> dict:
    return json.loads(fetch_text(feed_url("json", **kw), timeout))


def fetch_stix(timeout: float = 20.0, **kw) -> dict:
    """STIX 2.1 bundle for OpenCTI, MISP, Splunk, Elastic, Wazuh and Sentinel imports."""
    return json.loads(fetch_text(feed_url("stix", **kw), timeout))


def filter_advisories(items, min_severity: str | None = None, package: str | None = None, kev: bool = False,
                      severity: str | None = None):
    lo = SEVERITY_ORDER.index(min_severity.lower()) if min_severity else -1
    out = []
    for a in items or []:
        sev = str(a.get("severity") or "unknown").lower()
        if lo >= 0 and (SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else 0) < lo:
            continue
        if severity and sev != severity.lower():
            continue
        if kev and not a.get("known_exploited"):
            continue
        if package and package.lower() not in (str(a.get("package") or "") + " " + str(a.get("title") or "")).lower():
            continue
        out.append(a)
    return out


def summarize(items) -> dict:
    by: dict = {}
    kev = 0
    for a in items or []:
        s = str(a.get("severity") or "unknown").lower()
        by[s] = by.get(s, 0) + 1
        kev += 1 if a.get("known_exploited") else 0
    return {"total": len(items or []), "by_severity": by, "known_exploited": kev}
