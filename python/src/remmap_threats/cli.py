from __future__ import annotations

import argparse
import json
import sys

from . import fetch_feed, fetch_stix, feed_url, filter_advisories, summarize


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="remmap-threats", description="Client for the RemMap AI & MCP Security Threat Feed (https://remmap.com/threats)")
    p.add_argument("command", choices=["list", "check", "url", "stix"])
    p.add_argument("--severity")
    p.add_argument("--min-severity")
    p.add_argument("--fail-on", default="critical", choices=["critical", "high", "medium", "low"])
    p.add_argument("--package")
    p.add_argument("--kev", action="store_true")
    p.add_argument("--region")
    p.add_argument("--window", choices=["15d", "30d", "30plus", "60plus", "all"])
    p.add_argument("--format", default="json", choices=["json", "atom", "rss", "jsonfeed", "stix", "opml"])
    p.add_argument("--base", default="https://remmap.com")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    try:
        if a.command == "url":
            print(feed_url(a.format, a.base, a.severity, a.region, None, a.window, a.kev))
            return 0
        if a.command == "stix":
            print(json.dumps(fetch_stix(base=a.base, window=a.window), indent=2))
            return 0
        feed = fetch_feed(base=a.base, region=a.region, window=a.window)
        items = filter_advisories(feed.get("advisories"), min_severity=a.min_severity or (a.fail_on if a.command == "check" else None),
                                  package=a.package, kev=a.kev, severity=a.severity)
        s = summarize(items)
        if a.json:
            print(json.dumps({"command": a.command, "summary": s, "advisories": items[:200]}, indent=2, ensure_ascii=False))
        else:
            print(f"RemMap AI & MCP Threat Feed: {s['total']} advisories (known exploited {s['known_exploited']})")
            for it in items[:20]:
                print(f"- [{it.get('severity')}] {it.get('id')} {it.get('title')}")
        return 1 if a.command == "check" and items else 0
    except Exception as e:  # network or parse error
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
