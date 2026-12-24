# RemMap Threat Feed Clients

[![PyPI](https://img.shields.io/pypi/v/remmap-threats.svg)](https://pypi.org/project/remmap-threats/)
[![npm](https://img.shields.io/npm/v/@remmap/threat-feed.svg)](https://www.npmjs.com/package/@remmap/threat-feed)
[![Publish to PyPI](https://github.com/remmapai/remmap-threat-feed/actions/workflows/publish-pypi.yml/badge.svg)](https://github.com/remmapai/remmap-threat-feed/actions/workflows/publish-pypi.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![RemMap](https://img.shields.io/badge/RemMap-remmap.com%2Fthreats-0b7285.svg)](https://remmap.com/threats)

Zero-dependency clients for the [RemMap AI & MCP Security Threat Feed](https://remmap.com/threats), which publishes recent AI, agent and MCP security advisories. Use them from the command line, in CI gates, or as an SDK.

| Package | Folder | Runtime |
|---|---|---|
| npm [@remmap/threat-feed](https://www.npmjs.com/package/@remmap/threat-feed) | [npm/](npm/) | Node.js 18+ |
| PyPI [remmap-threats](https://pypi.org/project/remmap-threats/) | [python/](python/) | Python 3.9+ |

**More from RemMap:** [Threat feed](https://remmap.com/threats) · [Tools](https://remmap.com/tools) · [Crosswalk drift report](https://remmap.com/reports/crosswalk-drift) · [remmap.com](https://remmap.com)

## 30-second quickstart

~~~bash
# Python
pip install remmap-threats
remmap-threats list --min-severity high
remmap-threats check --fail-on critical --package mcp   # exit 1 when matching advisories exist
remmap-threats stix > threats.stix.json                # STIX 2.1 bundle for OpenCTI, MISP, SIEM import

# Node.js
npx @remmap/threat-feed list --min-severity high
npx @remmap/threat-feed check --fail-on critical --package mcp
npx @remmap/threat-feed stix > threats.stix.json
~~~

Exit codes (both CLIs): 0 ok, 1 matching advisories at or above the check threshold, 2 error (including unknown commands and invalid option values).

### Homebrew (macOS / Linux)

~~~bash
brew install remmapai/tap/remmap-threats
~~~

### Scoop (Windows)

~~~powershell
scoop bucket add remmap https://github.com/remmapai/scoop-bucket
scoop install remmap/remmap-threats
~~~

## Commands

| Command | What it does |
|---|---|
| list | Print matching advisories (filters: --severity, --min-severity, --package, --kev, --window, --region on Python) |
| check | Like list, but exits 1 when advisories at or above --fail-on (default critical) match, for CI gates |
| stix | Print the STIX 2.1 bundle |
| url | Print the feed URL for --format json, atom, rss, jsonfeed, stix or opml |

Add --json for machine-readable output.

## Subscribe formats

| Format | URL |
|---|---|
| JSON | https://remmap.com/threats.json |
| Atom 1.0 | https://remmap.com/threats.atom |
| RSS 2.0 | https://remmap.com/threats.xml |
| JSON Feed 1.1 | https://remmap.com/threats.feed.json |
| STIX 2.1 | https://remmap.com/threats.stix.json |
| OPML 2.0 | https://remmap.com/threats.opml |

To import the feed into OpenCTI, see [remmap-opencti-connector](https://github.com/remmapai/remmap-opencti-connector).

## Development

~~~sh
(cd npm && node --test test/)
(cd python && python3 -m unittest discover -s tests)
~~~

Summaries come from the linked public advisories; follow each source URL for the authoritative record.

## Links

- RemMap: https://remmap.com
- Tools: https://remmap.com/tools
- Threat feed: https://remmap.com/threats
- Source: https://github.com/remmapai/remmap-threat-feed
- X: [@remmapai](https://x.com/remmapai)
- Contact: contact@remmap.com

## License

MIT. See [LICENSE](LICENSE).
