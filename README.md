# RemMap Threat Feed Clients

Zero-dependency clients for the [RemMap AI & MCP Security Threat Feed](https://remmap.com/threats), which publishes recent AI, agent and MCP security advisories. Use them from the command line, in CI gates, or as an SDK.

| Package | Folder | Runtime |
|---|---|---|
| npm [`@remmap/threat-feed`](npm/) | [`npm/`](npm/) | Node.js 18+ |
| PyPI [`remmap-threats`](python/) | [`python/`](python/) | Python 3.9+ |

## Command line

```sh
npx @remmap/threat-feed list --min-severity high
npx @remmap/threat-feed check --fail-on critical --package mcp   # exit 1 when matching advisories exist

pip install remmap-threats
remmap-threats list --min-severity high
remmap-threats check --fail-on critical
```

## Subscribe formats

| Format | URL |
|---|---|
| JSON | https://remmap.com/threats.json |
| Atom 1.0 | https://remmap.com/threats.atom |
| RSS 2.0 | https://remmap.com/threats.xml |
| JSON Feed 1.1 | https://remmap.com/threats.feed.json |
| STIX 2.1 | https://remmap.com/threats.stix.json |
| OPML 2.0 | https://remmap.com/threats.opml |

## Development

```sh
(cd npm && node --test test/)
(cd python && python3 -m unittest discover -s tests)
```

Summaries come from the linked public advisories; follow each source URL for the authoritative record.

## Links

- RemMap: https://remmap.com
- Source: https://github.com/remmapai/remmap-threat-feed
- X: [@remmapai](https://x.com/remmapai)
- Contact: contact@remmap.com

## License

MIT. See [LICENSE](LICENSE).
