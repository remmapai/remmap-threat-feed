# @remmap/threat-feed

Zero-dependency client, CLI and middleware for the **RemMap AI & MCP Security Threat Feed** (https://remmap.com/threats).
By default the feed covers the last 30 days of AI, agent and MCP security advisories.

## Install

```sh
npm install @remmap/threat-feed
```

## CLI

```sh
npx remmap-threats list --min-severity high
npx remmap-threats check --fail-on critical --package mcp   # exit 1 when matching advisories exist
npx remmap-threats url --format stix                         # STIX 2.1 bundle URL for OpenCTI, MISP, Splunk, Sentinel
npx remmap-threats stix > remmap-threats-stix.json          # print the STIX 2.1 bundle
```

## SDK

```js
import { fetchFeed, advisories, filterAdvisories, threatFeedMiddleware } from "@remmap/threat-feed";
const feed = await fetchFeed({ window: "15d" });
const severe = filterAdvisories(advisories(feed), { minSeverity: "high" });
app.use("/security/threats", threatFeedMiddleware({ ttlSeconds: 900 }));
```

## Subscribe formats

| Format | URL |
|---|---|
| Atom 1.0 | https://remmap.com/threats.atom |
| RSS 2.0 | https://remmap.com/threats.xml |
| JSON Feed 1.1 | https://remmap.com/threats.feed.json |
| STIX 2.1 | https://remmap.com/threats.stix.json |
| OPML 2.0 | https://remmap.com/threats.opml |

Filters: `severity`, `region`, `source`, `kev=1`, `window=15d|30d|30plus|60plus|all`.

More from RemMap: [threat feed](https://remmap.com/threats), [tools](https://remmap.com/tools), [crosswalk drift report](https://remmap.com/reports/crosswalk-drift).

MIT License. Summaries come from the linked public advisories; follow each source URL for the authoritative record.
