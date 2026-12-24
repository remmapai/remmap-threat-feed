# remmap-threats

Zero-dependency Python SDK and CLI for the **RemMap AI & MCP Security Threat Feed** (https://remmap.com/threats).
The default feed covers the last 30 days of AI, agent and MCP security advisories.

```sh
pip install remmap-threats
remmap-threats list --min-severity high
remmap-threats check --fail-on critical      # exit 1 when critical advisories exist (CI gate)
remmap-threats stix > remmap-threats-stix.json
```

```python
from remmap_threats import fetch_feed, filter_advisories
feed = fetch_feed(window="15d")
severe = filter_advisories(feed["advisories"], min_severity="high")
```

Subscribe formats: Atom https://remmap.com/threats.atom, RSS https://remmap.com/threats.xml, JSON Feed 1.1
https://remmap.com/threats.feed.json, STIX 2.1 https://remmap.com/threats.stix.json, OPML https://remmap.com/threats.opml.

More from RemMap: [threat feed](https://remmap.com/threats), [tools](https://remmap.com/tools), [crosswalk drift report](https://remmap.com/reports/crosswalk-drift).

MIT License.
