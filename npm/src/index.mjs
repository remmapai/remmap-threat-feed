// @remmap/threat-feed - zero-dependency client for the public RemMap AI & MCP Security Threat Feed.
// Reads https://remmap.com/threats.json (default: last 30 days) and can fail CI on severe advisories.
export const DEFAULT_BASE = "https://remmap.com";
export const FORMATS = {
  json: "/threats.json", atom: "/threats.atom", rss: "/threats.xml", jsonfeed: "/threats.feed.json",
  stix: "/threats.stix.json", opml: "/threats.opml",
};
export const SEVERITY_ORDER = ["unknown", "low", "medium", "high", "critical"];

export function feedUrl(opts = {}) {
  const base = (opts.base || DEFAULT_BASE).replace(/\/$/, "");
  const path = FORMATS[opts.format || "json"];
  if (!path) throw new Error("unknown format: " + opts.format);
  const q = new URLSearchParams();
  for (const k of ["severity", "region", "source", "window"]) if (opts[k]) q.set(k, String(opts[k]));
  if (opts.kev) q.set("kev", "1");
  const qs = q.toString();
  return base + path + (qs ? "?" + qs : "");
}

export async function fetchFeed(opts = {}) {
  const res = await (opts.fetch || fetch)(feedUrl(opts), { headers: { accept: "application/json" } });
  if (!res.ok) throw new Error("threat feed HTTP " + res.status);
  return res.json();
}

export function advisories(feed) {
  return Array.isArray(feed && feed.advisories) ? feed.advisories : [];
}

export function filterAdvisories(list, f = {}) {
  const min = f.minSeverity ? SEVERITY_ORDER.indexOf(String(f.minSeverity).toLowerCase()) : -1;
  const pkg = f.package ? String(f.package).toLowerCase() : null;
  return list.filter((a) => {
    if (min >= 0 && SEVERITY_ORDER.indexOf(String(a.severity || "unknown").toLowerCase()) < min) return false;
    if (f.kev && !a.known_exploited) return false;
    if (pkg && !String(a.package || "").toLowerCase().includes(pkg) &&
        !String(a.title || "").toLowerCase().includes(pkg)) return false;
    return true;
  });
}

export function summarize(list) {
  const by = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
  let kev = 0;
  for (const a of list) { const s = String(a.severity || "unknown").toLowerCase(); by[s] = (by[s] || 0) + 1; if (a.known_exploited) kev++; }
  return { total: list.length, by_severity: by, known_exploited: kev };
}

// Express/Connect-style middleware: serves a cached, optionally filtered copy of the feed.
export function threatFeedMiddleware(opts = {}) {
  let cache = null, at = 0;
  const ttl = (opts.ttlSeconds || 900) * 1000;
  return async function remmapThreatFeed(req, res, next) {
    try {
      if (!cache || Date.now() - at > ttl) { cache = await fetchFeed(opts); at = Date.now(); }
      const body = JSON.stringify({ ...cache, advisories: filterAdvisories(advisories(cache), opts) });
      res.setHeader("content-type", "application/json; charset=utf-8");
      res.end(body);
    } catch (e) { if (next) next(e); else { res.statusCode = 502; res.end(JSON.stringify({ error: String(e.message || e) })); } }
  };
}
