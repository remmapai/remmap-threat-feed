#!/usr/bin/env node
// remmap-threats: list or gate on the public RemMap AI & MCP Security Threat Feed.
// Exit codes: 0 ok, 1 matching advisories at or above --fail-on, 2 error.
import { fetchFeed, advisories, filterAdvisories, summarize, feedUrl } from "../src/index.mjs";

const HELP = `remmap-threats - client for the RemMap AI & MCP Security Threat Feed (https://remmap.com/threats)

Usage:
  remmap-threats list [--severity S] [--min-severity S] [--package NAME] [--kev] [--window 15d|30d|30plus|60plus|all] [--json]
  remmap-threats check [--fail-on critical|high|medium] [--package NAME] [--kev] [--json]
  remmap-threats url [--format json|atom|rss|jsonfeed|stix|opml]

Options: --base URL (default https://remmap.com)
`;

export function parseArgs(argv) {
  const o = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const k = a.slice(2);
      if (["kev", "json", "help"].includes(k)) o[k] = true;
      else o[k.replace(/-/g, "_")] = argv[++i];
    } else o._.push(a);
  }
  return o;
}

export async function main(argv, io = console) {
  const o = parseArgs(argv);
  const cmd = o._[0];
  if (o.help || !cmd) { io.log(HELP); return cmd ? 0 : 2; }
  try {
    if (cmd === "url") { io.log(feedUrl({ ...o, format: o.format || "json" })); return 0; }
    const feed = await fetchFeed(o);
    let list = advisories(feed);
    list = filterAdvisories(list, { minSeverity: o.min_severity || (cmd === "check" ? (o.fail_on || "critical") : null),
                                   package: o.package, kev: o.kev });
    if (o.severity) list = list.filter((a) => String(a.severity).toLowerCase() === String(o.severity).toLowerCase());
    const sum = summarize(list);
    if (o.json) io.log(JSON.stringify({ command: cmd, summary: sum, advisories: list.slice(0, 200) }, null, 2));
    else {
      io.log(`RemMap AI & MCP Threat Feed: ${sum.total} advisories (critical ${sum.by_severity.critical || 0}, high ${sum.by_severity.high || 0}, known exploited ${sum.known_exploited})`);
      for (const a of list.slice(0, 20)) io.log(`- [${a.severity}] ${a.id} ${a.title}`);
    }
    return cmd === "check" && list.length ? 1 : 0;
  } catch (e) { io.error(String(e.message || e)); return 2; }
}

if (process.argv[1] && (process.argv[1].endsWith("remmap-threats.mjs") || process.argv[1].endsWith("remmap-threats"))) {
  main(process.argv.slice(2)).then((c) => { process.exitCode = c; });
}
