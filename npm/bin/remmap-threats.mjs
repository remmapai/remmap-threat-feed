#!/usr/bin/env node
// remmap-threats: list or gate on the public RemMap AI & MCP Security Threat Feed.
// Exit codes: 0 ok, 1 matching advisories at or above --fail-on, 2 error.
import { fetchFeed, advisories, filterAdvisories, summarize, feedUrl } from "../src/index.mjs";

const HELP = `remmap-threats - client for the RemMap AI & MCP Security Threat Feed (https://remmap.com/threats)

Usage:
  remmap-threats list [--severity S] [--min-severity S] [--package NAME] [--kev] [--window 15d|30d|30plus|60plus|all] [--json]
  remmap-threats check [--fail-on critical|high|medium] [--package NAME] [--kev] [--json]
  remmap-threats stix [--window 15d|30d|30plus|60plus|all]   print the STIX 2.1 bundle
  remmap-threats url [--format json|atom|rss|jsonfeed|stix|opml]

Options: --base URL (default https://remmap.com)

Unknown commands, invalid option values and missing option values exit with code 2.
`;

export const COMMANDS = ["list", "check", "url", "stix"];
export const SEVERITIES = ["critical", "high", "medium", "low", "unknown"];
export const WINDOWS = ["15d", "30d", "30plus", "60plus", "all"];
export const FORMATS = ["json", "atom", "rss", "jsonfeed", "stix", "opml"];
export const FAIL_ON = ["critical", "high", "medium", "low"];
const BOOLEAN_FLAGS = ["kev", "json", "help"];
const VALUE_FLAGS = ["severity", "min-severity", "fail-on", "package", "region", "window", "format", "base"];

export function parseArgs(argv) {
  const o = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "-h") { o.help = true; continue; }
    if (a.startsWith("--")) {
      const k = a.slice(2);
      if (BOOLEAN_FLAGS.includes(k)) { o[k] = true; continue; }
      if (!VALUE_FLAGS.includes(k)) throw new Error("unknown option: --" + k);
      const v = argv[++i];
      if (v === undefined || v.startsWith("--")) throw new Error("option --" + k + " requires a value");
      o[k.replace(/-/g, "_")] = v;
    } else o._.push(a);
  }
  return o;
}

function validate(o, cmd) {
  if (!COMMANDS.includes(cmd)) throw new Error("unknown command: " + cmd + " (choose from " + COMMANDS.join(", ") + ")");
  if (o._.length > 1) throw new Error("unexpected argument: " + o._[1]);
  for (const k of ["severity", "min_severity"]) {
    if (o[k] !== undefined && !SEVERITIES.includes(String(o[k]).toLowerCase())) throw new Error("invalid --" + k.replace(/_/g, "-") + ": " + o[k] + " (choose from " + SEVERITIES.join(", ") + ")");
  }
  if (o.window !== undefined && !WINDOWS.includes(o.window)) throw new Error("invalid --window: " + o.window + " (choose from " + WINDOWS.join(", ") + ")");
  if (o.format !== undefined && !FORMATS.includes(o.format)) throw new Error("invalid --format: " + o.format + " (choose from " + FORMATS.join(", ") + ")");
  if (o.fail_on !== undefined && !FAIL_ON.includes(o.fail_on)) throw new Error("invalid --fail-on: " + o.fail_on + " (choose from " + FAIL_ON.join(", ") + ")");
}

async function fetchJson(url, doFetch) {
  const res = await doFetch(url, { headers: { accept: "application/json" } });
  if (!res.ok) throw new Error("threat feed HTTP " + res.status);
  return res.json();
}

export async function main(argv, io = console) {
  let o;
  try { o = parseArgs(argv); } catch (e) { io.error("error: " + (e.message || e)); io.error(HELP); return 2; }
  const cmd = o._[0];
  if (o.help) { io.log(HELP); return 0; }
  if (!cmd) { io.log(HELP); return 2; }
  try {
    validate(o, cmd);
    if (cmd === "url") { io.log(feedUrl({ ...o, format: o.format || "json" })); return 0; }
    if (cmd === "stix") {
      // Always read the STIX 2.1 bundle, never the JSON advisory list.
      io.log(JSON.stringify(await fetchJson(feedUrl({ ...o, format: "stix" }), o.fetch || fetch), null, 2));
      return 0;
    }
    // list/check always read the JSON advisory feed; --format only selects the URL printed by "url".
    const feed = await fetchFeed({ ...o, format: "json" });
    let list = advisories(feed);
    list = filterAdvisories(list, { minSeverity: o.min_severity || (cmd === "check" ? (o.fail_on || "critical") : null),
                                   package: o.package, kev: o.kev });
    if (o.severity) list = list.filter((a) => String(a.severity).toLowerCase() === String(o.severity).toLowerCase());
    const sum = summarize(list);
    if (o.json) io.log(JSON.stringify({ command: cmd, summary: sum, advisories: list.slice(0, 200) }, null, 2));
    else {
      io.log("RemMap AI & MCP Threat Feed: " + sum.total + " advisories (critical " + (sum.by_severity.critical || 0) + ", high " + (sum.by_severity.high || 0) + ", known exploited " + sum.known_exploited + ")");
      for (const a of list.slice(0, 20)) io.log("- [" + a.severity + "] " + a.id + " " + a.title);
    }
    return cmd === "check" && list.length ? 1 : 0;
  } catch (e) { io.error("error: " + (e.message || e)); return 2; }
}

if (process.argv[1] && (process.argv[1].endsWith("remmap-threats.mjs") || process.argv[1].endsWith("remmap-threats"))) {
  main(process.argv.slice(2)).then((c) => { process.exitCode = c; });
}
