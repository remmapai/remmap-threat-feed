import test from "node:test";
import assert from "node:assert/strict";
import { feedUrl, filterAdvisories, summarize, threatFeedMiddleware } from "../src/index.mjs";
import { parseArgs, main } from "../bin/remmap-threats.mjs";

const SAMPLE = { advisories: [
  { id: "CVE-1", severity: "critical", package: "example:mcp-server", title: "a", known_exploited: true },
  { id: "CVE-2", severity: "medium", package: "example:other", title: "b", known_exploited: false },
  { id: "CVE-3", severity: "high", package: "example:mcp-sdk", title: "c", known_exploited: false },
] };

test("feed urls and filters", () => {
  assert.equal(feedUrl(), "https://remmap.com/threats.json");
  assert.equal(feedUrl({ format: "atom", severity: "critical", kev: true }), "https://remmap.com/threats.atom?severity=critical&kev=1");
  assert.equal(feedUrl({ format: "stix", window: "15d" }), "https://remmap.com/threats.stix.json?window=15d");
  assert.throws(() => feedUrl({ format: "nope" }));
});

test("filtering and summary", () => {
  assert.deepEqual(filterAdvisories(SAMPLE.advisories, { minSeverity: "high" }).map((a) => a.id), ["CVE-1", "CVE-3"]);
  assert.deepEqual(filterAdvisories(SAMPLE.advisories, { kev: true }).map((a) => a.id), ["CVE-1"]);
  assert.deepEqual(filterAdvisories(SAMPLE.advisories, { package: "mcp" }).map((a) => a.id), ["CVE-1", "CVE-3"]);
  assert.equal(summarize(SAMPLE.advisories).by_severity.critical, 1);
});

test("cli check gates on severity using a stub fetch", async () => {
  const real = globalThis.fetch;
  globalThis.fetch = async () => ({ ok: true, json: async () => SAMPLE });
  const out = [];
  const io = { log: (s) => out.push(s), error: (s) => out.push(s) };
  try {
    assert.equal(await main(["check", "--fail-on", "critical", "--json"], io), 1);
    assert.equal(await main(["check", "--fail-on", "critical", "--package", "nomatch"], io), 0);
    assert.equal(await main(["list", "--json"], io), 0);
    assert.equal(await main([], io), 2);
  } finally { globalThis.fetch = real; }
  assert.deepEqual(parseArgs(["list", "--min-severity", "high", "--kev"]), { _: ["list"], min_severity: "high", kev: true });
});

test("middleware serves filtered json", async () => {
  const real = globalThis.fetch;
  globalThis.fetch = async () => ({ ok: true, json: async () => SAMPLE });
  let body = "";
  const res = { setHeader() {}, end(b) { body = b; } };
  try { await threatFeedMiddleware({ minSeverity: "critical" })({}, res); } finally { globalThis.fetch = real; }
  assert.equal(JSON.parse(body).advisories.length, 1);
});

test("cli rejects unknown commands and invalid option values (regression)", async () => {
  const real = globalThis.fetch;
  let calls = [];
  globalThis.fetch = async (u) => { calls.push(String(u)); return { ok: true, json: async () => SAMPLE }; };
  const out = [];
  const io = { log: (s) => out.push(s), error: (s) => out.push(s) };
  try {
    assert.equal(await main(["bogus"], io), 2);
    assert.equal(await main(["lst"], io), 2);
    assert.equal(await main(["list", "extra"], io), 2);
    assert.equal(await main(["list", "--severity", "bogus"], io), 2);
    assert.equal(await main(["list", "--min-severity", "severe"], io), 2);
    assert.equal(await main(["list", "--window", "7d"], io), 2);
    assert.equal(await main(["check", "--fail-on", "bogus"], io), 2);
    assert.equal(await main(["url", "--format", "pdf"], io), 2);
    assert.equal(await main(["list", "--nope"], io), 2);
    assert.equal(await main(["list", "--package"], io), 2);
    assert.equal(calls.length, 0, "invalid input must not hit the network");
    assert.equal(await main(["list", "--severity", "high"], io), 0);
    assert.equal(await main(["--help"], io), 0);
  } finally { globalThis.fetch = real; }
});

test("cli stix prints the STIX bundle and list ignores --format (regression)", async () => {
  const real = globalThis.fetch;
  const BUNDLE = { type: "bundle", id: "bundle--x", objects: [{ type: "vulnerability", id: "vulnerability--1" }] };
  const urls = [];
  globalThis.fetch = async (u) => { urls.push(String(u)); return { ok: true, json: async () => (String(u).includes(".stix.") ? BUNDLE : SAMPLE) }; };
  const out = [];
  const io = { log: (s) => out.push(s), error: (s) => out.push(s) };
  try {
    assert.equal(await main(["stix"], io), 0);
    assert.equal(JSON.parse(out.at(-1)).type, "bundle");
    assert.ok(urls.at(-1).includes("/threats.stix.json"));
    assert.equal(await main(["stix", "--window", "all"], io), 0);
    assert.ok(urls.at(-1).includes("/threats.stix.json?window=all"));
    assert.equal(await main(["list", "--format", "stix", "--json"], io), 0);
    assert.ok(urls.at(-1).endsWith("/threats.json"));
    assert.equal(JSON.parse(out.at(-1)).summary.total, 3);
  } finally { globalThis.fetch = real; }
});
