import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from remmap_threats import feed_url, fetch_feed, fetch_stix, filter_advisories, summarize  # noqa: E402
from remmap_threats.cli import main  # noqa: E402

SAMPLE = {"advisories": [
    {"id": "CVE-1", "severity": "critical", "package": "example:mcp-server", "title": "a", "known_exploited": True},
    {"id": "CVE-2", "severity": "medium", "package": "example:other", "title": "b", "known_exploited": False},
    {"id": "CVE-3", "severity": "high", "package": "example:mcp-sdk", "title": "c", "known_exploited": False},
]}


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"type": "bundle", "objects": []} if "stix" in self.path else SAMPLE).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), H)
        cls.base = "http://127.0.0.1:%d" % cls.srv.server_port
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_urls(self):
        self.assertEqual(feed_url(), "https://remmap.com/threats.json")
        self.assertEqual(feed_url("atom", severity="critical", kev=True), "https://remmap.com/threats.atom?severity=critical&kev=1")
        self.assertEqual(feed_url("opml", window="15d"), "https://remmap.com/threats.opml?window=15d")
        with self.assertRaises(ValueError):
            feed_url("nope")

    def test_filters(self):
        items = SAMPLE["advisories"]
        self.assertEqual([a["id"] for a in filter_advisories(items, min_severity="high")], ["CVE-1", "CVE-3"])
        self.assertEqual([a["id"] for a in filter_advisories(items, kev=True)], ["CVE-1"])
        self.assertEqual([a["id"] for a in filter_advisories(items, package="mcp")], ["CVE-1", "CVE-3"])
        self.assertEqual(summarize(items)["by_severity"]["critical"], 1)

    def test_fetch_and_cli(self):
        self.assertEqual(len(fetch_feed(base=self.base)["advisories"]), 3)
        self.assertEqual(fetch_stix(base=self.base)["type"], "bundle")
        self.assertEqual(main(["check", "--fail-on", "critical", "--base", self.base, "--json"]), 1)
        self.assertEqual(main(["check", "--package", "nomatch", "--base", self.base]), 0)
        self.assertEqual(main(["list", "--base", self.base]), 0)
        self.assertEqual(main(["stix", "--base", self.base]), 0)


if __name__ == "__main__":
    unittest.main()
