import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from indiakit import core  # noqa: E402

HEADERS = """Received: from mx.victim.example (mx.victim.example [203.0.113.5]) by inbox.victim.example with ESMTPS; Thu, 3 Dec 2026 10:00:05 +0530
Received: from mail.bad.example (unknown [198.51.100.7]) by mx.victim.example with SMTP; Thu, 3 Dec 2026 10:00:01 +0530
Authentication-Results: mx.victim.example; spf=fail smtp.mailfrom=bad.example; dkim=none; dmarc=fail header.from=bank.example
From: "Bank Alerts" <alerts@bank.example>
Return-Path: <bounce@bad.example>
Reply-To: help@bank-kyc-update.example
Message-ID: <123@bad.example>
Subject: KYC
"""


class Core(unittest.TestCase):
    def test_hash_and_certificate(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"hello evidence\n")
        try:
            h = core.hash_file(f.name)
            self.assertEqual(h["sha256"], "fe482b5e524c67728f4f2b4f430cd10d9a25659641f995ae537b282ccd181e0b")
            rec = core.hash_record(h, {"name": "A", "devices": ["Mobile"], "ownership": ["Owned"]}, {"recomputed_sha256": h["sha256"]})
            self.assertEqual(rec["part_b"]["independent_verification"], "match")
            text = core.render_certificate(rec)
            self.assertIn("PART A", text)
            self.assertIn("PART B", text)
            self.assertIn("[x] Mobile", text)
            bad = core.hash_record(h, {}, {"recomputed_sha256": "00"})
            self.assertEqual(bad["part_b"]["independent_verification"], "DOES NOT MATCH")
            with self.assertRaises(ValueError):
                core.hash_record(h, {"devices": ["Toaster"]})
        finally:
            os.unlink(f.name)

    def test_dorks(self):
        d = core.build_dorks("Example Fintech Private Limited", "https://www.example.com/x", "U12345MH2020PTC123456")
        self.assertEqual(len(d["queries"]), 8)
        self.assertEqual(d["warning"], "")
        self.assertTrue(any(q["query"] == 'site:*.example.com -site:www.example.com' for q in d["queries"]))
        self.assertIn("CIN", core.build_dorks(cin_or_gstin="BAD")["warning"])

    def test_headers(self):
        t = core.triage_headers(HEADERS)
        self.assertEqual((t["spf"], t["dkim"], t["dmarc"]), ("fail", "none", "fail"))
        self.assertEqual(t["hops_oldest_first"][0]["ip"], "198.51.100.7")
        self.assertEqual(t["hops_oldest_first"][1]["delay_seconds"], 4)
        self.assertTrue(any("differs from the From domain" in c["text"] for c in t["checks"]))

    def test_domain(self):
        d = core.triage_domain("https://xn--pple-43d.com/login")
        self.assertEqual(d["displays_as"], "аpple.com")
        self.assertTrue(any("Mixed scripts" in c["text"] for c in d["checks"]))
        self.assertTrue(any("rn/m" in c["text"] for c in core.triage_domain("paypa1-secure.example")["checks"]))

    def test_deadlines(self):
        now = datetime(2026, 12, 4, 0, 0, tzinfo=core.IST)
        self.assertEqual(core.deadline("certin", "2026-12-04 10:00", now=now)["deadlines"][0]["deadline_iso"], "2026-12-04T16:00+05:30")
        self.assertEqual(core.deadline("str", "2026-12-04 10:00", now=now)["deadlines"][0]["deadline_iso"], "2026-12-15T10:00+05:30")
        self.assertEqual(core.deadline("dpdp", "2026-12-04 10:00", now=now)["deadlines"][0]["deadline_iso"], "2026-12-07T10:00+05:30")
        p = core.deadline("posh", "2026-11-30 10:00", "2026-12-05 11:00", now=now)["deadlines"]
        self.assertEqual(p[0]["deadline_iso"], "2027-02-28T10:00+05:30")
        self.assertEqual(p[2]["deadline_iso"], "2027-03-05T11:00+05:30")
        self.assertEqual(len(p), 5)


class Mcp(unittest.TestCase):
    def test_stdio(self):
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "compliance_deadline", "arguments": {"kind": "certin", "started": "2026-12-04 10:00"}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "email_domain_triage", "arguments": {}}},
        ]
        out = subprocess.run([sys.executable, os.path.join(ROOT, "mcp", "server.py")], input="\n".join(json.dumps(r) for r in reqs) + "\n",
                             capture_output=True, text=True, timeout=20).stdout.strip().splitlines()
        res = [json.loads(l) for l in out]
        self.assertEqual([r["id"] for r in res], [1, 2, 3, 4])
        self.assertEqual(len(res[1]["result"]["tools"]), 4)
        self.assertIn("16:00", res[2]["result"]["content"][0]["text"])
        self.assertTrue(res[3]["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
