#!/usr/bin/env python3
"""Minimal Model Context Protocol server over stdio, standard library only.

Exposes four tools: compliance_deadline, bsa_hash_record, osint_dorks, email_domain_triage.
Nothing here opens a network connection. bsa_hash_record reads only the file path the client passes;
set INDIAKIT_ALLOWED_DIR to limit it to one folder.
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from indiakit import core  # noqa: E402

PROTOCOL = "2025-06-18"

TOOLS = [
    {"name": "compliance_deadline",
     "description": "Indian statutory incident deadline in IST: CERT-In 6h, RBI DAKSH 6h (commercial banks), FIU-IND STR 7 working days, DPDP Rule 7 72h, POSH Act timelines. Returns deadlines, the rule, and first-24-hour preservation steps.",
     "inputSchema": {"type": "object", "properties": {
         "kind": {"type": "string", "enum": list(core.CLOCKS)},
         "started": {"type": "string", "description": "When the clock started, 'YYYY-MM-DD HH:MM' in IST"},
         "complaint_received": {"type": "string", "description": "POSH only: when the complaint was received, IST"}},
         "required": ["kind", "started"]}},
    {"name": "bsa_hash_record",
     "description": "Hash a local file (SHA-256, SHA-512, SHA-1) and build a section 63(4)(c) Bharatiya Sakshya Adhiniyam certificate record with Part A (party) and Part B (expert). Part A alone is incomplete.",
     "inputSchema": {"type": "object", "properties": {
         "path": {"type": "string", "description": "Absolute path of the file to hash"},
         "part_a": {"type": "object", "description": "name, relation, address, devices[], make_model, colour, serial, identifier, other, ownership[], place"},
         "part_b": {"type": "object", "description": "name, qualification, place, recomputed_sha256"},
         "format": {"type": "string", "enum": ["json", "text"], "default": "json"}},
         "required": ["path"]}},
    {"name": "osint_dorks",
     "description": "Build Indian OSINT and due-diligence search queries (MCA/RoC, NCLT and courts, SEBI/RBI PDFs, adverse media, CIN/GSTIN, exposed documents, subdomains, open directories). Returns queries and URLs; does not search.",
     "inputSchema": {"type": "object", "properties": {
         "name": {"type": "string"}, "domain": {"type": "string"}, "cin_or_gstin": {"type": "string"}}}},
    {"name": "email_domain_triage",
     "description": "Parse raw email headers (hops, From vs Return-Path / Reply-To, SPF/DKIM/DMARC) and/or check a URL or domain for punycode, mixed scripts and look-alike characters, with pivot links (not fetched).",
     "inputSchema": {"type": "object", "properties": {
         "headers": {"type": "string", "description": "Raw header block"},
         "domain": {"type": "string", "description": "URL or domain"}}}},
]


def call(name, args):
    if name == "compliance_deadline":
        return core.deadline(args["kind"], args["started"], args.get("complaint_received"))
    if name == "bsa_hash_record":
        path = os.path.realpath(args["path"])
        allowed = os.environ.get("INDIAKIT_ALLOWED_DIR")
        if allowed and not path.startswith(os.path.realpath(allowed) + os.sep):
            raise ValueError("That path is outside INDIAKIT_ALLOWED_DIR.")
        rec = core.hash_record(core.hash_file(path), args.get("part_a"), args.get("part_b"))
        return core.render_certificate(rec) if args.get("format") == "text" else rec
    if name == "osint_dorks":
        return core.build_dorks(args.get("name", ""), args.get("domain", ""), args.get("cin_or_gstin", ""))
    if name == "email_domain_triage":
        out = {}
        if args.get("headers"):
            out["headers"] = core.triage_headers(args["headers"])
        if args.get("domain"):
            out["domain"] = core.triage_domain(args["domain"])
        if not out:
            raise ValueError("Give headers, domain, or both.")
        return out
    raise KeyError(name)


def handle(req):
    m, rid = req.get("method"), req.get("id")
    if m == "initialize":
        return {"protocolVersion": (req.get("params") or {}).get("protocolVersion", PROTOCOL),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "india-osint-compliance-toolkit", "version": core.__version__}}
    if m == "tools/list":
        return {"tools": TOOLS}
    if m == "tools/call":
        p = req.get("params") or {}
        try:
            res = call(p.get("name"), p.get("arguments") or {})
            text = res if isinstance(res, str) else core.to_json(res)
            return {"content": [{"type": "text", "text": text}], "isError": False}
        except KeyError as e:
            if rid is not None:
                raise LookupError(f"Unknown tool or missing argument: {e}")
        except (ValueError, OSError) as e:
            return {"content": [{"type": "text", "text": str(e)}], "isError": True}
    if m == "ping":
        return {}
    raise LookupError(f"Method not found: {m}")


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}) + "\n")
            sys.stdout.flush()
            continue
        if "id" not in req:  # notification
            continue
        try:
            resp = {"jsonrpc": "2.0", "id": req["id"], "result": handle(req)}
        except LookupError as e:
            resp = {"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32601, "message": str(e)}}
        except Exception as e:  # noqa: BLE001
            resp = {"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32603, "message": str(e)}}
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
