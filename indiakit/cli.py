"""Command line: python -m indiakit <command> ... (standard library only, works offline)."""
import argparse
import sys

from . import core


def _p(obj, as_json):
    if as_json:
        print(core.to_json(obj))
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, list):
                print(f"{k}:")
                for i in v:
                    print("  - " + (", ".join(f"{a}: {b}" for a, b in i.items()) if isinstance(i, dict) else str(i)))
            elif isinstance(v, dict):
                print(f"{k}:")
                for a, b in v.items():
                    print(f"  {a}: {b}")
            else:
                print(f"{k}: {v}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="indiakit", description="India OSINT & Compliance Toolkit (offline, standard library only).")
    ap.add_argument("--version", action="version", version=core.__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    h = sub.add_parser("hash", help="BSA s.63(4) hash record and Part A + Part B certificate")
    h.add_argument("file")
    h.add_argument("--format", choices=["text", "json"], default="text")
    h.add_argument("--out", help="write to this file instead of the screen")
    for k in ("name", "relation", "address", "make-model", "colour", "serial", "identifier", "other", "place"):
        h.add_argument("--a-" + k, dest="a_" + k.replace("-", "_"), default="")
    h.add_argument("--a-device", action="append", default=[], choices=core.DEVICE_TYPES, help="repeatable")
    h.add_argument("--a-ownership", action="append", default=[], choices=core.OWNERSHIP, help="repeatable")
    for k in ("name", "qualification", "place"):
        h.add_argument("--b-" + k, dest="b_" + k, default="")
    h.add_argument("--b-recomputed-sha256", default="", help="the expert's own SHA-256, to record match / no match")

    d = sub.add_parser("dorks", help="Indian OSINT and due-diligence search queries")
    d.add_argument("--name", default="")
    d.add_argument("--domain", default="")
    d.add_argument("--id", default="", help="CIN or GSTIN")
    d.add_argument("--json", action="store_true")

    e = sub.add_parser("email", help="triage raw email headers (file path, or - for stdin)")
    e.add_argument("headers")
    e.add_argument("--json", action="store_true")

    m = sub.add_parser("domain", help="punycode / homograph / look-alike check for a URL or domain")
    m.add_argument("value")
    m.add_argument("--json", action="store_true")

    c = sub.add_parser("deadline", help="statutory deadline in IST")
    c.add_argument("kind", choices=list(core.CLOCKS))
    c.add_argument("started", help='"YYYY-MM-DD HH:MM" in IST')
    c.add_argument("--complaint-received", help="POSH only: when the complaint was received (IST)")
    c.add_argument("--json", action="store_true")

    a = ap.parse_args(argv)
    try:
        if a.cmd == "hash":
            part_a = {"name": a.a_name, "relation": a.a_relation, "address": a.a_address, "devices": a.a_device,
                      "make_model": a.a_make_model, "colour": a.a_colour, "serial": a.a_serial, "identifier": a.a_identifier,
                      "other": a.a_other, "ownership": a.a_ownership, "place": a.a_place}
            part_b = {"name": a.b_name, "qualification": a.b_qualification, "place": a.b_place, "recomputed_sha256": a.b_recomputed_sha256}
            rec = core.hash_record(core.hash_file(a.file), part_a, part_b)
            text = core.to_json(rec) if a.format == "json" else core.render_certificate(rec)
            if a.out:
                with open(a.out, "w", encoding="utf-8") as f:
                    f.write(text if text.endswith("\n") else text + "\n")
                print(f"Written: {a.out}  (SHA-256 {rec['file']['sha256']})")
            else:
                sys.stdout.write(text if text.endswith("\n") else text + "\n")
        elif a.cmd == "dorks":
            _p(core.build_dorks(a.name, a.domain, a.id), a.json)
        elif a.cmd == "email":
            raw = sys.stdin.read() if a.headers == "-" else open(a.headers, encoding="utf-8", errors="replace").read()
            _p(core.triage_headers(raw), a.json)
        elif a.cmd == "domain":
            _p(core.triage_domain(a.value), a.json)
        elif a.cmd == "deadline":
            _p(core.deadline(a.kind, a.started, a.complaint_received), a.json)
    except (ValueError, OSError) as err:
        print(f"indiakit: {err}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
