"""India OSINT & Compliance Toolkit: core functions.

Standard library only (hashlib, email, urllib, datetime, unicodedata, re, json).
Nothing here opens a network connection: every function works on the input you give it.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import unicodedata
from datetime import datetime, timedelta, timezone
from email import policy
from email.parser import HeaderParser
from email.utils import parseaddr, parsedate_to_datetime
from urllib.parse import quote_plus, urlsplit

__version__ = "1.0.0"

IST = timezone(timedelta(hours=5, minutes=30), "IST")
UTC = timezone.utc

# --------------------------------------------------------------------------------------------
# 1. BSA section 63(4) hash record (Part A + Part B)
# --------------------------------------------------------------------------------------------

DEVICE_TYPES = ["Computer / Storage Media", "DVR", "Mobile", "Flash Drive", "CD/DVD", "Server", "Cloud", "Other"]
OWNERSHIP = ["Owned", "Maintained", "Managed", "Operated"]

SECTION_63_2 = (
    "The digital device or digital record source was under the lawful control of the person who regularly "
    "created, stored or processed information through it for the purposes of activities regularly carried on "
    "over the relevant period; information of the kind in the electronic record was regularly fed into it in the "
    "ordinary course of those activities; throughout the material part of that period it was operating properly, "
    "or, if it was not, any respect in which it was not operating properly or was out of operation did not affect "
    "the electronic record or its accuracy; and the information in the electronic record reproduces or is derived "
    "from information fed into the device in the ordinary course of those activities (section 63(2))."
)


def hash_file(path: str, chunk: int = 1024 * 1024) -> dict:
    """SHA-256, SHA-512 and SHA-1 of a file, read in chunks so large images and disk dumps work."""
    h256, h512, h1 = hashlib.sha256(), hashlib.sha512(), hashlib.sha1()
    size = 0
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            size += len(b)
            h256.update(b)
            h512.update(b)
            h1.update(b)
    st = os.stat(path)
    now = datetime.now(UTC)
    return {
        "file_name": os.path.basename(path),
        "size_bytes": size,
        "modified_utc": datetime.fromtimestamp(st.st_mtime, UTC).isoformat(timespec="seconds"),
        "modified_ist": datetime.fromtimestamp(st.st_mtime, IST).isoformat(timespec="seconds"),
        "hashed_at_utc": now.isoformat(timespec="seconds"),
        "hashed_at_ist": now.astimezone(IST).isoformat(timespec="seconds"),
        "sha256": h256.hexdigest(),
        "sha512": h512.hexdigest(),
        "sha1": h1.hexdigest(),
    }


def hash_record(file_hashes: dict, part_a: dict | None = None, part_b: dict | None = None) -> dict:
    """Assemble a section 63(4)(c) certificate record from hash values plus Part A and Part B details.

    part_a keys (all optional): name, relation, address, devices (list from DEVICE_TYPES), make_model,
        colour, serial, identifier (IMEI / UIN / UID / MAC / Cloud ID), other, ownership (list from OWNERSHIP), place.
    part_b keys (all optional): name, qualification, place, recomputed_sha256 (the expert's own value).
    """
    a = dict(part_a or {})
    b = dict(part_b or {})
    for k in ("devices", "ownership"):
        a[k] = [x for x in (a.get(k) or []) if x]
    bad = [d for d in a["devices"] if d not in DEVICE_TYPES] + [o for o in a["ownership"] if o not in OWNERSHIP]
    if bad:
        raise ValueError("Unknown device type or ownership value: " + ", ".join(bad))
    verification = "not yet verified"
    rec = (b.get("recomputed_sha256") or "").strip().lower()
    if rec:
        verification = "match" if rec == file_hashes["sha256"] else "DOES NOT MATCH"
    return {
        "certificate": "Section 63(4)(c), Bharatiya Sakshya Adhiniyam, 2023 (Schedule): Part A and Part B",
        "file": file_hashes,
        "algorithm": "SHA256 (primary); SHA-512 recorded as Other; SHA-1 for reference",
        "part_a": a,
        "section_63_2_declaration": SECTION_63_2,
        "part_b": {**b, "independent_verification": verification},
        "note": "Part A alone is incomplete: section 63(4) requires the certificate signed by the person in charge "
                "of the device and by an expert. Check the layout against the official Schedule before signing, "
                "and enclose the hash report.",
    }


def _ticks(options, chosen):
    return "  ".join(("[x] " if o in chosen else "[ ] ") + o for o in options)


def render_certificate(record: dict) -> str:
    """Plain-text certificate for printing, laid out on the Schedule."""
    f, a, b = record["file"], record["part_a"], record["part_b"]
    blank = "_" * 30
    v = lambda d, k: d.get(k) or blank  # noqa: E731
    ist = datetime.fromisoformat(f["hashed_at_ist"])
    hashes = (
        "Algorithm: [ ] SHA1  [x] SHA256  [ ] MD5  [x] Other: SHA-512\n"
        f"SHA-256: {f['sha256']}\nSHA-512: {f['sha512']}\nSHA-1 (reference only): {f['sha1']}\n"
    )
    device = (
        f"Source of the record: {_ticks(DEVICE_TYPES, a['devices'])}\n"
        f"Make and model: {v(a, 'make_model')}\nColour: {v(a, 'colour')}\nSerial number: {v(a, 'serial')}\n"
        f"IMEI / UIN / UID / MAC / Cloud ID: {v(a, 'identifier')}\nAny other relevant information: {v(a, 'other')}\n"
    )
    out = [
        "CERTIFICATE UNDER SECTION 63(4)(c), BHARATIYA SAKSHYA ADHINIYAM, 2023",
        "(Pre-filled by the India OSINT & Compliance Toolkit. Check against the official Schedule before signing.)",
        "",
        "PART A (to be filled by the party)",
        f"I, {v(a, 'name')}, son / daughter / spouse of {v(a, 'relation')}, residing or employed at {v(a, 'address')},",
        "do hereby solemnly affirm and sincerely state and submit as follows:",
        "I have produced the electronic record / output of the digital record taken from the following device or digital record source:",
        device.rstrip(),
        f"File name: {f['file_name']}\nSize: {f['size_bytes']:,} bytes",
        f"File last modified: {f['modified_ist']} / {f['modified_utc']}",
        f"Hash computed: {f['hashed_at_ist']} / {f['hashed_at_utc']}",
        "",
        record["section_63_2_declaration"],
        "",
        "The device or source is: " + "  ".join(("[x] " if o in a["ownership"] else "[ ] ") + o for o in OWNERSHIP) + " (by me).",
        "The hash value(s) of the electronic record(s) is / are as follows (hash report enclosed):",
        hashes.rstrip(),
        f"Name and signature {blank}   Date (DD/MM/YYYY) {ist:%d/%m/%Y}   Time (IST, 24h) {ist:%H:%M}   Place {v(a, 'place')}",
        "",
        "PART B (to be filled by the expert)",
        f"I, {v(b, 'name')}, son / daughter / spouse of {blank}, residing or employed at {blank},",
        f"{b.get('qualification') or 'qualification and designation ' + blank}, do hereby solemnly affirm and sincerely state and submit as follows:",
        "The produced electronic record / output of the digital record was obtained from the following device or digital record source:",
        device.rstrip(),
        f"File name: {f['file_name']}",
        "The hash value(s) of the electronic record(s) is / are as follows (hash report enclosed):",
        hashes.rstrip(),
        f"Independent hash verification: {b['independent_verification']}",
        f"Name, designation and signature {blank}   Date (DD/MM/YYYY) __________   Time (IST, 24h) _____   Place {v(b, 'place')}",
        "",
        record["note"],
    ]
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------------------------
# 2. Indian OSINT and due-diligence search builder
# --------------------------------------------------------------------------------------------

CIN_RE = re.compile(r"^[LU]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}$")
GSTIN_RE = re.compile(r"^\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]$")


def _q(s: str) -> str:
    return '"' + s.replace('"', "") + '"'


def _bare_domain(s: str) -> str:
    s = (s or "").strip().lower()
    if re.match(r"^[a-z]+://", s):
        s = urlsplit(s).hostname or ""
    s = re.sub(r"/.*$", "", s)
    return re.sub(r"^www\.", "", s)


def build_dorks(name: str = "", domain: str = "", cin_or_gstin: str = "") -> dict:
    """Search queries for Indian corporate, regulatory and litigation OSINT, with Google search URLs.

    Builds strings only; nothing is searched until a person opens a URL.
    """
    n = (name or "").strip()
    d = _bare_domain(domain)
    c = re.sub(r"\s+", "", (cin_or_gstin or "").upper())
    presets = [
        ("mca", "MCA / RoC filings", n, lambda: _q(n) + ' (CIN OR DIN OR "Registrar of Companies" OR "master data")' + (" OR " + _q(c) if c else "")),
        ("court", "NCLT and court orders", n, lambda: _q(n) + " (site:nclt.gov.in OR site:ecourts.gov.in OR site:sci.gov.in OR site:indiankanoon.org)"),
        ("regulator", "SEBI / RBI enforcement PDFs", n, lambda: _q(n) + " (site:sebi.gov.in OR site:rbi.org.in) filetype:pdf"),
        ("adverse", "Adverse media", n, lambda: _q(n) + ' (fraud OR arrested OR "money laundering" OR penalty OR "Enforcement Directorate" OR chargesheet OR "show cause")'),
        ("idno", "CIN / GSTIN mentions", c, lambda: _q(c)),
        ("docs", "Exposed documents on the domain", d, lambda: f"site:{d} (filetype:pdf OR filetype:xlsx OR filetype:xls OR filetype:csv OR filetype:docx)"),
        ("subdomains", "Subdomains", d, lambda: f"site:*.{d} -site:www.{d}"),
        ("directories", "Open directory listings", d, lambda: f'site:{d} intitle:"index of"'),
    ]
    out = []
    for pid, label, needed, make in presets:
        if needed:
            query = make()
            out.append({"id": pid, "label": label, "query": query, "url": "https://www.google.com/search?q=" + quote_plus(query)})
    warning = ""
    if c and not (CIN_RE.match(c) or GSTIN_RE.match(c)):
        warning = "That does not look like a 21-character CIN or a 15-character GSTIN."
    return {
        "queries": out,
        "warning": warning,
        "use": "For due diligence on entities you have a reason to assess. Do not download or reuse personal data a search exposes.",
    }


# --------------------------------------------------------------------------------------------
# 3. Email header and lookalike domain triage
# --------------------------------------------------------------------------------------------

_SLD = re.compile(r"\.(co|com|net|org|gov|ac|edu|res|nic)\.[a-z]{2}$")


def org_domain(d: str) -> str:
    d = (d or "").lower().strip(".")
    parts = d.split(".")
    return ".".join(parts[-3:] if _SLD.search(d) else parts[-2:])


def _addr(v: str | None) -> str:
    a = parseaddr(v or "")[1].lower()
    return a if "@" in a else ""


def _dom(a: str) -> str:
    return a.split("@", 1)[1] if "@" in a else ""


def triage_headers(raw: str) -> dict:
    """Routing hops (oldest first), sender mismatches and SPF/DKIM/DMARC results from raw headers."""
    msg = HeaderParser(policy=policy.compat32).parsestr(raw.replace("\r\n", "\n"), headersonly=True)
    frm, rp, rt, snd = (_addr(msg.get(k)) for k in ("From", "Return-Path", "Reply-To", "Sender"))
    fd = _dom(frm)
    checks = []
    if not frm:
        checks.append(("warn", "No From address found."))
    for label, a in (("Return-Path", rp), ("Reply-To", rt), ("Sender", snd)):
        if a:
            same = org_domain(_dom(a)) == org_domain(fd)
            checks.append(("ok" if same else "warn", f"{label}: {a} " + ("(same organisation domain as From)" if same else f"(differs from the From domain {fd})")))
    mid = re.search(r"@([^>\s]+)", msg.get("Message-ID", "") or "")
    if mid and fd and org_domain(mid.group(1)) != org_domain(fd):
        checks.append(("info", f"Message-ID domain {mid.group(1)} differs from From (normal for many mail services)."))
    ar = " ; ".join((msg.get_all("Authentication-Results") or []) + (msg.get_all("ARC-Authentication-Results") or []))

    def res(k):
        m = re.search(r"\b" + k + r"=([a-z]+)", ar, re.I)
        return m.group(1).lower() if m else ""

    spf = res("spf")
    if not spf:
        m = re.match(r"\s*([a-z]+)", msg.get("Received-SPF", "") or "", re.I)
        spf = m.group(1).lower() if m else ""
    hfrom = re.search(r"header\.from=([^\s;]+)", ar, re.I)
    hd = re.search(r"header\.d=([^\s;]+)", ar, re.I)
    if hd and fd and org_domain(hd.group(1)) != org_domain(fd):
        checks.append(("warn", f"DKIM signature domain ({hd.group(1)}) differs from the From domain."))
    if hfrom and fd and org_domain(hfrom.group(1)) != org_domain(fd):
        checks.append(("warn", f"Authentication results were evaluated for {hfrom.group(1)}, not the visible From domain."))
    hops, prev = [], None
    for r in reversed(msg.get_all("Received") or []):
        r = re.sub(r"\s+", " ", r)
        frm_h = re.search(r"\bfrom\s+(\S+(?:\s+\([^)]*\))?)", r, re.I)
        by = re.search(r"\bby\s+(\S+)", r, re.I)
        wth = re.search(r"\bwith\s+(\S+)", r, re.I)
        ip = re.search(r"\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]{6,})\]", r, re.I)
        when = None
        try:
            when = parsedate_to_datetime(r.rsplit(";", 1)[-1].strip())
        except (TypeError, ValueError, IndexError):
            pass
        delay = int((when - prev).total_seconds()) if (when and prev) else None
        if when:
            prev = when
        hops.append({
            "from": frm_h.group(1) if frm_h else "", "by": by.group(1) if by else "", "with": wth.group(1) if wth else "",
            "ip": ip.group(1) if ip else "", "time_ist": when.astimezone(IST).isoformat(timespec="seconds") if when else "",
            "delay_seconds": delay,
        })
    return {
        "from": frm, "return_path": rp, "reply_to": rt, "sender": snd,
        "spf": spf or "not found", "dkim": res("dkim") or "not found", "dmarc": res("dmarc") or "not found",
        "checks": [{"level": l, "text": t} for l, t in checks],
        "hops_oldest_first": hops,
        "note": "Hops added below the first server you control can be forged; trust starts at your own mail server.",
    }


def _script(ch: str) -> str:
    if ch.isascii():
        return "Latin"
    try:
        return unicodedata.name(ch).split(" ")[0].title()
    except ValueError:
        return "Unknown"


_LOOK = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "i"), ("l", "i"), ("|", "i"), ("5", "s")]


def triage_domain(value: str) -> dict:
    """Punycode / IDN homograph, mixed-script and look-alike checks, with pivot links (not fetched)."""
    v = (value or "").strip()
    host = urlsplit(v if re.match(r"^[a-z]+://", v, re.I) else "http://" + v).hostname or ""
    if not host:
        raise ValueError("Not a valid URL or domain.")
    labels = host.split(".")
    uni_labels = []
    for l in labels:
        if l.lower().startswith("xn--"):
            try:
                l = l[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError):
                pass
        uni_labels.append(l)
    uni = ".".join(uni_labels)
    notes = []
    if "xn--" in host:
        notes.append(("warn", f'Punycode (internationalised) domain. It displays as "{uni}" but is registered as "{host}".'))
    scripts = sorted({_script(c) for c in uni if c not in ".-0123456789"})
    if len(scripts) > 1:
        notes.append(("warn", "Mixed scripts in one name: " + ", ".join(scripts) + ". A classic homograph trick."))
    skel = host.lower()
    for a, b in _LOOK:
        skel = skel.replace(a, b)
    if skel != host.lower() and "xn--" not in host:
        notes.append(("info", f'Look-alike characters (rn/m, vv/w, 0/o, 1/l): reads as "{skel}". Compare with the real brand domain.'))
    if len(labels) > 4:
        notes.append(("info", f"Many sub-levels ({len(labels)}). Long hostnames often hide the real domain at the end."))
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        notes.append(("warn", "A bare IP address instead of a domain name."))
    if re.search(r"-(login|secure|verify|kyc|update|support|account)|(login|secure|verify|kyc|update)-", host):
        notes.append(("info", "Security or KYC words in the hostname, common in phishing."))
    if not notes:
        notes.append(("ok", "No punycode, mixed scripts or look-alike characters found. That does not make the site safe."))
    q = quote_plus(host)
    return {
        "hostname": host, "displays_as": uni,
        "checks": [{"level": l, "text": t} for l, t in notes],
        "pivot_links": {
            "virustotal": f"https://www.virustotal.com/gui/domain/{q}",
            "urlscan": f"https://urlscan.io/domain/{q}",
            "crtsh": f"https://crt.sh/?q={q}",
            "wayback": f"https://web.archive.org/web/*/{q}*",
        },
        "note": "Pivot links send the hostname to that site only when opened.",
    }


# --------------------------------------------------------------------------------------------
# 4. Indian statutory incident and compliance clock
# --------------------------------------------------------------------------------------------

CLOCKS = {
    "certin": {
        "label": "CERT-In cyber incident report", "hours": 6, "starts": "noticing the incident or being told of it",
        "law": "CERT-In Directions of 28 April 2022 under section 70B(6) of the IT Act, 2000.",
        "first_24h": ["Report to CERT-In in the prescribed format with what is known; send updates as the picture firms up.",
                      "Isolate affected systems without wiping or rebuilding them.",
                      "Preserve logs (the Directions require 180 days of logs, kept in India) and keep clocks synced to the NTP source.",
                      "Take forensic images and record hash values; start a chain-of-custody log.",
                      "Name one incident owner and keep a timestamped decision log."]},
    "daksh": {
        "label": "RBI cyber incident report on DAKSH (commercial banks)", "hours": 6, "starts": "detection",
        "law": "RBI Cybersecurity Directions for commercial banks, 31 July 2026: report on DAKSH within six hours of detection, "
               "with notice to CERT-In. NBFCs, co-operative and other banks follow their own RBI frameworks.",
        "first_24h": ["File the incident on DAKSH with what is known, and notify CERT-In.",
                      "Contain: isolate affected systems and vendor connections; keep evidence intact.",
                      "Preserve core, channel and security logs; image affected hosts and record hash values.",
                      "Assess customer impact and fraud exposure; prepare holds and customer communication.",
                      "Brief the CISO and senior management in writing, with times."]},
    "str": {
        "label": "PMLA suspicious transaction report to FIU-IND", "working_days": 7, "starts": "being satisfied that the transaction is suspicious",
        "law": "Rule 8 of the PML (Maintenance of Records) Rules, 2005: within seven working days. This calculator skips "
               "Saturdays and Sundays only; deduct public and bank holidays yourself.",
        "first_24h": ["Record when and why the suspicion was formed, and by whom.",
                      "Do not tip off the customer or anyone connected to the account.",
                      "Preserve KYC, transaction, device and login records for the whole pattern.",
                      "Apply any hold or monitoring your policy and the law allow.",
                      "Route the case to the Principal Officer for filing on FINGate."]},
    "dpdp": {
        "label": "DPDP personal data breach (Rule 7)", "hours": 72, "starts": "becoming aware of the breach",
        "law": "DPDP Rules, 2025, Rule 7: intimation to the Board and each affected person without delay, and a detailed "
               "report to the Board within 72 hours (or longer if the Board allows in writing). Applies from 13 May 2027. "
               "If it is also a cyber incident, the CERT-In six-hour report applies too.",
        "first_24h": ["Establish what data, whose, how many people and since when.",
                      "Send the first intimation to the Board without delay.",
                      "Contain: revoke access, rotate credentials, stop the leak path.",
                      "Draft the notice to affected people in plain language.",
                      "Preserve the evidence of the breach with hash values."]},
    "posh": {
        "label": "POSH Act timelines", "posh": True, "starts": "the incident (or the last in a series)",
        "law": "Sexual Harassment of Women at Workplace (Prevention, Prohibition and Redressal) Act, 2013: complaint within "
               "three months of the incident (or the last of a series), extendable by up to three months; inquiry within 90 "
               "days; report within 10 days of the inquiry; employer acts within 60 days of the report.",
        "first_24h": ["Acknowledge the complaint in writing and keep it confidential.",
                      "Offer interim relief if asked (transfer, leave, restraint on the respondent).",
                      "Preserve chats, emails and recordings on the original devices; record hash values.",
                      "Send the complaint to the respondent within the time the Rules set and fix the hearing schedule.",
                      "Limit access to Internal Committee members."]},
}


def parse_ist(s: str) -> datetime:
    """'YYYY-MM-DD HH:MM' or ISO 8601. A value without a zone is read as IST."""
    s = s.strip().replace("T", " ")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        raise ValueError("Use YYYY-MM-DD HH:MM (IST), for example 2026-12-04 10:00.")
    return dt.replace(tzinfo=IST) if dt.tzinfo is None else dt.astimezone(IST)


def add_working_days(start: datetime, n: int) -> datetime:
    t, added = start, 0
    while added < n:
        t += timedelta(days=1)
        if t.astimezone(IST).weekday() < 5:
            added += 1
    return t


def add_months(start: datetime, n: int) -> datetime:
    import calendar
    s = start.astimezone(IST)
    m = s.month - 1 + n
    y, m = s.year + m // 12, m % 12 + 1
    day = min(s.day, calendar.monthrange(y, m)[1])
    return s.replace(year=y, month=m, day=day)


def deadline(kind: str, started: str, complaint_received: str | None = None, now: datetime | None = None) -> dict:
    """Statutory deadline in IST for: certin, daksh, str, dpdp, posh."""
    if kind not in CLOCKS:
        raise ValueError("kind must be one of: " + ", ".join(CLOCKS))
    c = CLOCKS[kind]
    start = parse_ist(started)
    now = now or datetime.now(UTC)
    rows = []
    if c.get("posh"):
        rows.append(("Complaint to be filed by", add_months(start, 3)))
        rows.append(("Latest, if the Committee extends the time", add_months(start, 6)))
        if complaint_received:
            rc = parse_ist(complaint_received)
            inq = rc + timedelta(days=90)
            rep = inq + timedelta(days=10)
            rows += [("Inquiry to be completed by (90 days from the complaint)", inq),
                     ("Report to the employer by (10 days after the inquiry)", rep),
                     ("Employer to act by (60 days from the report)", rep + timedelta(days=60))]
    elif c.get("working_days"):
        rows.append((f"Deadline ({c['working_days']} working days)", add_working_days(start, c["working_days"])))
    else:
        rows.append((f"Deadline ({c['hours']} hours)", start + timedelta(hours=c["hours"])))
    out = []
    for label, t in rows:
        secs = int((t - now).total_seconds())
        out.append({"label": label, "deadline_ist": t.astimezone(IST).strftime("%d %b %Y, %H:%M IST"),
                    "deadline_iso": t.astimezone(IST).isoformat(timespec="minutes"),
                    "seconds_left": secs, "passed": secs <= 0})
    return {"obligation": c["label"], "clock_started_ist": start.strftime("%d %b %Y, %H:%M IST"),
            "clock_starts_from": c["starts"], "deadlines": out, "law": c["law"],
            "first_24_hours": c["first_24h"], "note": "A calculator, not legal advice: the rule itself governs."}


def to_json(obj) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False)
