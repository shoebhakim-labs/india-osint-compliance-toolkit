# India OSINT & Compliance Toolkit

Five utilities for investigators, compliance officers, lawyers and in-house teams in India. They come in four editions:

- an offline HTML file
- a Python 3 command line (standard library only)
- an MCP server for AI assistants
- ready-to-use Claude skills

**Nothing here opens a network connection on its own.** Files, hashes, headers and queries stay on your machine. The only exceptions are search and lookup links, which reach the outside site only if you choose to open them.

| # | Tool | What it does |
|---|---|---|
| 1 | **BSA s.63(4) hash and certificate** | Hashes a file (SHA-256, SHA-512, SHA-1) and prints a certificate laid out on the Schedule to section 63(4)(c) of the Bharatiya Sakshya Adhiniyam, 2023. It has **Part A** (party or custodian) and **Part B** (expert, with independent hash verification). |
| 2 | **Indian OSINT search builder** | Builds search queries for MCA/RoC filings, NCLT and court orders, SEBI/RBI enforcement PDFs, adverse media, CIN/GSTIN mentions, exposed documents, subdomains and open directories. |
| 3 | **EXIF and tamper check** (browser editions) | Reads JPEG/TIFF metadata (camera, editing software, dates, GPS), flags signs of editing, and saves a copy without metadata. |
| 4 | **Email header and lookalike domain triage** | Shows routing hops, From vs Return-Path / Reply-To mismatches and SPF/DKIM/DMARC results. Checks domains for punycode (xn--), mixed scripts and look-alike characters, and gives pivot links. |
| 5 | **Statutory incident clock** | Gives deadlines in IST for CERT-In (6h), RBI DAKSH (6h, commercial banks), FIU-IND STR (7 working days), DPDP Rule 7 (72h) and POSH Act timelines, with first-24-hour preservation steps. |

**No install needed:** the same tools run in your browser at **https://shoebhakim.com/tools/**

---

## 1. Offline HTML (air-gapped workstations)

Copy `offline/india-osint-compliance-toolkit.html` to the workstation and open it in any current browser.

- It is one file with no external scripts, fonts or images.
- Its own Content-Security-Policy blocks every network request.
- Hashing uses the browser's Web Crypto API.
- Very large disk images are better hashed with the command line, which reads in chunks.

## 2. Command line (Python 3.9+, no dependencies)

```bash
git clone https://github.com/deskworkslabs/india-osint-compliance-toolkit
cd india-osint-compliance-toolkit

# BSA s.63(4): hash a file and print Part A + Part B
python3 -m indiakit hash evidence.mp4 \
  --a-name "Name of custodian" --a-device Mobile --a-ownership Owned \
  --a-make-model "Make Model" --a-identifier "IMEI 35..." --a-place Mumbai \
  --out certificate.txt
#   --format json                      machine-readable record
#   --b-recomputed-sha256 <hex>        the expert's own value: records match / DOES NOT MATCH

# Statutory deadline (time is read as IST)
python3 -m indiakit deadline certin "2026-12-04 10:00"
python3 -m indiakit deadline str    "2026-12-04 10:00"   # 7 working days
python3 -m indiakit deadline posh   "2026-11-30 10:00" --complaint-received "2026-12-05 11:00"

# Email headers (file, or - for stdin) and domains
python3 -m indiakit email headers.txt
python3 -m indiakit domain "https://xn--pple-43d.com/login"

# OSINT queries
python3 -m indiakit dorks --name "Example Fintech Private Limited" --domain example.com --id U12345MH2020PTC123456
```

Add `--json` to any command for JSON output.

The `cli/` folder has the same commands as single scripts: `bsa_hash.py`, `deadline.py`, `email_triage.py` (`--domain` for domains) and `osint_dorks.py`.

## 3. MCP server for AI assistants

`mcp/server.py` is a Model Context Protocol server over stdio, with no dependencies. It exposes four tools:

| Tool | Purpose |
|---|---|
| `compliance_deadline` | Statutory deadline in IST, with the rule and first-24-hour steps |
| `bsa_hash_record` | Hash a local file and build the Part A + Part B record (`format: "text"` for a printable certificate) |
| `osint_dorks` | Indian due-diligence queries and URLs (does not search) |
| `email_domain_triage` | Header and/or domain triage |

**Claude Desktop:** add the block from `mcp/claude_desktop_config.example.json` to your config and restart.

**Claude Code:**
```bash
claude mcp add india-osint-compliance -- python3 /path/to/india-osint-compliance-toolkit/mcp/server.py
```

Set `INDIAKIT_ALLOWED_DIR` to limit which folder `bsa_hash_record` may read.

## 4. Claude skills and system prompt

- `skills/` has four ready-to-use skills: `india-compliance-deadlines`, `bsa-63-hash-record`, `india-osint-dorks` and `email-domain-triage`. Copy a folder into your skills directory, or upload it as a skill in Claude. Each skill uses the MCP tool when it is connected, the command line when it is installed, and its built-in rules otherwise.
- `prompts/system-prompt.md` is a single system prompt covering all four jobs, for any AI assistant.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

---

## Legal notes

- **Section 63(4) certificate.** It is laid out on the Schedule and pre-filled, but you must check it against the official text before signing and enclose the hash report. Part A alone is incomplete: the certificate needs Part B signed by an expert. The Supreme Court upheld this two-part requirement in May 2026 (Pune Bar Association).
- **RBI DAKSH.** The six-hour report applies to commercial banks under the RBI Cybersecurity Directions of 31 July 2026. NBFCs, co-operative and other banks follow their own RBI frameworks.
- **Working days.** The FIU-IND count skips Saturdays and Sundays only. Deduct public and bank holidays yourself.
- **DPDP Rule 7** applies from 13 May 2027.
- **OSINT queries** are for entities you have a legitimate reason to assess. Do not compile or reuse personal data a search exposes.
- Every result is a calculation or a draft, **not legal advice**. The statute governs.

## Help and add-ons

- **Browser tools (no install):** https://shoebhakim.com/tools/
- **Part B expert hash certification and scoping calls:** https://shoebhakim.com/appointments/#enquiry30
- **Desk Works Labs consulting:** https://shoebhakim.com/desk-works-labs/
- **Offline and affidavit bundles:** https://ethanhakim.in/

## Licence

MIT. See [LICENSE](LICENSE).
