---
name: india-osint-dorks
description: Use when doing due diligence on an Indian company, person or domain and you need targeted search queries - MCA/RoC filings, NCLT and court orders, SEBI/RBI enforcement PDFs, adverse media, CIN/GSTIN mentions, exposed documents, subdomains and open directories.
---

# Indian OSINT and due-diligence search builder

## How to build the queries
1. If the `osint_dorks` MCP tool is available, call it with `name`, `domain` and/or `cin_or_gstin`.
2. Otherwise run `python -m indiakit dorks --name "..." --domain example.com --id <CIN/GSTIN>`.
3. Otherwise build the queries below yourself.

These steps build queries only; they do not search. Give the user the query and the Google URL. Only run a search with your own web tool if the user asks.

## Patterns
- MCA / RoC: `"NAME" (CIN OR DIN OR "Registrar of Companies" OR "master data")`
- Courts: `"NAME" (site:nclt.gov.in OR site:ecourts.gov.in OR site:sci.gov.in OR site:indiankanoon.org)`
- Regulators: `"NAME" (site:sebi.gov.in OR site:rbi.org.in) filetype:pdf`
- Adverse media: `"NAME" (fraud OR arrested OR "money laundering" OR penalty OR "Enforcement Directorate" OR chargesheet OR "show cause")`
- Exposed documents: `site:DOMAIN (filetype:pdf OR filetype:xlsx OR filetype:xls OR filetype:csv OR filetype:docx)`
- Subdomains: `site:*.DOMAIN -site:www.DOMAIN`
- Open directories: `site:DOMAIN intitle:"index of"`

## Formats
- CIN: 21 characters, `^[LU]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}$`
- GSTIN: 15 characters, `^\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]$`

## Boundaries
Use these only for entities the user has a legitimate reason to assess. Do not download, compile or reuse personal data that a search exposes. Point to the official registers (MCA, RBI, SEBI) for confirmation.
