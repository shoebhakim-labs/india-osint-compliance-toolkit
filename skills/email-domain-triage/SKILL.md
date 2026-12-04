---
name: email-domain-triage
description: Use when someone pastes raw email headers or a suspicious link or domain and wants to know whether it is spoofed or a lookalike - routing hops, From vs Return-Path / Reply-To mismatch, SPF/DKIM/DMARC results, punycode (xn--) and homograph checks.
---

# Email header and lookalike domain triage

## How to run it
1. If the `email_domain_triage` MCP tool is available, pass `headers` and/or `domain`.
2. Otherwise run `python -m indiakit email headers.txt` or `python -m indiakit domain <url>`.
3. Otherwise apply the checks below by hand.

## Headers
- List the Received hops oldest first (bottom to top), with IPs and delays.
- Hops below the first server the recipient controls can be forged.
- Compare the organisation domain of From with Return-Path, Reply-To, Sender and the DKIM `header.d`.
- Read `spf=`, `dkim=` and `dmarc=` from Authentication-Results, or fall back to Received-SPF.
- A DMARC fail on the visible From domain is the strongest single signal.

## Domains
- Decode every `xn--` label (punycode) and show what it displays as.
- Flag mixed scripts, for example a Cyrillic "а" inside Latin text.
- Flag look-alikes (rn/m, vv/w, 0/o, 1/l), bare IPs, long hostnames, and KYC/login/verify words.
- Offer pivot links without fetching them: VirusTotal, urlscan.io, crt.sh, Wayback Machine.

## Close with
A short verdict (likely spoofed / suspicious / no red flags found) and the next step:
- do not click
- report it: Chakshu on sancharsaathi.gov.in, or 1930 / cybercrime.gov.in if money was lost
- preserve the original message with its full headers
