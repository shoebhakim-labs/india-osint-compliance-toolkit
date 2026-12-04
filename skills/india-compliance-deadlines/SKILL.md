---
name: india-compliance-deadlines
description: Use when someone needs an Indian incident or compliance reporting deadline in IST - CERT-In 6-hour cyber incident report, RBI DAKSH 6-hour report (commercial banks), FIU-IND PMLA suspicious transaction report (7 working days), DPDP Rule 7 breach report (72 hours), or POSH Act complaint, inquiry and action timelines.
---

# Indian statutory incident and compliance clock

## How to compute
1. If the `compliance_deadline` MCP tool (india-osint-compliance-toolkit) is available, call it with `kind` and `started` ("YYYY-MM-DD HH:MM", IST).
2. Otherwise, if the toolkit is on disk, run `python -m indiakit deadline <kind> "<YYYY-MM-DD HH:MM>" --json`.
3. Otherwise compute by hand with the rules below. Always state the result in IST, with the date and 24-hour time.

Ask for the start time if it is missing. Do not guess it. Say what starts the clock for that obligation.

## Rules
| kind | Obligation | Clock | Starts from |
|---|---|---|---|
| certin | CERT-In cyber incident report (Directions of 28 Apr 2022, s.70B(6) IT Act) | 6 hours | noticing the incident or being told of it |
| daksh | RBI cyber incident report on DAKSH, with notice to CERT-In (Cybersecurity Directions for commercial banks, 31 Jul 2026) | 6 hours | detection |
| str | FIU-IND suspicious transaction report (Rule 8, PML Maintenance of Records Rules 2005) | 7 working days | being satisfied the transaction is suspicious |
| dpdp | DPDP Rules 2025, Rule 7: intimation without delay, detailed report to the Board | 72 hours | becoming aware of the breach |
| posh | POSH Act 2013: complaint 3 months from the incident (extendable by 3); inquiry 90 days from the complaint; report 10 days after the inquiry; employer acts within 60 days of the report | various | the incident, then the complaint |

## Say these caveats when they apply
- DAKSH six hours is for commercial banks. NBFCs, co-operative and other banks follow their own RBI frameworks.
- The working-day count skips Saturdays and Sundays only. The user must deduct public and bank holidays.
- DPDP Rule 7 applies from 13 May 2027. A breach that is also a cyber incident also triggers the CERT-In 6-hour report.
- This is a calculation, not legal advice. The rule itself governs.

## First 24 hours (give the ones that fit)
- Isolate, do not wipe.
- Preserve logs and take forensic images with hash values; start a chain-of-custody log.
- Name one incident owner and keep a timestamped decision log.
- For STR: no tipping off.
- For POSH: confidentiality and interim relief.

For hands-on help inside the clock, the scoping call is at https://shoebhakim.com/appointments/#enquiry30.
