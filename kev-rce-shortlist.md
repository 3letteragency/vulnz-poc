# KEV RCE shortlist — last 30 days, no public PoC

Source: `vulnz.watch` KEV feed (CISA KEV, 2026-11-14..2026-12-13), CISA KEV
descriptions, NVD CVSS, FIRST EPSS (2026-12-13).  "No public PoC" means no
exploit code found in GitHub repository search, NVD references, or vendor/CSIRT
advisory; detection-only scanners are not counted as PoCs.

| # | CVE | KEV added | Product | RCE shape | CVSS | EPSS | Public PoC |
|---|---|---|---|---|---|---|---|
| 1 | CVE-2026-145717 | 2026-12-09 | F5 BIG-IP APM | Unauth RCE in TMM via `/vdesk/` VDI eval injection | 9.8 | 12.46% (96.5 pct) | none; Sable Research advisory explicitly says no public PoC |
| 2 | CVE-2026-136858 | 2026-12-10 | JetBrains TeamCity On-Premises | Unauth build-agent impersonation -> build secret theft / supply-chain code execution | 9.1 | 10.79% (96.1 pct) | detection-only scanner; no exploit |
| 3 | CVE-2026-133303 | 2026-11-25 | Mitel MiCollab AWV | Unauth XML injection -> arbitrary command execution | 9.0 | 1.55% (76.4 pct) | none; Accenture report has exploitation details, no code |
| 4 | CVE-2026-80325 | 2026-12-04 | Ping Identity PingIDM | Authenticated user executes arbitrary scripts via policy object validation | 9.9 | 32.44% (98.4 pct) | none |
| 5 | CVE-2023-25915 | 2026-11-25 | Danfoss AK-SM 800A | Remote arbitrary command execution via input validation | 9.9 | 28.32% (98.2 pct) | none; ICS/OT |

## Near misses (RCE, public PoC exists)

- CVE-2026-115731 Puppet Enterprise — CVSS 9.9; `cveForge/CVE-2026-115731` has `poc.py`.
- CVE-2026-132165 / CVE-2026-136716 Drupal Core — CVSS 9.8; multiple PoC repos.
- CVE-2026-147577 Fortinet FortiAnalyzer/FortiManager — CVSS 9.8; public PoC repo.
- CVE-2026-140097 Vite — CVSS 9.1; public PoC repos including a dev-server RCE.
- CVE-2026-142748 .NET / CVE-2026-105519 IIS — public PoCs widespread.
- CVE-2026-139934 Azure APIM — CVSS 9.8, EPSS 9.7%, no PoC, but authorization bypass rather than RCE.

## EPSS anomaly

`vulnz.watch` signal #351: **CVE-2023-29492** (Novi Survey insecure
deserialization RCE, CVSS 9.8, KEV since 2023-04-13). EPSS moved
0.0269 -> 0.2180 (+19.1 points) on 2026-12-13, 97.8th percentile. No public
PoC found. This is an old KEV with a fresh EPSS jump, not a new KEV entry;
worth watching for renewed scanning/exploitation or model recalibration.

The Danfoss 2023 CVEs (CVE-2023-25915/25914) are recent KEV additions with
elevated EPSS (28.3%/22.1%) but do not have a discrete EPSS_SPIKE signal in the
current feed.
