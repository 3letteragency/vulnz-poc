# 30-day KEV RCE shortlist — first five to build

Window: KEV added 2026-11-14..2026-12-14.  Conditions: RCE/command execution
or an RCE-equivalent chain; no credible public PoC (no repo, scanner-only, or
advisory-only).  Ranked by unauthenticated reachability first, then CVSS/EPSS
and product exposure.

Built: **CVE-2026-136858 TeamCity** — `poc/vulnz-1` (2026-12-14),
verified 2026.2.2 vs official patch plugin 1.0.1 (200 vs 403).

| # | CVE | KEV added | Product | Impact | CVSS | EPSS | Public PoC | Why on the shortlist |
|---|---|---|---|---|---|---|---|---|
| 1 | CVE-2026-145717 | 2026-12-09 | F5 BIG-IP APM | Unauth RCE in TMM via `/vdesk/` VDI eval injection | 9.8 | 12.46% | advisory-only (Sable says no public PoC) | Direct unauthenticated internet-facing RCE; highest-quality target |
| 2 | CVE-2026-136858 | 2026-12-10 | JetBrains TeamCity On-Premises | Unauth build-agent impersonation -> build-secret theft -> supply-chain code execution | 9.1 | 10.79% | scanner-only | CI/CD compromise; no exploit code; high enterprise reach |
| 3 | CVE-2026-133303 | 2026-11-25 | Mitel MiCollab AWV | Unauth XML injection -> arbitrary command execution | 9.0 | 1.55% | none | Pre-patch exploitation documented; AD takeover path; no PoC |
| 4 | CVE-2026-80325 | 2026-12-04 | Ping Identity PingIDM | Authenticated user executes arbitrary scripts via policy validation | 9.9 | 32.44% | none | Highest CVSS/EPSS; authenticated but strong server-side RCE |
| 5 | CVE-2023-25915 | 2026-11-25 | Danfoss AK-SM 800A | Remote arbitrary command execution via input validation | 9.9 | 28.32% | none | ICS/OT command execution; old CVE, newly KEV-listed; high EPSS |

## Alternates (same 30-day window)

| CVE | Product | Impact | CVSS | EPSS | Public PoC | Note |
|---|---|---|---:|---:|---|---|
| CVE-2026-133275 | Mitel MiCollab | Unrestricted upload -> RCE | 5.3 | 0.90% | none | Mitel chain alternative |
| CVE-2026-139934 | Azure API Management | Authz -> admin/secrets operations | 9.8 | 9.73% | none | Not direct RCE, but high impact |
| CVE-2026-131530 | Cisco Secure Email Gateway | Eval injection | 6.5 | 9.97% | scanner-only | Lower CVSS; no exploit code |
| CVE-2026-133324 | Mitel MiCollab | Auth bypass -> unauthorized actions | 5.3 | 0.97% | none | Mitel chain alternative |

## Build notes

- **F5 BIG-IP APM** — needs a BIG-IP VE/APM image or trial; highest effort.
- **TeamCity** — server + agent containers; reproduce agent registration bypass and forged agent identity.
- **Mitel MiCollab** — appliance ISO/VM; AWV endpoint; chain can reach AD credentials.
- **PingIDM** — PingIDM Docker image; authenticated user + policy object validation.
- **Danfoss AK-SM 800A** — appliance/firmware; protocol-level PoC may be feasible without full hardware.

## Why these and not the others

- CVE-2026-140097 Vite, CVE-2026-142748 .NET, CVE-2026-105519 IIS,
  CVE-2026-132165/136716 Drupal, CVE-2026-115731 Puppet, and CVE-2026-147577
  Fortinet have public PoC repositories and are vetted/backfill candidates.
- CVE-2026-129243 GeoServer has a public five-CVE chain PoC
  (`Crypto-Cat/geoserver-unauth-rce-poc`).
- CVE-2026-0342 PAN-OS is primarily SAML signature/DoS, not direct RCE.
