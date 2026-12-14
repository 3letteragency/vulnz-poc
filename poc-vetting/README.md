# PoC vetting

Static triage for public CVE PoC repositories, plus the official PoC metadata
schema used by `vulnz.watch`.

## Run

```sh
cd poc-vetting
python3 vet.py CVE-2026-140097 CVE-2026-115731 CVE-2026-136858 CVE-2026-145717
```

Outputs `reports/<cve>.json` and `reports/<cve>.md`.

The script uses the unauthenticated GitHub API. It is intentionally conservative:
it does **not** clone or run code. A high score is only a candidate for
container reproduction.

Official packages live at `poc/vulnz-<id>/` (one directory per feed entry);
`poc.schema.json` is schema v1.1 and requires `signal_id`, `signal_uid`,
`signal_url`, `signal_kind`, `origin_signal_id` and `poc_id = vulnz-<id>`.

## Scoring

- +2 CVE is named in repo/description/README
- +2 an exploit-looking source file exists
- +1 README has real content
- +1 Dockerfile / compose
- +0.5 license, +0.5 stars, +0.5 recent
- -2 scanner/detection language
- -1 unsafe pattern (`curl | sh`, privileged, host network, host root mount)

Hard verdicts: `scanner-only`, `unverified`, `usable-with-warning`,
`vetted-public-candidate`. The official PoC standard is in
`../VULNZ_POC_STRATEGY.md`; the machine-readable schema is `poc.schema.json`.

## First-pass examples (2026-12-14)

- **CVE-2026-140097 (Vite)** — `radvansec/CVE-2026-140097` has a 340-line
  `poc.py`, version table, and usage; static score 4.0, candidate for container
  reproduction. `hashgraph-online/cve-...-vite-dev-server-rce` is README-only
  (no code), despite the name.
- **CVE-2026-115731 (Puppet Enterprise)** — `cveForge/CVE-2026-115731` has a
  172-line `poc.py` + README; candidate, but README includes a “detection only”
  mode and claims need target verification. `foxcornlab/puppet-enterprise-scanner`
  is detection-only.
- **CVE-2026-136858 (TeamCity)** — only `foxcornlab/teamcity-scanner`, a
  detection-only scanner. No public exploit found.
- **CVE-2026-145717 (F5 BIG-IP APM)** — only the Sable Research advisory; it
  explicitly says no public PoC. No code.

The static “scanner/detection language” penalty is noisy; READMEs often mention
a detection mode alongside a real PoC. Treat the report as a queue for manual
review, not a final verdict.
