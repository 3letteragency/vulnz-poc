# KEV candidate lists — 2026 YTD

Inputs (snapshotted in `data/`):

- CISA KEV catalog (`cisa_kev.json`), KEV `dateAdded` 2026-01-01..2026-12-14
- FIRST EPSS (`kev_ytd_epss.json`), 2026-12-14
- PoC-in-GitHub index README (`poc_in_github_readme.md`), 2026-12-14
- CVE record / NVD CVSS (`cvss.json`), 2026-12-14
- `manual.json` — manual overrides for advisory-only/scanner-only status and a
  few CVSS values.

Outputs:

- `kev-2026-rce-candidates.json` / `.csv` — all RCE/impact KEV entries added
  in 2026, with public-PoC status.
- `kev-2026-no-public-poc.md` — 47 entries with no **credible** public PoC
  (no repo, scanner-only, or advisory-only), ranked by score/EPSS.
- `kev-2026-30d-shortlist.md` / `.json` — the first five builds for the
  30-day window, plus alternates.
- `../backfill/queue.json` / `.md` — the aggregated, feed-keyed PoC backlog
  (`poc/vulnz-<id>`); new KEV preempts backfill.  Rebuild with
  `python3 ../backfill/build_queue.py --refresh`.

Definitions:

- `none` — no repo in the PoC-in-GitHub index.
- `scanner-only` — all indexed repos are detection/triage/audit tools.
- `advisory-only` — a repo exists but is a threat-intel advisory, not code.
- `cve-repo` — a CVE-named repo; needs vetting.
- `exploit-repo` — a repo with an exploit/PoC/RCE/shell name; needs vetting.

Reproduce: `python3 build.py` (requires the snapshotted `data/` files).
