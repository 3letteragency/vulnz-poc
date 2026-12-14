# vulnz backfill queue

Generated: `2026-12-14T17:24:19.818470+00:00`  |  feed: https://vulnz.watch

Keyed by the feed entry: every job directory is `poc/vulnz-<signal_id>/`.
A `feed_missing` entry has no `/v/<id>` yet and must be ingested before it can be built.

## Counts

| Tier | Count |
|---|---:|
| `LINK_ONLY` | 577 |
| `HIGH_CRIT_BACKFILL` | 551 |
| `STEALTH_WAIT_DIFF` | 288 |
| `KEV_REVIEW` | 249 |
| `KEV_NO_POC` | 80 |
| `PUBLIC_UPGRADE` | 52 |
| `NEW_KEV` | 16 |
| `STEALTH` | 8 |
| `KEV_SCANNER_ONLY` | 5 |
| `DONE` | 4 |

| State | Count |
|---|---:|
| `queued` | 1538 |
| `waiting_diff_analyst` | 288 |
| `done` | 4 |

## Next 40 buildable jobs

| # | PoC | Tier | CVE | Product | CVSS | EPSS | Public | Diff verdict | State |
|---:|---|---|---|---|---:|---:|---|---|---|
| 1 | `vulnz-46` | `NEW_KEV` | CVE-2023-25915 | Danfoss AK-SM 800A Series | 9.9 | 0.28316 | none | — | `queued` |
| 2 | `vulnz-13` | `NEW_KEV` | CVE-2026-80325 | Ping Identity PingIDM | 9.9 | 0.32436 | none | — | `queued` |
| 3 | `vulnz-8` | `NEW_KEV` | CVE-2026-145717 | F5 BIG-IP APM | 9.8 | 0.1246 | advisory-only | — | `queued` |
| 4 | `vulnz-12` | `NEW_KEV` | CVE-2026-139934 | Microsoft Azure API Management (APIM) | 9.8 | 0.09728 | none | — | `queued` |
| 5 | `vulnz-77` | `NEW_KEV` | CVE-2026-133303 | Mitel MiCollab | 9.0 | 0.01551 | none | — | `queued` |
| 6 | `vulnz-10` | `NEW_KEV` | CVE-2026-131530 | Cisco Secure Email Gateway | 6.5 | 0.09974 | scanner-only | — | `queued` |
| 7 | `vulnz-38` | `NEW_KEV` | CVE-2023-25914 | Danfoss AK-SM 800A Series | — | 0.22055 | scanner-only | — | `queued` |
| 8 | `vulnz-73` | `NEW_KEV` | CVE-2026-133311 | Mitel MiCollab | 5.9 | 0.01128 | none | — | `queued` |
| 9 | `vulnz-50` | `NEW_KEV` | CVE-2026-133324 | Mitel MiCollab | 5.3 | 0.00973 | none | — | `queued` |
| 10 | `vulnz-66` | `NEW_KEV` | CVE-2026-133275 | Mitel MiCollab | 5.3 | 0.00903 | none | — | `queued` |
| 11 | `vulnz-15` | `NEW_KEV` | CVE-2026-87887 | Acronis Acronis Backup | — | 0.04833 | none | — | `queued` |
| 12 | `vulnz-14` | `NEW_KEV` | CVE-2026-80326 | Ping Identity PingIDM | — | 0.02527 | none | — | `queued` |
| 13 | `vulnz-9` | `NEW_KEV` | CVE-2026-144435 | F5 AI Guardrails and Red Team | — | 0.0249 | none | — | `queued` |
| 14 | `vulnz-97` | `NEW_KEV` | CVE-2026-132224 | Optimizely Web Experimentation | — | 0.01121 | none | — | `queued` |
| 15 | `vulnz-16` | `NEW_KEV` | CVE-2026-125160 | TYPO3 TYPO3 CMS | — | 0.0092 | none | — | `queued` |
| 16 | `vulnz-3` | `NEW_KEV` | CVE-2026-0342 | Palo Alto Networks PAN-OS | — | 0.01611 | scanner-only | — | `queued` |
| 17 | `vulnz-1551` | `STEALTH` | — | owasp modsecurity | 9.1 | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 18 | `vulnz-2582` | `STEALTH` | — | broadcom rabbitmq | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 19 | `vulnz-2464` | `STEALTH` | — | clickhouse clickhouse | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 20 | `vulnz-350` | `STEALTH` | — | clickhouse clickhouse | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 21 | `vulnz-342` | `STEALTH` | — | clickhouse clickhouse | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 22 | `vulnz-985` | `STEALTH` | — | emqx emqx | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 23 | `vulnz-252` | `STEALTH` | — | google chrome | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 24 | `vulnz-1001` | `STEALTH` | — | mastodon mastodon | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 25 | `vulnz-2646` | `KEV_NO_POC` | CVE-2021-3199 | ONLYOFFICE Docs | 9.8 | 0.88708 | none | — | `queued` |
| 26 | `vulnz-2880` | `KEV_NO_POC` | CVE-2025-40551 | SolarWinds Web Help Desk | 9.8 | 0.84181 | none | — | `queued` |
| 27 | `vulnz-2823` | `KEV_NO_POC` | CVE-2026-1340 | Ivanti Endpoint Manager Mobile (EPMM) | 9.8 | 0.9906 | none | — | `queued` |
| 28 | `vulnz-2838` | `KEV_NO_POC` | CVE-2026-20963 | Microsoft SharePoint | 9.8 | 0.78414 | none | — | `queued` |
| 29 | `vulnz-2735` | `KEV_NO_POC` | CVE-2026-58644 | Microsoft SharePoint | 9.8 | 0.60944 | none | — | `queued` |
| 30 | `vulnz-2664` | `KEV_NO_POC` | CVE-2026-85102 | Check Point Multiple Products | 9.8 | 0.43286 | none | — | `queued` |
| 31 | `vulnz-2888` | `KEV_NO_POC` | CVE-2024-37079 | Broadcom VMware vCenter Server | 9.8 | 0.193 | none | — | `queued` |
| 32 | `vulnz-2695` | `KEV_NO_POC` | CVE-2026-82078 | PaperCut NG/MF | 9.4 | 0.63047 | none | — | `queued` |
| 33 | `vulnz-2753` | `KEV_NO_POC` | CVE-2026-12569 | PTC Windchill and FlexPLM | 9.3 | 0.42329 | none | — | `queued` |
| 34 | `vulnz-2862` | `KEV_NO_POC` | CVE-2008-0015 | Microsoft Windows | 8.8 | 0.76733 | none | — | `queued` |
| 35 | `vulnz-2814` | `KEV_NO_POC` | CVE-2009-0238 | Microsoft Office | 8.8 | 0.43212 | none | — | `queued` |
| 36 | `vulnz-2896` | `KEV_NO_POC` | CVE-2009-0556 | Microsoft Office | 8.8 | 0.67539 | none | — | `queued` |
| 37 | `vulnz-2784` | `KEV_NO_POC` | CVE-2009-1537 | Microsoft DirectX | 8.8 | 0.51362 | none | — | `queued` |
| 38 | `vulnz-2785` | `KEV_NO_POC` | CVE-2009-3459 | Adobe Acrobat and Reader | 8.8 | 0.86531 | none | — | `queued` |
| 39 | `vulnz-2786` | `KEV_NO_POC` | CVE-2010-0249 | Microsoft Internet Explorer | 8.8 | 0.91939 | none | — | `queued` |
| 40 | `vulnz-2787` | `KEV_NO_POC` | CVE-2010-0806 | Microsoft Internet Explorer | 8.8 | 0.82241 | none | — | `queued` |

## Notes

- **News preempts backfill.** Reserve at least one slot for new KEV/stealth; pause a backfill job at its next checkpoint.
- **Resume from `job.json`.** The queue is a backlog, not a batch; the first 30 days of execution consume the top of the list.
- **Feed coverage.** The live KEV ingester keeps only the recent 60 days. Older KEV entries appear as `feed_missing` until a historical KEV ingest creates their `/v/<id>`.
- Rebuild with `python3 backfill/build_queue.py --refresh`.
