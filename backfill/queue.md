# vulnz backfill queue

Generated: `2026-12-14T19:04:12.142598+00:00`  |  feed: https://vulnz.watch

Keyed by the feed entry: every job directory is `poc/vulnz-<signal_id>/`.
A `feed_missing` entry has no `/v/<id>` yet and must be ingested before it can be built.

## Counts

| Tier | Count |
|---|---:|
| `LINK_ONLY` | 615 |
| `HIGH_CRIT_BACKFILL` | 543 |
| `STEALTH_WAIT_DIFF` | 258 |
| `KEV_REVIEW` | 249 |
| `KEV_NO_POC` | 80 |
| `PUBLIC_UPGRADE` | 58 |
| `STEALTH` | 44 |
| `NEW_KEV` | 16 |
| `KEV_SCANNER_ONLY` | 5 |
| `DONE` | 4 |
| `STEALTH_REVIEW` | 1 |
| `STEALTH_MAINTENANCE` | 1 |

| State | Count |
|---|---:|
| `queued` | 1611 |
| `waiting_diff_analyst` | 258 |
| `done` | 4 |
| `deferred` | 1 |

## Next 40 buildable jobs

| # | PoC | Tier | CVE | Product | CVSS | EPSS | Public | Diff verdict | State |
|---:|---|---|---|---|---:|---:|---|---|---|
| 1 | `vulnz-3` | `NEW_KEV` | CVE-2026-0342 | Palo Alto Networks PAN-OS | — | 0.01611 | scanner-only | — | `queued` |
| 2 | `vulnz-8` | `NEW_KEV` | CVE-2026-145717 | F5 BIG-IP APM | 9.8 | 0.1246 | advisory-only | — | `queued` |
| 3 | `vulnz-10` | `NEW_KEV` | CVE-2026-131530 | Cisco Secure Email Gateway | 6.5 | 0.09974 | scanner-only | — | `queued` |
| 4 | `vulnz-9` | `NEW_KEV` | CVE-2026-144435 | F5 AI Guardrails and Red Team | — | 0.0249 | none | — | `queued` |
| 5 | `vulnz-13` | `NEW_KEV` | CVE-2026-80325 | Ping Identity PingIDM | 9.9 | 0.32436 | none | — | `queued` |
| 6 | `vulnz-12` | `NEW_KEV` | CVE-2026-139934 | Microsoft Azure API Management (APIM) | 9.8 | 0.09728 | none | — | `queued` |
| 7 | `vulnz-14` | `NEW_KEV` | CVE-2026-80326 | Ping Identity PingIDM | — | 0.02527 | none | — | `queued` |
| 8 | `vulnz-15` | `NEW_KEV` | CVE-2026-87887 | Acronis Acronis Backup | — | 0.04833 | none | — | `queued` |
| 9 | `vulnz-16` | `NEW_KEV` | CVE-2026-125160 | TYPO3 TYPO3 CMS | — | 0.0092 | none | — | `queued` |
| 10 | `vulnz-46` | `NEW_KEV` | CVE-2023-25915 | Danfoss AK-SM 800A Series | 9.9 | 0.28316 | none | — | `queued` |
| 11 | `vulnz-77` | `NEW_KEV` | CVE-2026-133303 | Mitel MiCollab | 9.0 | 0.01551 | none | — | `queued` |
| 12 | `vulnz-38` | `NEW_KEV` | CVE-2023-25914 | Danfoss AK-SM 800A Series | — | 0.22055 | scanner-only | — | `queued` |
| 13 | `vulnz-73` | `NEW_KEV` | CVE-2026-133311 | Mitel MiCollab | 5.9 | 0.01128 | none | — | `queued` |
| 14 | `vulnz-50` | `NEW_KEV` | CVE-2026-133324 | Mitel MiCollab | 5.3 | 0.00973 | none | — | `queued` |
| 15 | `vulnz-66` | `NEW_KEV` | CVE-2026-133275 | Mitel MiCollab | 5.3 | 0.00903 | none | — | `queued` |
| 16 | `vulnz-97` | `NEW_KEV` | CVE-2026-132224 | Optimizely Web Experimentation | — | 0.01121 | none | — | `queued` |
| 17 | `vulnz-1551` | `STEALTH` | — | owasp modsecurity | 9.1 | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 18 | `vulnz-2582` | `STEALTH` | — | broadcom rabbitmq | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 19 | `vulnz-2464` | `STEALTH` | — | clickhouse clickhouse | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 20 | `vulnz-350` | `STEALTH` | — | clickhouse clickhouse | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 21 | `vulnz-342` | `STEALTH` | — | clickhouse clickhouse | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 22 | `vulnz-985` | `STEALTH` | — | emqx emqx | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 23 | `vulnz-252` | `STEALTH` | — | google chrome | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 24 | `vulnz-1001` | `STEALTH` | — | mastodon mastodon | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 25 | `vulnz-731` | `STEALTH` | — | clickhouse clickhouse | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 26 | `vulnz-240` | `STEALTH` | — | symfony symfony | — | — | none | SECURITY_LIKELY (agent) | `queued` |
| 27 | `vulnz-984` | `STEALTH` | — | weaviate weaviate | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 28 | `vulnz-248` | `STEALTH` | — | n8n n8n | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 29 | `vulnz-231` | `STEALTH` | — | cncf helm | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 30 | `vulnz-978` | `STEALTH` | — | ceph ceph | 8.8 | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 31 | `vulnz-244` | `STEALTH` | CVE-2026-125939 | valkey valkey | 8.8 | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 32 | `vulnz-19` | `STEALTH` | CVE-2026-137663 | f5 nginx | 6.9 | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 33 | `vulnz-1266` | `STEALTH` | — | cncf grpc | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 34 | `vulnz-228` | `STEALTH` | — | cncf kubernetes | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 35 | `vulnz-734` | `STEALTH` | CVE-2026-111006 | grafana grafana | 5.9 | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 36 | `vulnz-921` | `STEALTH` | — | metabase metabase | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 37 | `vulnz-1186` | `STEALTH` | — | weaviate weaviate | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 38 | `vulnz-972` | `STEALTH` | — | psf python | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 39 | `vulnz-241` | `STEALTH` | — | redis redis | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |
| 40 | `vulnz-1375` | `STEALTH` | — | temporal temporal | — | — | none | SECURITY_CONFIRMED (agent) | `queued` |

## Notes

- **News preempts backfill.** Reserve at least one slot for new KEV/stealth; pause a backfill job at its next checkpoint.
- **Resume from `job.json`.** The queue is a backlog, not a batch; the first 30 days of execution consume the top of the list.
- **Feed coverage.** The live KEV ingester keeps only the recent 60 days. Older KEV entries appear as `feed_missing` until a historical KEV ingest creates their `/v/<id>`.
- Rebuild with `python3 backfill/build_queue.py --refresh`.
