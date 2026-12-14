# Ktor LDAP empty-password authentication bypass — PoC

A containerised PoC for **CVE-2026-142044**: Ktor's LDAP helper treats an
RFC 4513 §5.1.2 "unauthenticated bind" (a valid DN with an empty password) as a
successful login.  The PoC runs a real OpenLDAP server configured with
`allow bind_anon_dn`, plus two Ktor servers: vulnerable **3.6.1** and fixed
**3.6.2**.

## Quick start

```sh
docker compose up -d --build
./test.sh
docker compose down
```

or with Podman:

```sh
podman-compose up -d --build
./test.sh
podman-compose down
```

Expected:

```text
vulnerable 3.6.1: alice:(empty)=200 alice:secret=200 alice:wrong=401
fixed      3.6.2: alice:(empty)=401 alice:secret=200 alice:wrong=401
[+] PASS: empty-password bind authenticates only on 3.6.1
```

## What is here

| Path | Purpose |
|---|---|
| `ldap/` | OpenLDAP image with `alice:secret` and `allow bind_anon_dn` |
| `app/` | Ktor app; `KTOR_VERSION` build argument selects 3.6.1 or 3.6.2 |
| `docker-compose.yml` | LDAP + vulnerable app :18081 + fixed app :18082 |
| `test.sh` | six HTTP checks (empty / correct / wrong password, both versions) |
| `analysis.md` | root cause, CVE, fix, reachability, exploitability |
| `enrichment.json` | vulnz signal → CVE → PoC enrichment record |
| `x_post.txt` | ≤255-character summary |

## At a glance

- **CVE:** CVE-2026-142044 (published 2026-12-02; CVSS 3.1 7.4).
- **Affected:** Ktor before 3.6.2, 3.5.3, 3.4.4.
- **Fixed:** 3.6.2, 3.5.3, 3.4.4.
- **Primitive:** `Authorization: Basic base64("alice:")` → LDAP simple bind with
  a valid DN and empty password → OpenLDAP returns an anonymous success → Ktor
  returns `UserIdPrincipal("alice")`.
- **Fix:** early return from `ldapAuthenticate` when the username or password is
  empty.

The signal was `[security]` and had no disclosure links, but the CVE was
published one day before the signal.  This is a security-release/backport PoC,
not a strict pre-disclosure stealth patch.
