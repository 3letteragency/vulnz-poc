# TeamCity CVE-2026-136858 — agent-registration token binding PoC

A containerised PoC for the unauthenticated build-agent registration bypass in
**JetBrains TeamCity On-Premises**.

A client can POST an agent registration for an existing agent ID with a
non-empty token that does **not** match the token stored for that ID.  TeamCity
2026.2.2 logs the mismatch and still accepts the registration, creating a new
agent with the attacker-chosen token.  The official **CVE-2026-136858-patch
1.0.1** servlet filter rejects the same request with **403**.

The package uses the vendor patch plugin as the fixed artifact because the
`2026.2.3-linux` Docker image we tested (build 239430) still accepted the
forged request.  The advisory-listed fixed releases are 2026.1.7, 2026.2.3 and
2026.3; install the plugin on 2026.2.2 to get the reproducible fixed side.

No paid TeamCity license is needed.  The seed data directory contains an
accepted evaluation license, the admin user `admin` / `AdminPass123!`, and one
authorized agent:

```text
agent id 1, name victim-agent
authorizationToken c34b1b565d5d1c7c7bef9b5fb000cae7
```

## Quick start

```sh
docker compose up -d
./test.sh
docker compose down --timeout 10
```

With Podman:

```sh
COMPOSE_CMD="podman-compose" podman-compose up -d
COMPOSE_CMD="podman-compose" ./test.sh
podman-compose down
```

The images are large (TeamCity server ~4.6 GB compressed, agent ~3.5 GB); the
first run pulls them.  The seed init containers copy the 2.4 MB data directory
into named volumes, so the two servers never share a data directory.

If your user cannot access `/var/run/docker.sock`, use `sudo docker compose`
and run the test with `COMPOSE_CMD="sudo docker compose" ./test.sh`.

Expected:

```text
vulnerable 2026.2.2: status=200 agentId=NN token=........
fixed 2026.2.2+patch: status=403
vulnerable log: accepted the claimed id with a different token
fixed log:      rejected the claimed id
attacker session NN:........ poll rc=28 (28/124 = long-poll accepted)
[+] PASS: 2026.2.2 accepts a registration with agentId=1 and a different token; the official patch returns 403
    (default config: the forged agent is unauthorized; agent authorization/pool settings decide build interception)
```

## What is here

| Path | Purpose |
|---|---|
| `docker-compose.yml` | two TeamCity 2026.2.2 servers (vulnerable / patched), one agent, two seed volumes |
| `seed/datadir` | pre-accepted evaluation license, admin user, authorized agent 1, token |
| `CVE-2026-136858-patch.zip` | official JetBrains patch plugin 1.0.1 (sha256 `d571736e...`) |
| `forged-register.xml` | `agentId=1` + `authToken=attacker-token` registration body |
| `test.sh` | waits for both servers, sends the same unauthenticated request to each, compares 200 vs 403 and the log lines |
| `expected/run.txt` | captured output from a clean compose run |
| `analysis.md` | root cause, patch mechanics, impact, limitations |
| `poc.json` | official vulnz.watch PoC metadata |
| `enrichment.json` | signal → patch → PoC enrichment record |
| `x_post.txt` | ≤255-character summary |

## At a glance

- **CVE:** CVE-2026-136858 (CVSS 3.1 9.1; CWE-639)
- **Affected:** TeamCity On-Premises before 2026.1.7, 2026.2.3, 2026.3
- **Vulnerable artifact:** `jetbrains/teamcity-server:2026.2.2-linux` (build 239308)
- **Fixed artifact:** same image + `CVE-2026-136858-patch` 1.0.1
- **Primitive:** `POST /app/agents/v1/register` with an existing `agentId`
  and a different, non-empty `authToken`
- **Vulnerable result:** HTTP 200; server logs
  `has id of the existing agent, but different authorization token "attacker-token"; will treat this connecting agent as a new one`;
  a new agent with the attacker token is registered and receives a
  `TeamCity-AgentSessionId`
- **Patched result:** HTTP 403; log
  `CVE-2026-136858: rejected registration for agent ID 1 because the authorization token does not match`
- **Impact:** unauthenticated agent identity confusion / rogue agent
  registration.  The default TeamCity config leaves the new agent
  unauthorized, so build interception depends on auto-authorization or pool
  settings.  JetBrains describes the intended impact as impersonation of an
  authorized agent, with build secrets and artifacts exposed.

## Notes

- The agent container connects to the vulnerable server with the seeded token
  `c34b...` and name `victim-agent`.  It is there to keep the victim identity
  live; the exploit request itself does not use the agent token.
- The fixed server uses the same seed + the official patch plugin.  The plugin
  is loaded at startup; its log line confirms the filter is installed.
- `test.sh` treats the `/commands/next` long-poll timeout (curl rc 28) as a
  valid attacker session; an invalid session returns 401 immediately.
- Tear down with `docker compose down -v --timeout 10` to remove the seeded volumes.
