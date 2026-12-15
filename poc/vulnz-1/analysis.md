# CVE-2026-136858 — TeamCity agent registration token-binding bypass

## Summary

TeamCity On-Premises lets an unauthenticated client register a build agent by
posting `AgentDetails` XML to `/app/agents/v1/register`.  The XML carries an
`agentId`, an `agentName`, an `authToken`, and a `pingCode`.  The server looks up
the claimed agent and compares the presented token with the token stored for
that agent.

In 2026.2.2 the comparison is not enforcing: a non-empty mismatch is logged,
the existing agent is discarded from the lookup, and the request proceeds as a
**new** agent.  The new agent is registered, receives a server-issued
`TeamCity-AgentSessionId`, and is usable for agent polling.  In the default
configuration the new agent is **unauthorized**, and the seeded authorized
agent 1 stays connected.  This is a bypass of the agent-registration token
binding; it is **not** a demonstration of impersonating agent 1 or of build
interception.

The official `CVE-2026-136858-patch` 1.0.1 adds a filter on `/app/agents` that
re-reads the XML body, resolves `agentId`, compares the presented token against
the stored authorization token, and returns **403** on a mismatch.  The filter
is selective: the correct token and a nonexistent agent ID are still accepted.

## Root cause

TeamCity is closed source; the following is the vendor/public patch analysis
plus this package's observed behaviour, not a source diff we built.

The advisory and the public patch analysis describe `BuildAgentManagerImpl`:

1. `agentId > 0` selects `findAgentById(id, false)`; otherwise the name is used.
2. If an existing agent is found and its stored authorization token differs
   from the presented token, the server logs:

   ```text
   The connecting agent "victim-agent" {id=1, ...} has id of the existing agent,
   but different authorization token "attacker-token"; will treat this
   connecting agent as a new one
   ```

3. The existing agent is dropped from the lookup, the new-registration path
   runs, and a fresh auto-increment agent ID is allocated.  The server returns a
   registration response and a session ID.

The user-controlled key is the agent ID (CWE-639).  The token is the value that
should bind the client to that key, but the vulnerable server treats a mismatch
as a reason to create a new identity rather than a reason to reject the
request.  The 2026.2.2 code already contains the check and the log line; the
missing piece is the hard stop, which the vendor patch adds in front of the
registration controller.

## Patch mechanics

The vendor plugin is a small `server-1.0-SNAPSHOT.jar` inside the
`CVE-2026-136858-patch` 1.0.1 ZIP.  Per the public patch analysis, its filter:

- matches `/app/agents` and subpaths;
- parses the registration body;
- reads `agentId` and `authToken`;
- if `agentId > 0` and the token is non-empty, resolves the agent and compares
  the stored token with the presented token (`MessageDigest.isEqual`);
- returns 403 on a mismatch.

Before the filter can run, TeamCity verifies the security patch's signature.
That check is not optional: `PluginSignatureVerifierImpl.checkSignature` returns
early for other plugin types only when
`teamcity.plugins.pluginSignatureCheck.enabled=false`, but **always** verifies
`SECURITY_UPDATE` patches.  The verifier needs revocation material for each
non-root certificate in the signing chain and fetches it from
`ca.jetbrains.com`.  On a network with no route the fetch throws
`UnknownHostException: ca.jetbrains.com` and the patch is refused
(`Security patch signature verification failed`); this was reproduced by
starting the fixed container with no egress.  This is why the fixed server needs
one narrow outbound path and why an unpacked install does not help: an unpacked
security patch has no ZIP to verify and is also refused.  The certificate itself
is valid to 2124, so this is a revocation-reachability requirement, not an
expired certificate.

The package does **not** give `tc-fixed` an open bridge.  `tc-fixed` is
internal-only; `ca.jetbrains.com` is pinned in its `/etc/hosts` to the
`egress-proxy` container, which is the sole container on the egress bridge and
runs two `socat` listeners whose upstream is hard-coded to
`ca.jetbrains.com:80` and `:443`.  Nothing else is reachable through it, and
`verify.sh` fails if the fixed server is attached to the egress bridge or if the
bridge contains any container other than the proxy.

This package installs that exact ZIP on the fixed server.  The observed
fixed-side evidence is the plugin's startup line, HTTP 403, and the vendor
rejection line:

```text
CVE-2026-136858: rejected registration for agent ID 1 because the authorization token does not match
```

The filter does not block ordinary registration: the correct token for agent 1
and a registration for a nonexistent agent ID both return 200 on the fixed
server (see the controls below).  This matters: the patched server is exercising
a targeted token-binding check, not returning a blanket error.

## Reproduced behavior

Seed (identical on both servers): 2026.2.2 build 239308, exactly one agent:

```text
id=1, name=victim-agent, authorized=true
authorizationToken=c34b1b565d5d1c7c7bef9b5fb000cae7
```

Forged request (unauthenticated, sent from the isolated probe container):

```http
POST /app/agents/v1/register HTTP/1.1
Content-Type: application/xml

<agentDetails agentId="1" agentName="victim-agent" agentPort="9090"
              authToken="attacker-token" pingCode="...">
  ...
</agentDetails>
```

| Server | HTTP | Result |
|---|---:|---|
| 2026.2.2 | 200 | new agent (fresh id, recorded in `result.json`), `authorized=false`; mismatch logged; session ID returned |
| 2026.2.2 + patch 1.0.1 | 403 | `rejected registration for agent ID 1 because the authorization token does not match` |

The registration response for the vulnerable server contains the new agent ID
and a token; in this run the server issued a generated 32-hex token because the
presented `attacker-token` is not 32 hex.  The returned
`TeamCity-AgentSessionId` (`<agent-id>:<token>`) is accepted by
`/app/agents/v1/commands/next` (the request long-polls and times out, curl
rc 28), while a bogus session returns 401.

### Controls

| Server | Request | HTTP | Meaning |
|---|---|---:|---|
| 2026.2.2 | correct token for agent 1 | 200 | legitimate registration still works |
| 2026.2.2 | nonexistent agent ID 99999 | 200 | new-agent registration still works |
| patched | correct token for agent 1 | 200 | the patch does not break legitimate agents |
| patched | nonexistent agent ID 99999 | 200 | the patch is selective, not blanket |

The victim agent 1 remains `authorized=true`; on the vulnerable server it also
remains `connected=true` because the `agent` container keeps it alive.  The
forged registration does not displace it.

## Impact (calibrated)

- Remote, unauthenticated; only HTTP(S) reach to `/app/agents` is required.
- Agent IDs are small sequential integers; `1` is a common first guess.
- The attacker crosses the agent-registration token check and obtains a
  server-issued agent session for a new agent.
- **Default configuration:** the new agent is unauthorized, so this is a
  registration/identity-bypass primitive, not a working build takeover.  The
  authorized victim agent remains in place.
- Build interception, secret/credential access, artifact tampering, and
  impersonation of agent 1 are **not demonstrated** here.  They would require
  the deployment to auto-authorize new agents, place them in an authorized
  pool, or otherwise let the rogue agent take work.  JetBrains describes the
  intended worst-case impact as impersonation of an authorized agent; that is
  the vendor's impact statement, not a result of this run.
- No code execution is claimed.

## Fixed-version note

The CVE record lists versions before 2026.1.7, 2026.2.3 and 2026.3 as affected.
This package uses the vendor's own 1.0.1 patch plugin on 2026.2.2 as the
controlled fixed artifact: it is official, hash-pinned, and it is the artifact
whose 403 was reproduced here.

Two separate developer probes, not part of the automated `verify.sh` pair:

- `jetbrains/teamcity-server:2026.2.3-linux` (`@sha256:50a865de…`, build
  239430) still returned **200** for the same forged registration and logged
  the same "will treat this connecting agent as a new one" line.  The tag
  available at review time therefore did not behave as fixed for this trigger,
  which is why it is not the fixed side of the pair.
- `jetbrains/teamcity-server:2026.3-linux` (`build 268273`) starts but requires
  an interactive administrator login to upgrade the seed datadir from format
  1047 to 1055; it is not driven automatically here.

A deployment should follow the vendor advisory (upgrade and/or install the
plugin) rather than a version string alone, and should confirm the fix with the
same request after upgrading.

## Verification and determinism

`verify.sh` is self-contained:

1. `compose down -v` removes any previous volumes, so the seed is copied fresh
   and each server starts with exactly one agent.  This removes the rerun
   accumulation that affected the earlier revision.
2. The attack path (`tc-net`, `internal: true`) has no published ports, no host
   mounts and no egress.  `tc-fixed` is also internal-only; its only route out
   is the `egress-proxy`, whose upstream is hard-coded to `ca.jetbrains.com:80`
   and `:443` for the security-patch signature check.  `verify.sh` asserts that
   the fixed server has no egress-bridge attachment and that the bridge contains
   exactly the proxy.
3. `test.sh` waits until the probe container accepts `exec` (a fresh
   `compose up -d` can return first), stages the probe, sends the forged
   request, the two controls, the session poll, and the bogus-session request,
   then reads the raw server log lines.  A probe that emits no observations at
   all is reported with its stderr instead of being scored as a silent
   negative.
4. `result.json` records the vulnerable status/agent/authorization/session,
   both log lines, the long-poll and 401 observations, the victim state, the
   controls, and one pass/fail check per assertion.
5. `result.json.evidence_digest` hashes the normalized observations (no
   `verified_at`, session token or per-run agent ID), so two consecutive runs
   of the same artifact agree on the digest even though the file hash differs.
   `poc.json` freezes that digest together with the canonical run's file hash.
6. The EXIT trap removes the containers and volumes.

`expected/run.txt` normalizes the per-run agent ID and token; `result.json`
records the actual values from the same run, so the two cannot disagree about
which run produced them.  The raw server log lines are in
`expected/vulnerable.txt` and `expected/fixed.txt`; they use `.txt` so the
repo `.gitignore` and the publisher's `*.log` filter cannot drop them.

## Limitations

- Default 2026.2.2 leaves the forged agent unauthorized; the run does not
  demonstrate impersonation, build interception, or secret access.
- No full build is executed against the rogue agent.
- TeamCity is closed source; the root cause/patch description comes from the
  vendor advisory, the official plugin, and public patch analysis, not from a
  source build.
- The 2026.2.3 image available at review time (build 239430) still reproduced
  the 200 behavior in a separate developer probe; the 2026.3 image is not driven
  because its seed upgrade needs an interactive admin login.  Only the vendor
  1.0.1 patch on 2026.2.2 is used as the automated fixed side.
- The patch compares only non-empty tokens.  Replaying the victim's real token
  is a separate property and is not addressed here.
- The fixed server needs one narrow outbound path to `ca.jetbrains.com` to
  validate the vendor patch signature.  It reaches it only through the
  hard-coded allowlist proxy; if the verifier host blocks that host the patch is
  refused and the fixed side fails closed, while the vulnerable side is
  unaffected.  The attack path remains internal-only.
- The seed contains non-production fixtures (admin password, evaluation
  licence, encryption key, victim token) so the lab can run.  They are
  isolated to the internal network and are not reusable credentials.

## References

- Vendor advisory: <https://blog.jetbrains.com/teamcity/2026/12/cve-2026-136858/>
- Vendor patch: <https://download.jetbrains.com/teamcity/plugins/internal/CVE-2026-136858-patch.zip>
  (sha256 `d571736e0dd607907be5b24c8f32404956303e532edc74ca59488e2765addb21`)
- CVE record: <https://cveawg.mitre.org/api/cve/CVE-2026-136858>
- CISA KEV: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-136858>
- WatchTowr (CVE-record ADP reference): <https://watchtowr.com/intelligence/jetbrains-teamcity-authentication-bypass-cve-2026-136858/>
- Public patch analysis: <https://blog.ostorlab.co/teamcity-build-agent-auth-bypass-cve-2026-136858.html>
