# CVE-2026-136858 — TeamCity agent registration bypass

## Summary

TeamCity On-Premises lets an unauthenticated client register a build agent by
posting `AgentDetails` XML to `/app/agents/v1/register`.  The XML carries an
`agentId`, an `agentName`, an `authToken`, and a `pingCode`.  The server looks
up the claimed agent and compares the presented token with the token stored for
that agent.

In 2026.2.2 the comparison is not enforcing: a non-empty mismatch is logged,
the existing agent is discarded from the lookup, and the request proceeds as a
**new** agent.  The new agent is registered with the attacker-chosen token and
the server returns a `TeamCity-AgentSessionId`.  The attacker has crossed the
agent-registration authentication boundary without a TeamCity user account.

The official `CVE-2026-136858-patch` 1.0.1 adds a servlet filter on
`/app/agents` that re-reads the XML body, resolves `agentId`, compares the
presented token against `SBuildAgent.getAuthorizationToken()` with
`MessageDigest.isEqual`, and returns **403** when they differ.

## Root cause

The vulnerable path is in `BuildAgentManagerImpl.registerAgentImpl`:

1. `agentId > 0` selects `findAgentById(id, false)`; otherwise the name is used.
2. If an existing agent is found and `existing.getAuthorizationToken()` is not
   equal to the presented token, the server logs:

   ```text
   The connecting agent "victim-agent" {id=1, ...} has id of the existing agent,
   but different authorization token "attacker-token"; will treat this
   connecting agent as a new one
   ```

3. `existing` is set to `null`; `processNewRegistrationRequest` runs, the new
   agent gets a fresh auto-increment ID, and `createNewAgent` stores the
   attacker's token (it generates a new one only if the token is not a valid
   32-hex value).

The user-controlled key is the agent ID.  The token is the value that should
bind the client to that key, but the vulnerable server treats a mismatch as a
reason to create a new identity rather than a reason to reject the request.
`BuildAgentManagerEx.registerAgent` returns the new agent and the polling
controller returns its session ID.

The 2026.2.2 `registerAgent` code also contains the check and the log line, so
the missing piece is the **hard stop**: the patch plugin turns the same check
into an HTTP 403 before the registration controller runs.

## Patch mechanics

The vendor plugin is a small `server-1.0-SNAPSHOT.jar` deployed as
`CVE-2026-136858-patch` 1.0.1.  Its filter:

- matches the `/app/agents` endpoint and subpaths;
- parses the registration body;
- reads the `agentId` and `authToken` attributes;
- if `agentId > 0` and the token is non-empty, calls
  `BuildAgentManager.findAgentById(agentId, true)`;
- compares the stored token and the presented token with
  `MessageDigest.isEqual`;
- returns 403 on a mismatch.

The package installs that exact plugin ZIP on the fixed server.  The seed data
directory is 2026.2.2 build 239308; the plugin is loaded at startup and logs
`CVE-2026-136858: agent registration filter is installed`.

## Reproduced behavior

Seed: 2026.2.2, one authorized agent:

```text
id=1, name=victim-agent, authorized=true
authorizationToken=c34b1b565d5d1c7c7bef9b5fb000cae7
```

Request (unauthenticated):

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
| 2026.2.2 | 200 | new agent with attacker token; mismatch logged; session ID returned |
| 2026.2.2 + patch 1.0.1 | 403 | `rejected registration for agent ID 1 because the authorization token does not match` |

The new agent is unauthorized in the default configuration.  The primitive is
still an unauthenticated registration/identity bypass; build interception
depends on whether the server's agent authorization/pool settings let the new
agent receive work.  JetBrains' advisory describes the intended impact as
impersonating an existing authorized agent, intercepting its builds, reading
build secrets, and tampering with results/artifacts.

## Fixed-version note

The advisory lists 2026.1.7, 2026.2.3 and 2026.3 as fixed.  The
`jetbrains/teamcity-server:2026.2.3-linux` image we pulled (build 239430)
still returned 200 for the same forged request and logged the mismatch, while
the official 1.0.1 plugin returned 403.  This package therefore uses the
**plugin on 2026.2.2** as the controlled fixed side.  A 2026.2.3 deployment
should be checked for the plugin or a later rebuild before treating it as
fixed.

## Reachability and impact

- Remote, unauthenticated; only HTTP(S) reach to `/app/agents` is required.
- Agent IDs are small sequential integers; `1` is a common first guess.
- The attacker obtains a server-issued agent session and can poll
  `/app/agents/v1/commands/next` (the long poll blocks, which is why the test
  treats curl rc 28 as acceptance).
- The authoritative impact is agent impersonation: builds, build parameters,
  cloud/registry/deploy credentials, signing material, and artifact integrity.
- No TeamCity user account, token, or user interaction is required for the
  registration request.

## Limitations

- Default 2026.2.2 leaves the forged agent unauthorized; build interception
  needs auto-authorization, an authorized pool, or an admin action.
- The test demonstrates the registration bypass (200 vs 403) and a usable
  attacker session; it does not run a full build with secrets.
- The 2026.2.3 image we tested did not enforce the check; the plugin is the
  reproducible fixed artifact in this package.
- The patch compares only non-empty tokens.  Token replay with the victim's
  real token is a separate property and is not blocked by this check.
