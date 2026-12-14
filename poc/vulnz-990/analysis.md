# Ktor LDAP empty-password authentication bypass (CVE-2026-142044)

## Signal

- `vulnz.watch` signal **#990**, observed **2026-12-03T09:52:01Z**
  (`ktorio/ktor multi-branch patch (3.3.4, 3.4.4, 3.6.2, 3.5.3, 3.2.4, 3.1.4) [security]`).
- Cross-branch tags: 3.3.4, 3.4.4, 3.6.2, 3.5.3, 3.2.4, 3.1.4; 3.6.1 is the
  previous tag for the 3.6 line.
- `cve_id`: none in the signal; `meta.disclosure_links`: empty.
- However, **CVE-2026-142044** was published **2026-12-02** (one day before the
  signal).  The Ktor 3.6.2 release notes also list it as
  `KTOR-10054 LDAP login treats an anonymous empty-password bind as user authentication`.
  This is a **security release / backport** signal, not a strict pre-disclosure
  stealth patch.

## CVE

- **CVE-2026-142044**: "In JetBrains Ktor before 3.6.2, 3.5.3, 3.4.4
  authentication bypass was possible in LDAP authentication."
- CVSS 3.1: **7.4** (`AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`).
- JetBrains fixed-issues reference: <https://www.jetbrains.com/privacy-security/issues-fixed/>.
- Fix commit: `55fe4589708ed853980d16b726611d253c1949c0`
  (`KTOR-10054 Fix empty pwd in LDAP basic auth acceptance`); cherry-pick in the
  release branches: `bd7470d5ff43`.

## Root cause

In Ktor's `ktor-server-auth-ldap` module, the `ldapAuthenticate` overload for
`UserPasswordCredential` builds a JNDI simple bind:

```kotlin
env[Context.SECURITY_AUTHENTICATION] = "simple"
env[Context.SECURITY_PRINCIPAL] = userDNFormat.format(ldapEscape(credential.name))
env[Context.SECURITY_CREDENTIALS] = credential.password
```

RFC 4513 §5.1.2 defines a simple bind with a valid DN and an empty password as
an **unauthenticated bind**; many LDAP servers accept it and treat the session
as anonymous.  Ktor did not check for an empty password, so a successful
`InitialDirContext` was returned as a successful authentication:

```kotlin
return ldapAuthenticate(credential, ldapServerURL, configurator, validate)
```

The application's `basic` validator then returned `UserIdPrincipal(credential.name)`,
giving the caller the identity of any known user without knowing the password.

## Fix

```diff
 public fun <P : Any> ldapAuthenticate(
     credential: UserPasswordCredential,
     ldapServerURL: String,
     userDNFormat: String,
     validate: InitialDirContext.(UserPasswordCredential) -> P?
 ): P? {
+    // RFC 4513 §5.1.2: a simple bind with a DN and an empty password is an
+    // "unauthenticated bind" that many servers accept as anonymous, so it must
+    // never be treated as successful authentication.
+    if (credential.name.isEmpty() || credential.password.isEmpty()) return null
+
     val configurator: (MutableMap<String, Any?>) -> Unit = { env ->
```

The early return prevents the JNDI bind and makes the Basic auth validator
return `null` → HTTP 401.

## PoC setup

- OpenLDAP 2.5 with `allow bind_anon_dn` (the RFC 4513 unauthenticated-bind
  behavior) and a user `cn=alice,ou=users,dc=example,dc=org` with password
  `secret`.
- Ktor app using `basic` + `ldapAuthenticate(credentials, ldapUrl, "cn=%s,ou=users,dc=example,dc=org")`.
- Two builds: `ktor-server-auth-ldap-jvm:3.6.1` (vulnerable) and `3.6.2`
  (fixed).

## Result

```text
vulnerable 3.6.1: alice:(empty)=200 alice:secret=200 alice:wrong=401
fixed      3.6.2: alice:(empty)=401 alice:secret=200 alice:wrong=401
```

`Authorization: Basic base64("alice:")` is accepted as `alice` only by 3.6.1.

## Reachability and impact

- Remote, unauthenticated.  The app must use Ktor's LDAP helper, and the LDAP
  server must accept an unauthenticated bind (`allow bind_anon_dn` in OpenLDAP;
  some directory servers accept this by default).
- Impact: authentication bypass as any user whose DN/username is known.  If the
  application uses the LDAP identity for authorization, the attacker inherits
  that user's roles and data.
- Not RCE; a clean auth bypass.  No public exploit repository was found for the
  CVE at the time of writing.

## Limitation

The PoC explicitly enables OpenLDAP `allow bind_anon_dn`.  Default OpenLDAP
2.5 rejects the empty-password bind (`Server is unwilling to perform`), in which
case the vulnerable Ktor code also receives an error and returns 401.  The bug
is exploitable when the directory accepts RFC 4513 unauthenticated binds; the
fix is correct regardless.
