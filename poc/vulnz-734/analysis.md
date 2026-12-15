# Analysis — CVE-2026-88965 (Grafana signup invitation takeover)

Feed entry: [vulnz.watch/v/734](https://vulnz.watch/v/734) — multi-branch
release batch for 2026-12-08 (13.0.15, 12.4.17, 13.1.12, 13.2.8, 13.3.3).
Advisory targeted here:
<https://grafana.com/security/security-advisories/cve-2026-88965/>
(High 7.4, `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`).

## 1. Root cause

`pkg/api/signup.go` in v13.0.14:

```go
// SignUpStep2
createUserCmd := user.CreateUserCommand{
    Email: form.Email, Login: form.Username, Name: form.Name,
    Password: form.Password, OrgName: form.OrgName,
}

// verify email
if hs.Cfg.VerifyEmailEnabled {
    if ok, rsp := hs.verifyUserSignUpEmail(c.Req.Context(), form.Email, form.Code); !ok {
        return rsp
    }
    createUserCmd.EmailVerified = true
}
...
// mark temp user as completed
if ok, rsp := hs.updateTempUserStatus(c.Req.Context(), form.Code, tempuser.TmpUserCompleted); !ok {
    return rsp
}
// check for pending invites
invitesQuery := tempuser.GetTempUsersQuery{Email: form.Email, Status: tempuser.TmpUserInvitePending}
invitesQueryResult, _ := hs.tempUserService.GetTempUsersQuery(c.Req.Context(), &invitesQuery)
for _, invite := range invitesQueryResult {
    if ok, rsp := hs.applyUserInvite(c.Req.Context(), usr, invite, false); !ok { return rsp }
    apiResponse["code"] = "redirect-to-select-org"   // attacker lands in the invited org
}
```

Three defects in one handler:

1. **`EmailVerified` is false whenever `users.verify_email_enabled` is false**
   (the upstream default), yet the code still consumes the supplied temp-user
   code and applies every `InvitePending` row matching `form.Email`.  The only
   thing "proving" ownership of the address is that the attacker typed it.
2. **The code is not tied to a signup attempt.**  `updateTempUserStatus` is a
   blind `UPDATE temp_user SET status=? WHERE code=?` (0 rows is not an error),
   so any random string satisfies the step.  When verification *is* enabled,
   `verifyUserSignUpEmail` only checks "some temp_user with this code has this
   e-mail" — invitation, e-mail-change, completed or **revoked** rows are all
   accepted, because `temp_user.status` is never inspected.
3. **`form.Email` is never normalized in step 2.**  `<space>victim@example.test<space>`
   is a different string to the `GetUserByLoginQuery` uniqueness check inside
   `Create`, so a second account is created for an address that renders exactly
   like the victim's.

`VerifyEmailEnabled` semantics matter: with the default (`false`) Grafana never
proves mailbox ownership at all, so every one of the signup handlers trusts
`form.Email`.  That is exactly the state scenario A exercises.

## 2. The fix (v13.0.15)

`fix-signup.patch` is the real `pkg/api/signup.go` diff from the release commit
`c4a7901326a976dbad3ab99e9c1775a08a435c7e` ("Release: 13.0.15", applies
VUL-2026-0201/0202/0265):

```go
form.Email = strings.TrimSpace(form.Email)
form.Username = strings.TrimSpace(form.Username)
...
apiResponse := util.DynMap{...}
// An unverified signup must not consume codes or inherit invitations by email.
if createUserCmd.EmailVerified {
    // mark temp user as completed
    ...
    // check for pending invites
    ...
}
...
// verifyUserSignUpEmail
if tempUser.Status != tempuser.TmpUserSignUpStarted {
    return false, response.Error(http.StatusNotFound, "Invalid email verification code", nil)
}
```

- Invitation inheritance and code consumption now require
  `EmailVerified == true`, i.e. a successfully verified signup (verification
  enabled *and* a `TmpUserSignUpStarted` code for that address).  With
  verification disabled, signup no longer touches invitations at all; invited
  users must use the mailed `/invite/<code>` link → `POST /api/user/invite/complete`.
- Any code that is not a live signup verification (invites: `InvitePending`,
  `Revoked`, `Completed`, e-mail-update rows) is rejected with 404.
- `TrimSpace` closes the whitespace duplicate.

## 3. Attack (scenario A, default configuration)

Prerequisites: `users.allow_sign_up = true`; the target address has a pending
org invitation and no account yet (inviting someone who already has an account
adds them immediately and creates no temp row).  No credentials, no CSRF, no
mailbox access.

```http
POST /api/user/signup/step2
Content-Type: application/json

{"email":"victim@example.test","username":"attacker",
 "password":"VulnzP@ss123!","code":"anything"}
```

13.0.14 → `200 {"code":"redirect-to-select-org"}` plus `Set-Cookie:
grafana_session=…`; `GET /api/user/orgs` with those credentials returns
`[{"orgId":1,"role":"Viewer"},{"orgId":2,"role":"Editor"}]`; the admin's
`GET /api/org/invites` is empty.  On 13.0.15 the same call returns
`redirect-to-landing-page`, the account is only `Viewer` in Main Org, and the
invitation stays pending.  The invited role is whatever the inviter granted —
`Admin` in scenario B — so the ceiling is Organization Administrator
(dashboards, data sources, users, service accounts in that org).

Secondary effects: the invitation is destroyed for the legitimate invitee, the
squatted address blocks the victim's own signup (`User with same email address
already exists`), and the account is unverified (`email_verified=0`) but fully
usable for password login.

## 4. Scenario B — verification enabled, revoked code replay

With `users.verify_email_enabled = true`, the handler requires a code, but any
existing temp-user code for the address passes, including a **revoked**
invitation:

1. admin invites `victim2@example.test` (role Admin) and later revokes it
   (`PATCH /api/org/invites/<code>/revoke`); the invite link is dead;
2. whoever saw the code (invite e-mail, forwarded mail, leaked `/invite/<code>`
   URL, logs) posts it to `/api/user/signup/step2` with `email=victim2@…`;
3. 13.0.14: `200`, account created and logged in for an address the caller does
   not control, and the revoked row is flipped back to `Completed`;
   13.0.15: `404 Invalid email verification code`, no account.

Note that a *pending* invite code behaves the same way on 13.0.14 (it is
consumed by `updateTempUserStatus` before the invite query, so no role is
granted); the status check is what the fix adds.  The control request
(`/api/user/invite/complete` with a fresh invite) succeeds on both versions, so
the fix narrows the signup endpoint rather than disabling invitations.

## 5. Verdict on the feed's diff-analyst summary

`diff_verdict` (agent, HIGH, `auth_bypass`) is correct on the class and the
symbols: `SignUpStep2` / `verifyUserSignUpEmail` are the vulnerable functions
and both hunks are exploitable.  Its CVE attribution is the batch primary
(`CVE-2026-111006`); the advisory record maps this hunk to `CVE-2026-88965`.
The other two files in the batch (`pkg/services/notifications/smtp.go` panic
recovery, `pkg/tsdb/jaeger/client.go` path escape) are separate issues
(`CVE-2026-89048` is the Jaeger one) and are not part of this PoC.

## 6. Caveats / not proven

- Only the 13.0.14 → 13.0.15 pair is executed.  12.4.16/12.4.17 and
  13.1.11/13.1.12 carry the identical `signup.go` hunk (source-checked from the
  release tags), and the advisory lists the same fixed versions; 13.2.7/13.2.8
  and 13.3.2/13.3.3 were not inspected file-by-file.
- SMTP is disabled in the harness, so the *legitimate* signup path that mails
  its own `TmpUserSignUpStarted` code is not driven end-to-end (only invite
  completion is used as the positive control).  This does not affect the
  vulnerable behaviour: scenario A needs no code at all, scenario B replays a
  code obtained through the admin API.
- Enterprise-only signup connectors (SAML/OAuth auto-signup) were not tested.
- No code execution, no SQL injection, no cross-tenant data read beyond the
  invited org's role: this is a logic/authz bypass, reported as such.
