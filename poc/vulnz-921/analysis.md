# Root cause and fix — Metabase `POST /api/pulse/test` dashboard read check

## Summary

Metabase dashboard subscriptions can be previewed with `POST /api/pulse/test`.
In v0.65.8 the endpoint validates the caller's application `:subscription`
permission and the readability of every *card* in the request body, but it
does not validate the readability of the *dashboard* named by `dashboard_id`.
`metabase.pulse.send/send-pulse!` then loads that dashboard by id and renders
its dashcards into the test e-mail.  A user who cannot open a private dashboard
can therefore have its title and text-card content mailed to an address they
control.

The fix is in the upstream commit "Refine subscription unsubscribe behavior"
(`596757887e1816a5ec66f327b063a5e62214fff2`), backported to the 0.65 branch as
`1b3dfb18e6dfac037408ad6a45478288d4cd09a2` (v0.65.9) and to 0.64/0.58 as
`3672352cd9d` / `153fdc51e13`.

## Vulnerable code path (v0.65.8)

`src/metabase/pulse/api/pulse.clj`, `POST /test`:

```clojure
(perms/check-has-application-permission :subscription false)
;; Check permissions on cards that exist. Placeholders and iframes don't matter.
(check-card-read-permissions
 (remove (fn [{:keys [id display]}]
           (and (nil? id)
                (or (= "placeholder" display)
                    (= "iframe" display))))
         cards))
...
(let [pulse (-> body
                (assoc :creator_id api/*current-user-id*)
                ...)]
  (notification/with-default-options {:notification/sync? true}
    (pulse.send/send-pulse! pulse)))
```

There is no `api/read-check` for `(:dashboard_id body)`.  The request body can
mix a dashboard the caller cannot read with a card the caller can read:

```json
{
  "dashboard_id": <private dashboard>,
  "cards": [{"id": <readable card>, "include_csv": false, "include_xls": false}],
  "channels": [{"channel_type": "email", "recipients": [{"email": "attacker@example.com"}]}]
}
```

The card check passes because the named card is readable.  `send-pulse!`
calls `pulse.db/dashboard dashboard_id` and builds a
`:notification/dashboard` payload from that dashboard.  The dashboard's
dashcards — including virtual text cards, which have no card row and no card
read check of their own — are rendered into the e-mail.  The text card in the
PoC contains `ACQUISITION-TARGET-NIGHTJAR-9f42`; the dashboard title contains
`NIGHTJAR-CONFIDENTIAL-MARKER-7c1d`.  Both appear in the mail sent to the
attacker.

The same commit also removes a separate unsubscribe-link leak: a caller could
echo a saved subscription's `:id` in the test body, and the send path built a
non-user unsubscribe URL from that id.  The fix makes `POST /test` treat the
request as a draft (`(dissoc :id)`) and changes the unsubscribe/undo flow to a
short-lived signed JWT.  Those changes are included in
`fix-pulse-test-auth.patch`; the executable PoC here exercises the primary
missing-dashboard-read check, which is the direct private-content disclosure.

## Fixed code path (v0.65.9)

The v65 backport adds, before the card check:

```clojure
(when-let [dashboard-id (:dashboard_id body)]
  (api/read-check (pulse.db/dashboard dashboard-id)))
```

and changes the send body to `(dissoc :id)`.  `api/read-check` throws the
standard 403 for a caller without read permission on the dashboard, so the
request never reaches the send path.  In the PoC the fixed release returns:

```text
403 You don't have permissions to do that.
```

No e-mail is produced.

## Reachability

- The attacker needs a normal authenticated Metabase session.
- The `:subscription` application permission is checked.  In the default
  instance used by the harness, a newly created regular user in `All Users`
  passes this check; no admin role is needed.
- The attacker needs read access to at least one card to satisfy the body-card
  check.  The PoC's control card is readable (HTTP 200) while the private
  dashboard is not (HTTP 403).
- The e-mail channel recipient is attacker-controlled.  The harness sends to
  the attacker's own address; no victim mailbox is needed.
- The test-send is synchronous, so the harness can assert the exact status and
  inspect the captured SMTP message deterministically.

## Impact

- **Confidentiality:** private dashboard titles and text-card content can be
  exfiltrated by an authenticated low-privileged user.  Other dashcards may
  also be rendered depending on the send payload and their card permissions;
  the PoC deliberately uses the text-card path, which has no per-card check.
- **Authorization:** the request bypasses the dashboard read permission that
  `GET /api/dashboard/:id` enforces (403 in the same run).
- **Not demonstrated:** code execution, privilege escalation to admin, or
  access to arbitrary database rows beyond what the rendered dashboard
  exposes.  This is not an RCE claim.

## Verification design

`verify.sh` runs the official v0.65.8 and v0.65.9 images on a Compose
`internal: true` network with a fresh tmpfs H2 database.  The harness:

1. waits for a fresh setup token and completes `/api/setup`;
2. creates an admin, a regular user, a restricted collection, a readable
   control card, and a private dashboard with a secret text dashcard;
3. confirms the regular user gets 403 on the dashboard and 200 on the control
   card;
4. performs `POST /api/pulse/test` as the regular user and captures the SMTP
   message in-process;
5. asserts the version-specific status and e-mail content.

The verdict requires all of the following:

- vulnerable: 200, mail delivered, dashboard title present, text-card secret
  present;
- fixed: 403, no mail, no dashboard title, no text-card secret;
- the same control statuses (dashboard 403, card 200) on both sides;
- the exact server version tags (`v0.65.8`, `v0.65.9`);
- a negative control in which a leaking fixed observation is rejected;
- a frozen `evidence_digest` over the normalized observations.

The digest is
`sha256:c85f45ed48fec16f629862a49ae3bd3a2570e47bcbbdbae4527d2ef9c75b7fc7`.
Ports, timestamps, e-mail subjects and free-form rendered context are outside
the digest; only statuses, booleans, versions, exit codes and the pass flag are
hashed.

## Provenance

- Vulnerable source: <https://github.com/metabase/metabase/tree/v0.65.8>
- Fixed source: <https://github.com/metabase/metabase/tree/v0.65.9>
- Compare: <https://github.com/metabase/metabase/compare/v0.65.8...v0.65.9>
- Primary fix: `596757887e1816a5ec66f327b063a5e62214fff2`
- v65 backport: `1b3dfb18e6dfac037408ad6a45478288d4cd09a2`
- v64 backport: `3672352cd9d`
- v58 backport: `153fdc51e13`
- Regression tests in the fix: `send-test-pulse-requires-dashboard-read-access-test`
  and `send-test-pulse-to-non-user-test` in
  `test/metabase/pulse/api/pulse_test.clj`.

## Caveats

- The PoC uses the official OSS Metabase images and the built-in sample H2
  database; it does not require Metabase Pro/Enterprise.
- The vulnerable behavior is a test-send.  The same send path is used by the
  scheduler, but the PoC does not wait for a cron trigger; the test-send is the
  deterministic entry point the endpoint exposes.
- The e-mail contents depend on the dashboard fixtures; the title and text-card
  markers are fixed strings chosen by the harness.
- The `fix-pulse-test-auth.patch` is the upstream v65 backport diff for the
  backend files relevant to this bug, not a locally invented patch.
