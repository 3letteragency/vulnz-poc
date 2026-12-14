# Nextcloud 35.0.4 — silent federated calendar share takeover

## Signal

- `vulnz.watch` signal **#247**, observed **2026-12-10T14:07:22Z**
  (`nextcloud/server multi-branch patch (v35.0.4, v34.0.7, v33.0.12) [stealth-sec-diff]`).
- Cross-branch tags: `v35.0.4`, `v34.0.7`, `v33.0.12`; previous tags:
  `v35.0.3`, `v34.0.6`, `v33.0.11`.
- `cve_id`: none. `meta.disclosure_links`: empty.  The reworked vulnz feed
  still reports `stealth_signal: true` with no disclosure links.  No GHSA/CVE
  found in NVD, CVE.org, or the Nextcloud security-advisories repository.
  The latest published Nextcloud advisory is **2026-10-27**; this patch is
  **2026-12-10**.  This is a **strict stealth** cross-branch security fix.

## Root cause

`apps/dav/lib/CalDAV/Federation/CalendarFederationProvider.php`

```php
$calendarUri = hash('md5', $calendarUrl);
$sharedWithPrincipal = 'principals/users/' . $share->getShareWith();
$calendar = $this->federatedCalendarMapper->findByUri($sharedWithPrincipal, $calendarUri);

if ($calendar === null) {
    // create a new federated calendar
} else {
    // vulnerable 35.0.3: unconditional update
    $calendar->setToken($share->getShareSecret());
    $calendar->setPermissions($permissions);
    $calendar->setComponents($components);
    $this->federatedCalendarMapper->update($calendar);
}
```

The lookup key is `(recipient principal, md5(calendarUrl))`.  Any OCM sender who
knows an existing federated calendar's URL and the local recipient can send a
new share with the same `calendarUrl`; the provider updates the existing
entity's **bearer token** and **permissions** without checking that the sender
is the owner or a party to the share.

## Fix

The 35.0.4 patch adds:

```php
if (!$this->isPartyToCalendar($share, $calendar)) {
    throw new ProviderCouldNotAddShareException(
        'Calendar is already shared with the sharee', '', Http::STATUS_FORBIDDEN,
    );
}
```

`isPartyToCalendar()` accepts only:

- `hash_equals($calendar->getToken(), $share->getShareSecret())`, or
- a signed incoming OCM request whose origin matches the calendar's remote URL.

The fix commit is `b943241870faa6fab274f9948e99ee31ac34eb4c`
("fix(dav): scope federated and public access to shares").  The same commit also
hardens public-principal ACLs, federated-calendar auth path scope, and public
URL prefix matching; this PoC targets the share-update branch.

## PoC

Two real Nextcloud instances, SQLite, OCM signing disabled for a deterministic
unsigned request:

1. `ocm_initial.json` creates a federated calendar for `sharee1`:
   - URL `https://nextcloud.remote/remote.php/dav/remote-calendars/abcdef123/cal1_shared_by_user1`
   - token `token-one`, access 3 (read-only) → permissions 1, state pending.
2. `ocm_update.json` is sent by `attacker@evil.remote` with the same URL:
   - token `attacker-token`, access 2 (read/write) → permissions 15.
3. 35.0.3 accepts the update (HTTP 201), DB becomes
   `{"token":"attacker-token","permissions":15}`.
4. 35.0.4 rejects it (HTTP 403, "Calendar is already shared with the sharee"),
   DB stays `{"token":"token-one","permissions":1}`.

## Impact and reachability

- The OCM `/ocm/shares` endpoint is public; the recipient must be an existing
  local user, and the attacker must know the existing federated calendar URL.
- The attacker controls the **bearer token** used by the victim's federated
  calendar and its local permission mask.  This is a share takeover /
  denial-of-service primitive: the victim's proxy uses an attacker-chosen token,
  and a read-only share can be changed to read/write in the local entity.
- If the attacker controls the remote calendar host, the new token can be made
  valid there; the victim's federated calendar then follows the attacker's
  token/permission state.
- Not RCE.  Full data exfiltration requires the attacker to also control or
  impersonate the remote calendar host, or to combine this with the other
  access-control fixes in the same commit.

## Verification

- 35.0.3: initial 201, update 201, DB token `attacker-token`, permissions 15.
- 35.0.4: initial 201, update 403, DB token `token-one`, permissions 1.
- `test.sh` provisions both instances, clears the OCM federation rate limit,
  sends the two shares, and asserts the DB state.
