# Keycloak: delegated admin → realm-admin via group move (CVE-2026-116468)

## Signal

- `vulnz.watch` signal **#5707** (`multibranch:keycloak/keycloak:2026-12-15`),
  kind `MULTI_BRANCH`, severity HIGH, CVSS 6.6, observed
  `2026-12-15T15:36:27Z`.
- Release tags in the batch: **26.6.10, 26.4.19, 26.8.3**; previous tags
  `26.6.9-redhat2`, `26.4.18-redhat2`, `26.8.2`.
- The batch is noisy (20+ cherry-picks: link-check fixes, flaky tests, OIDC
  parameter-size hardening, X.509 flow tightening, Argon2 rehash logic). One
  cherry-pick names the CVE explicitly:

  ```text
  4a640a9eb420  [CVE-2026-116468] Privilege escalation: delegated admin to
                realm-admin via group move (incomplete fix of CVE-2026-94000)
  ```

  It is a cherry-pick of main commit `1316705da5d8841bc101e1adadd0e9e1b2338e87`
  (author Martin Kanis, 2026-11-09, closes keycloak/keycloak#54341) and is the
  **26.6** backport: `4a640a9eb420` is an ancestor of `26.6.10` and is present
  there. The 26.8 branch got its own commit, `f82c40cf9d04` (same title, adds
  the organization-group hunk as well), which is what `26.8.3` carries. The 26.4
  branch has neither: `4a640a9eb420` is not an ancestor of `26.4.19` and the tag
  contains no such guard at all (see below). The feed's cherry-pick metadata
  lists `4a640a9eb420` for "26.6, 26.8"; upstream source contradicts the 26.8
  part.

The PoC targets that fix, specifically the 26.8 commit
`f82c40cf9d04` that `26.8.3` ships. The other files in the batch
(`ParEndpoint`, `AuthzEndpointRequestParser`, `X509ClientCertificateAuthenticator`,
`AuthenticationSessionAdapter`, `Argon2PasswordHashProvider`, …) are separate
hardening/DoS changes and are out of scope here.

## CVE and fix

- **CVE-2026-116468** — privilege escalation for delegated administrators; the
  commit message describes it as an *incomplete fix of CVE-2026-94000*.
- Fixed releases: **26.8.3** (exercised here) and **26.6.10** (guard present at
  the tag). Verified vulnerable baseline: **26.8.2**.
- **26.4.19 is not fixed** and is deliberately not listed as fixed: the tag
  contains no `checkAdminGroupRoles` anywhere, `GroupResource.addChild()` is
  unchanged from the vulnerable shape, and no 26.4 commit carries the fix.
- Fix commit (26.8 branch): `f82c40cf9d04faebadb4bb9696f6d5d95a29b266`
  (26.6 backport: `4a640a9eb42093a2495b4a06f3ee74e962db7bec`; main:
  `1316705da5d8841bc101e1adadd0e9e1b2338e87`), see
  [`fix-keycloak.patch`](fix-keycloak.patch).
- Keycloak and the regression test are Apache-2.0; the fix is two lines, in the
  two group-move entry points (the organization hunk is 26.8-only):

  ```diff
  --- a/services/src/main/java/org/keycloak/services/resources/admin/GroupResource.java
  @@ public Response addChild(GroupRepresentation rep) {
                   if (!Objects.equals(child.getParentId(), group.getId())) {
  +                    GroupUtils.checkAdminGroupRoles(group, auth);
                       realm.moveGroup(child, group);
                   }
  ```

  and the equivalent `OrganizationGroupResource.addSubGroup()`.

## Root cause

Moving a group under a new parent changes the *effective* role set of every
member of that group: Keycloak evaluates group role mappings along the group
ancestor path, so a child inherits the realm/client roles granted to its
ancestors, and group members inherit the roles of the groups they are in.

`GroupResource.addChild()` checked that the caller may *manage* the moved group
(`auth.groups().requireManage(child)`) and the target parent
(`auth.groups().requireManage(group)`), but it never checked whether the caller
is allowed to *grant the administrative roles attached to the destination*.
`GroupUtils.checkAdminGroupRoles()` is exactly that check: the caller must be
allowed to grant every admin role that the target group (or its ancestors)
carries. CVE-2026-94000 had already required it for `realm.moveGroup()` when a
group is moved through the dedicated move endpoint; the `addChild`/`subGroup`
path that creates the same edge stayed unguarded.

So a delegated administrator who can manage groups can attach a group they
control to a group that carries `realm-admin` — directly or, as in this PoC,
through a composite on an ancestor — and inherit realm administration.

## PoC scenario

The scenario mirrors the upstream regression test
`RealmAdminAccessTest.testManageUsersAdminCannotMoveGroupUnderAdminGroup`:

1. Realm `poc-realm`, realm-management client roles `manage-users` and
   `realm-admin`.
2. `limited-admin` is granted **only** `realm-management/manage-users`.
3. Realm role `admin-composite` is created and made a composite of
   `realm-management/realm-admin`.
4. `admin-ancestor` (top-level) is granted `admin-composite`; `destination` is a
   child of `admin-ancestor` and therefore inherits realm-admin.
5. `source` is a top-level group and `limited-admin` is a member of it.
6. As `limited-admin`:
   - baseline: `GET /admin/realms/poc-realm/clients` → **403** (no admin role);
   - control: move `source` under the harmless `ordinary-parent` → **204**, the
     group is reparented, and the caller still gets 403 (moving alone grants
     nothing);
   - attack: move `source` under `destination` → vulnerable **204**, fixed
     **403**;
   - re-login (the token must be re-issued to pick up the inherited role) and
     `GET /admin/realms/poc-realm/clients` again.

Vulnerable 26.8.2 reparents the group and the delegated admin now holds
realm-admin (`clients` → 200). Fixed 26.8.3 rejects the move with 403, the
group stays under `ordinary-parent`, and the re-issued token still gets 403.
No RCE is claimed: the impact is full administrative control of the realm
(clients, users, role mappings), i.e. total confidentiality/integrity loss for
that realm.

## Reproduction

```sh
cd poc/vulnz-5707
docker compose build          # fixed 26.8.3 distribution, pinned by SHA-256
./verify.sh                   # emits result.json, exits non-zero on FAIL
docker compose down -v
```

`verify.sh` starts `quay.io/keycloak/keycloak:26.8.2` by digest and a 26.8.3
distribution image on an internal-only network, runs `poc.py` against both and
compares normalized observations. The vulnerable image's `serverInfo` version
is asserted to be `26.8.2` and the fixed one `26.8.3`, so a re-tagged image
cannot satisfy the test.

## Fixed-version verification

`verify.sh` exercises 26.8.3 only, because it is the only release in the batch
with a published artifact. 26.4.19 and 26.6.10 have no GitHub release asset
(`/releases/tags/26.4.19` and `/releases/tags/26.6.10` → 404) and no container
image (quay.io tags stop at 26.4.7 / 26.6.4), so they are checked in upstream
source. Full captures: [`expected/source-inspection.txt`](expected/source-inspection.txt).

| Tag | Commit | `GroupResource.addChild()` guard | Status here |
|---|---|---|---|
| 26.8.2 | `e514445f9dcd` | absent | exercised, vulnerable |
| 26.8.3 | `877a59c2b810` | `checkAdminGroupRoles` present | exercised, fixed |
| 26.6.10 | `aafe9ec0a208` | `checkAdminGroupRoles` present | source-verified fixed |
| 26.4.19 | `15e873c6a422` | absent | **not fixed** |

On 26.6.10 the guard is present in `GroupResource.addChild()` only: the
organization hunk of `f82c40cf9d04` is 26.8-only. On 26.6 that endpoint accepts
only groups of type `ORGANIZATION` (`Can only move organization groups`), so it
is not the generic "move any group you manage" path exercised here.

26.4.19 in detail (all from the tag's tree):

```text
$ grep -rn checkAdminGroupRoles --include=*.java .   # keycloak 26.4.19 source tree
(no matches)

GroupResource.addChild():
    auth.groups().requireManage(child);
    if (!Objects.equals(child.getParentId(), group.getId())) {
        realm.moveGroup(child, group);            # no admin-role check
    }

$ grep -n "CannotMoveGroupUnderAdminGroup" tests/.../RealmAdminAccessTest.java
(no matches)
```

`compare/26.4.18-redhat2...26.4.19` contains 25 commits and none of them is the
CVE fix; the 26.4 branch is also structurally older (its `GroupUtils` has no
administrative-role helper at all). No 26.4 artifact was run, so the package
makes no runtime claim about it beyond "the fix is absent".

## Result

| Observation | 26.8.2 (vulnerable) | 26.8.3 (fixed) |
|---|---|---|
| baseline `GET /clients` as delegated admin | 403 | 403 |
| control move under `ordinary-parent` | 204 | 204 |
| move under admin-role `destination` | **204** | **403** |
| group reparented to `destination` | true | false |
| `GET /clients` after re-login | **200** | **403** |
| delegated admin holds realm-admin | **true** | false |

Raw run: [`expected/result.json`](expected/result.json),
[`expected/probe.log`](expected/probe.log).

## Caveats

- The attacker must already be a delegated realm administrator able to manage
  the group they move (here `manage-users`, which authorizes group management
  in this realm), and must be a member of it or otherwise inherit its roles.
  This is a privilege *escalation* from a limited admin to realm-admin, not an
  unauthenticated bypass.
- The destination must carry administrative roles on itself or an ancestor.
  Realms that never delegate group management to non-realm-admin accounts are
  not exposed.
- The token is re-issued after the move because role mappings are embedded in
  the access token; an existing token keeps its old roles until refresh.
- Keycloak is started with `start-dev` on an isolated network. No host ports,
  no host mounts, no privileged containers, no secrets beyond the throwaway
  bootstrap admin of the container.
