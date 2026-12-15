# vulnz-350 — analysis

Signal: `multibranch:clickhouse/clickhouse:2026-12-13` (4 branches, 8 file diffs).
Diff-analyst verdict: `SECURITY_CONFIRMED`, `vuln_class=auth_bypass`, HIGH.
The verdict lists `setEngine` / `InterpreterCreateQuery` among the patched
symbols and the summary names `checkAccessToCopyMaskedDefinition`. Verified
against the source and against the shipped binaries.

## Chosen bug

Row-policy bypass through `CREATE TABLE dst AS src` copying a masked table
definition (upstream PR #140617, backport commits `ef71915ef3ac` on 26.11 /
`4a4c866e7eea` on 26.8, merged in `e94e5681115a`).

`src` is a table whose engine carries secrets in its definition, e.g.
`URL('http://poc_user:poc_password@host/data.csv', 'CSV')`. `SHOW CREATE TABLE`
masks those secrets, so since #118866 a copy of the definition requires
`SELECT` on the source. A grant check cannot see row policies, and row policies
are keyed by table name: the copy has a new name, so the policy on `src` does
not apply to it. A user who may only read the rows the policy allows reads all
of them through the copy, using the credentials that were copied along with the
engine.

### Fix

`src/Interpreters/InterpreterCreateQuery.cpp`:

- new `InterpreterCreateQuery::checkAccessToCopyMaskedDefinition()` requires
  `SELECT` on the source and then refuses when
  `getRowPolicyFilter(db, table, RowPolicyFilterType::SELECT_FILTER)` exists and
  is not `isAlwaysTrue()`;
- for read-through storages (an `Alias` target chain, `TimeSeries` inner
  tables) the same check runs on the resolved storage id, by name, so no table
  function proxy is executed;
- `setEngine()` calls it wherever a masked part is inherited
  (`check_access_to_inherited_definition`), instead of the plain
  `checkAccess(AccessType::SELECT, ...)`.

The same helper is also used by the sibling copy paths (copied columns/keys/
indices, `TimeSeries` inner definitions) and by `CLONE AS`, which is why the
upstream regression test has 8 refused cases and 4 allowed ones.

## Why the delta is real

Vulnerable 26.11.18.10, as `poc_user` with a `SELECT ... USING id = 1` row
policy:

```text
host:  SELECT * FROM poc.url_src        -> 1 alpha                 (the policy works)
host:  CREATE TABLE poc.copy_url AS poc.url_src -> 200, created
host:  SELECT * FROM poc.copy_url       -> 1 alpha, 2 TOPSECRET    (policy bypassed)
```

Fixed 26.11.19.9, identical setup:

```text
host:  SELECT * FROM poc.url_src        -> 1 alpha
host:  CREATE TABLE poc.copy_url AS poc.url_src
       -> Code: 497. DB::Exception: Cannot copy the credentials in the
          definition of poc.url_src because a row policy applies to it.
          The new table would read the rows that the policy hides.
          (ACCESS_DENIED)
host:  SELECT * FROM poc.copy_url       -> UNKNOWN_TABLE
```

The local data endpoint requires HTTP basic auth, so the successful read of the
copy proves the copy kept the credentials, not just the column list. The control
step (drop the policy, copy again) succeeds on both builds, which rules out a
blanket refusal.

`verify.sh` reproduces exactly this with the official binaries; the observation
digest (`sha256:e615e169…`) is stable across host and container runs.

## Reachability and prerequisites

- Authenticated user with `SELECT`, `SHOW COLUMNS` and `CREATE TABLE` on the
  source database and the grants of the source's engine (`URL`,
  `TABLE ENGINE ON URL` here). No admin rights.
- A restrictive row policy must apply to that user on the source (the normal
  multi-tenant / restricted-analyst setup).
- The source definition must have masked parts (`hasSecretParts()`): credentials
  in `URL`, `S3`, `MySQL`, `PostgreSQL`, `Redis`, `Kafka` engines, dictionaries,
  or a `TimeSeries` inner engine.

The same pattern applies to `CLONE AS` and to the copy paths for columns, keys,
indices and `TimeSeries` inner definitions, per the upstream PR description.

## Impact

Authorisation bypass: rows a row policy hides become readable, and the
credential-bearing engine definition is materialised in a table the user owns.
In practice that breaks tenant isolation enforced only by row policies, and the
copied credentials can be reused against the external system the source points
at. It is not memory corruption: no crash, no RCE.

## Scope caveat (important)

The signal advertises four fixed tags. The helper is present only in
`26.8.64.6-lts` and `26.11.19.9-stable`:

```text
$ for t in v26.8.64.6-lts v26.9.55.4-stable v26.10.30.10-stable v26.11.19.9-stable; do
    curl -s https://raw.githubusercontent.com/ClickHouse/ClickHouse/$t/src/Interpreters/InterpreterCreateQuery.cpp \
      | grep -c checkAccessToCopyMaskedDefinition; done
2   # 26.8.64.6
0   # 26.9.55.4
0   # 26.10.30.10
2   # 26.11.19.9
```

`26.9.55.4-stable` was also run through `poc.py` directly and still leaks the
hidden row (`vuln_copy_rows=1:alpha,2:TOPSECRET`), i.e. the 26.9 and 26.10
releases in this batch do **not** contain the fix. The verified pair shipped in
this package is 26.11.18.10 → 26.11.19.9.

## Method

- No source build: ClickHouse takes hours and >20 GB to compile, and the two
  release binaries are the artefact that operators actually run. Both tarballs
  are pinned by tag *and* sha256 (GitHub release asset digest), and the fixed
  binary's refusal is the upstream behaviour, not a patched imitation.
- One server per build, sequentially, with a minimal config
  (`listen_host=127.0.0.1`, embedded `users.xml`, local access storage), run as
  an unprivileged user inside the container.
- `verify.sh` runs the container with `--network=none`; the harness only uses
  loopback.
- `fix-create-as-masked-definition.patch` is the upstream backport commit; it
  applies cleanly (`git apply --check`) to the four 26.11.18.10 source files it
  touches (verified out of band).

## Public alternatives

- Upstream regression test
  `tests/queries/0_stateless/06155_create_as_masked_definition_row_policy.sh`
  (ClickHouse, Apache-2.0), part of the fix commit: the same scenario with more
  cases (`URL`, table function, materialized view, `TimeSeries`, `Alias`). It
  requires the full `clickhouse-test` harness and a TimeSeries-enabled server;
  this package uses a reduced, self-contained variant of its first cases.
- No public exploit or advisory for this bug was found.
