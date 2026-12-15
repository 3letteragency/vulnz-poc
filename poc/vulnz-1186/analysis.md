# Analysis — Weaviate MCP hybrid cross-reference authorization bypass

## Summary

Diff-analyst verdict: `SECURITY_CONFIRMED`, `vuln_class=auth_bypass`,
`confidence=HIGH` (`agent:diff-analyst`). The verdict was checked against the
source and reproduced below.

Weaviate's MCP search tool `weaviate-query-hybrid` parses a `filters` object into
a `filters.LocalFilter` whose `Clause.On` chain carries every class crossed by a
reference path. Before the fix, the handler checked `read_data` only on the
root collection (`args.CollectionName`) and then passed the filter to the
traverser. The referenced classes on the path were never authorized.

A principal with `read_mcp` and `read_data` on `MCPFilterMovie` but no
`read_data` on `MCPFilterAuthor` can therefore submit a filter such as
`hasAuthor -> MCPFilterAuthor.name == "Frank Herbert"`. The traverser resolves
the reference and evaluates the predicate against the Author objects, returning
the Movies that match. Because the attacker controls the compared value and
operator, the unreadable Author collection becomes a boolean/range oracle: it
leaks property values and relationships that a direct read is not allowed to
disclose.

## Vulnerable code (v1.41.1)

`adapters/handlers/mcp/search/hybrid.go`:

```go
if err := s.AuthorizeCollectionData(ctx, principal, authorization.READ,
    args.CollectionName, args.TenantName); err != nil {
    return nil, err
}

// ... parse filters ...

localFilter, err = filterext.Parse(&whereFilter, args.CollectionName, s.qualifier, principal)
// no authorization of localFilter's referenced classes

res, err := s.traverser.GetClass(ctx, principal, dto.GetParams{
    ClassName: args.CollectionName,
    Filters:   localFilter,
    // ...
})
```

`filterext.Parse` → `filters.ParsePath` turns
`["hasAuthor", "MCPFilterAuthor", "name"]` into:

```text
Path{Class: "MCPFilterMovie", Property: "hasAuthor",
     Child: Path{Class: "MCPFilterAuthor", Property: "name"}}
```

so the class names were present in the parsed filter; the handler simply did
not walk them.

The GraphQL resolver path already handles this: `authorizePath` in
`adapters/handlers/graphql/local/common_filters/authz.go` checks
`CollectionsData` for each class in a reference path. The gRPC path derives and
authorizes linked classes as well. MCP's hybrid parser was the missing caller.

## Fix (v1.41.2)

Commit `4d9dec4af5e674f6bc73bf304f35954f6d3173c4` adds a recursive walk over
the parsed clause and its operands:

```go
checked := map[string]struct{}{}
if args.TenantName == "" || schema.MultiTenancyEnabled(s.schemaReader.ReadOnlyClass(args.CollectionName)) {
    checked[args.CollectionName] = struct{}{}
}
if err := s.authorizeFilterClasses(ctx, principal, localFilter.Root, args.TenantName, checked); err != nil {
    return nil, err
}

func (s *WeaviateSearcher) authorizeFilterClasses(..., clause *filters.Clause,
    tenant string, checked map[string]struct{}) error {
    for path := clause.On; path != nil; path = path.Child {
        class := path.Class.String()
        if _, ok := checked[class]; ok { continue }
        if err := s.AuthorizeCollectionData(ctx, principal, authorization.READ, class, tenant); err != nil {
            return err
        }
        if tenant != "" && !schema.MultiTenancyEnabled(s.schemaReader.ReadOnlyClass(class)) {
            if err := s.AuthorizeCollectionData(ctx, principal, authorization.READ, class, ""); err != nil {
                return err
            }
        }
        checked[class] = struct{}{}
    }
    for i := range clause.Operands {
        if err := s.authorizeFilterClasses(ctx, principal, &clause.Operands[i], tenant, checked); err != nil {
            return err
        }
    }
    return nil
}
```

Follow-ups in the same release handle two edge cases:

- `10178c3de34b18d383df959aee3c4561fa1a6afd` — for a tenant-scoped filter that
  crosses a **non**-multi-tenant class, storage ignores the tenant and searches
  the whole collection, so the fix checks both the tenant-scoped resource and
  the whole-collection resource.
- `b4006db2331d9cd963cadfe058e718a2c2937249` — deduplicate checks per call and
  add the acceptance test.

The shipped `fix-mcp-hybrid-authz.patch` is the upstream
`v1.41.1..v1.41.2` diff of `hybrid.go` (all three commits).

## Trigger

1. MCP must be enabled (`MCP_SERVER_ENABLED=true`; default is `false`).
2. An authorizer that enforces per-collection data permissions must be active
   (RBAC, or any equivalent authorizer). With the dummy authorizer there is
   nothing to bypass.
3. The principal needs `read_mcp` and `read_data` on the root collection.
4. The root collection must have a reference property to a class the principal
   cannot read, and the referenced class must contain data.

The PoC uses API-key authentication with RBAC, a single-node Weaviate, and two
classes. `alpha=0` keeps the hybrid request on the keyword leg, so no vectors
or vectorizer are needed.

## Observed delta

| Request (viewer) | 1.41.1 | 1.41.2 |
|---|---|---|
| Hybrid on Movie, no filter | `Dune` | `Dune` |
| Hybrid on Movie, filter `title == "Dune"` | `Dune` | `Dune` |
| Hybrid on Author directly | forbidden | forbidden |
| Cross-ref filter `Author.name == "Frank Herbert"` | **`Dune`** | forbidden `read_data MCPFilterAuthor` |
| Cross-ref filter `Author.name == "Alice Smith"` | **no rows** | forbidden |

The vulnerable pair of results is the important one: the same denied principal
gets a different answer depending on a property value in a collection it cannot
read. This is a one-bit (or ordered, for range operators) oracle, not a full
object dump.

## Impact

- **Authorization bypass / information disclosure.** Data in a referenced
  collection is exposed through predicates, without `read_data` on that
  collection. Equality, `NotEqual`, `LessThan`/`GreaterThan`, `Like`, and
  `len()` filters can be composed to infer values, existence, and counts.
- **Scope:** the attacker can only ask questions about the referenced objects
  through objects they may read; they do not receive the referenced objects'
  properties (MCP hybrid returns the root collection's properties). Sensitivity
  depends on the schema: PII, ownership links, moderation flags, pricing, or
  hidden relationships can be inferred.
- **Prerequisites make it a real but non-default issue:** MCP enabled,
  RBAC/authorizer enabled, an authenticated low-privilege principal, and a
  cross-reference in a readable collection. The signal rates it HIGH; no CVSS
  or CVE was published.
- **Not RCE.** No code execution or memory corruption is involved.

## Public / disclosure check

Checked on 2026-12-15:

- GitHub security advisories for `weaviate/weaviate`: only the old
  `GHSA-8697-479h-5mfp` / CVE-2023-38976 (unrelated).
- The `v1.41.2` release notes list
  `mcp: require read_data on every collection a hybrid filter path reads`
  (PR #14154) under Fixes, with no CVE/GHSA and no security advisory.
- No public exploit or PoC was found for this issue.

So this is a silently fixed (unassigned) authorization bug. It is *not*
treated as undisclosed: the release notes describe the fix, but they do not
label it as a security issue and no advisory exists.

## Limitations

- Only the 1.41 branch was exercised (`1.41.1` → `1.41.2`). The diff shows the
  same fix cherry-picked to `1.40.10` → `1.40.11`; the 1.40 pair was not run.
- The multi-tenant variants (including the non-multi-tenant referenced class
  case fixed by `10178c3`) are not exercised by this PoC; the non-tenant path
  is sufficient to prove the authorization delta.
- The PoC proves an authorization/oracle bypass, not a full data dump. It does
  not attempt to reconstruct arbitrary values, which would be noisy and
  schema-dependent.
- The images are pinned by digest (`weaviate:1.41.1@sha256:a62665bb…`,
  `weaviate:1.41.2@sha256:36badcd1…`, `python:3.12.11-alpine3.22@sha256:efcdfa6a…`)
  and their source commits are recorded; `verify.sh` also asserts the served
  `/v1/meta` version is `1.41.1` / `1.41.2`.

## References

- Upstream license: BSD-3-Clause (`weaviate/weaviate`)
- Fix: https://github.com/weaviate/weaviate/commit/4d9dec4af5e674f6bc73bf304f35954f6d3173c4
- PR: https://github.com/weaviate/weaviate/pull/14154
- Compare: https://github.com/weaviate/weaviate/compare/v1.41.1...v1.41.2
- Release: https://github.com/weaviate/weaviate/releases/tag/v1.41.2
- Feed: https://vulnz.watch/v/1186
