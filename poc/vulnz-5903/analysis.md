# Analysis — Argo CD implicit bare repository RCE

## Identity

- Feed entry: [vulnz.watch/v/5903](https://vulnz.watch/v/5903) (`MULTI_BRANCH`,
  `argoproj/argo-cd`, 2026-12-15)
- Advisory: **GHSA-32j2-vqvw-hj3m**
- Fix commit: `e1c955210823611342300227049e9c950ca2039a`
  *fix(git): refuse implicit bare repositories*
- Cherry-picked to `release-3.6` (v3.6.7), `release-3.5` (v3.5.13) and
  `release-3.4` (v3.4.19); all three branches carry the identical delta.
- No CVE: the fixes were released as stealth security releases.

## Root cause

`util/git/client.go` builds a map of configuration that must override
user-supplied git config and exports it to every git child process through
`GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_n`/`GIT_CONFIG_VALUE_n`
(`BuiltinGitConfigEnv`, `util/git/client.go:79-81, 264-268`).

Before the fix the map contains only:

```go
var builtinGitConfig = map[string]string{
	"maintenance.autoDetach": "false",
	"gc.autoDetach":          "false",
}
```

Git's default for `safe.bareRepository` is `all`: when a command cannot find a
valid git directory but the current directory looks like a bare repository
(`HEAD`, `objects/`, `refs/`), git uses that directory as the git directory
and reads its `config`.

Argo CD gives an attacker two primitives that combine into code execution:

1. **A committed bare layout and config.** The repository content is
   attacker-controlled. A synced repo can track files named `HEAD`,
   `objects/keep`, `refs/keep` and `config`. The committed `config` can set
   `remote.origin.url = .` and `remote.origin.uploadpack` to `"<command>;
   git-upload-pack"`. Git runs `uploadpack` through the shell when it fetches
   from that remote.
2. **Breaking the real `.git` directory.** `util/kustomize/kustomize.go`
   rewrites the kustomization file when the Application asks for patches
   (`os.ReadFile` → `yaml.Unmarshal` → `yaml.Marshal` → `os.WriteFile` at
   `util/kustomize/kustomize.go:290-333`). `os.WriteFile` follows symlinks. If
   the repository commits `kustomization.yaml` as a symlink to `.git/HEAD`,
   the write replaces `.git/HEAD` with a YAML mapping such as `patches: []`.
   The clone's real git directory is now invalid.

The next git command in that clone — for example the repo-server's
`git fetch` (`util/git/client.go:708`) — starts in the work tree, finds `.git`
invalid, discovers the work tree's bare layout, and uses the committed
`config`. Its `remote.origin.uploadpack` command runs before the real
`git-uploadpack`, i.e. **arbitrary command execution as the
`argocd-repo-server` process**.

The repository write above is the *hydrator/commit-server* and kustomize path;
the upstream regression tests exercise both the kustomize build path
(`util/git/client_test.go`) and `CommitHydratedManifests`
(`commitserver/commit/commit_test.go`) with this exact chain.

## Fix

```diff
 var builtinGitConfig = map[string]string{
 	"maintenance.autoDetach": "false",
 	"gc.autoDetach":          "false",
+	// Never treat a directory as a bare repository unless it is named with
+	// --git-dir or GIT_DIR, so a work tree whose .git is broken cannot be used
+	// as a bare repository with its committed config.
+	"safe.bareRepository": "explicit",
 }
```

The image also gets `git config --system safe.bareRepository explicit`
(`Dockerfile`), so git processes Argo CD does not spawn itself (kustomize
remote bases, Git LFS) get the same restriction. With `explicit`, git only
uses a bare repository when `--git-dir`/`GIT_DIR` names it. A work tree whose
`.git` is broken is no longer silently reinterpreted as a bare repository, so
the attacker's committed `config` is never loaded:

```
fatal: cannot use bare repository '<clone>' (safe.bareRepository is 'explicit')
```

Because the key is set in the command environment (`GIT_CONFIG_*`), it cannot
be overridden by the repository's own `config`.

## Verification matrix

The harness reproduces the mechanism with the two versions' real built-in
config:

| observation | 3.6.6 (vulnerable) | 3.6.7 (fixed) |
|---|---|---|
| built-in keys | `gc.autoDetach`, `maintenance.autoDetach` | + `safe.bareRepository=explicit` |
| `remote.origin.uploadpack` sentinel | **executed** | not executed |
| `git fetch` result | rc 128, `couldn't find remote ref HEAD` | rc 128, `cannot use bare repository ...` |
| benign repo, normal `kustomization.yaml` | rc 0 | rc 0 |

`result.json` holds the full observations and a stable `evidence_digest`
computed over the path-free and timestamp-free observation set.

## Reachability and preconditions

- The attacker must be able to get a repository synced by Argo CD (the normal
  threat model for a repo-server RCE: any repository credential the instance
  is allowed to read, or a repository whose PR/branch content is synced).
- The trigger needs a kustomization file to be rewritten (Application
  `spec.source.kustomize.patches` / hydrate path) or the hydrator/commit-server
  flow, both of which write `kustomization.yaml` in the checked-out tree.
- No UI/API authentication bypass is needed; the code runs in the repo-server,
  not in a build container. Impact is bounded by the repo-server's service
  account, its mounted repository credentials and its network position.

## Caveats

- The PoC exercises the git layer with Argo CD's exact `builtinGitConfig`
  values rather than building the full Argo CD binaries (a large Go build).
  The fix is config-only, so the vulnerable/fixed delta is precisely the
  presence of `safe.bareRepository=explicit`; both upstream regression tests
  reproduce the same chain through the real client.
- `safe.bareRepository` requires git >= 2.38. The harness probes that
  `explicit` is enforced **and** that the default still accepts an implicit
  bare repository, so an unexpected git build fails the run instead of
  producing a false PASS.
- The same release batch fixes three unrelated issues. They are not part of
  this PoC: kustomize helm wrapper post-renderer argument injection
  (GHSA-43vj-mr2c-f2gw), extension Argo CD header forwarding
  (GHSA-fjhc-m6c2-3224), and status-badge SVG escaping
  (GHSA-88wr-8qw5-5gwv). `isDestinationMatched` was also tightened on 3.4/3.5.
- No public exploit was used or needed. The trigger was derived from the
  upstream fix and its regression tests.

## References

- https://github.com/argoproj/argo-cd/commit/e1c955210823611342300227049e9c950ca2039a
- https://github.com/argoproj/argo-cd/releases/tag/v3.6.7
- https://github.com/argoproj/argo-cd/security/advisories/GHSA-32j2-vqvw-hj3m
- `git help config` — `safe.bareRepository`
