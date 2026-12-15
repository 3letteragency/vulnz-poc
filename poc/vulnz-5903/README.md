# Argo CD repo-server RCE via an implicit bare Git repository

**vulnz-5903** · signal `multibranch:argoproj/argo-cd:2026-12-15`
**GHSA-32j2-vqvw-hj3m** · no CVE (stealth) · bug class: RCE

| | version |
|---|---|
| vulnerable | Argo CD **3.6.6**, **3.5.12**, **3.4.18** |
| fixed | Argo CD **3.6.7**, **3.5.13**, **3.4.19** |
| fix | `e1c955210823611342300227049e9c950ca2039a` — *fix(git): refuse implicit bare repositories* |

A repository synced by Argo CD can make the repo-server execute an arbitrary
command. The attack plants a bare-repository layout (`HEAD`, `objects/`,
`refs/`, `config`) in the repository's **working tree**. When Argo CD's
kustomize path rewrites `kustomization.yaml` — which is a symlink to
`.git/HEAD` — the real `.git` directory is broken. The next `git fetch` then
falls back to the working tree, treats it as an implicit bare repository, and
honours the committed `config`, whose `remote.origin.uploadpack` is executed
by git before the real transport.

The fix sets `safe.bareRepository=explicit` in Argo CD's built-in git config
(and in the image's system git config), so git refuses an implicit bare
repository and the committed `config` is never read.

## Run

```sh
./verify.sh            # human-readable log; writes result.json
./verify.sh --json     # quiet; writes result.json
```

Requires `git` (>= 2.38, for `safe.bareRepository`) and `python3`. The harness
probes both and fails closed if the git build cannot enforce the fix.

Expected (abridged; the shipped `result.json` / `expected/` are authoritative):

```
vulnerable 3.6.6: sentinel_created=true  outcome=attacker_command_ran
fixed      3.6.7: sentinel_created=false outcome=refused_implicit_bare_repository
fixed git stderr: fatal: cannot use bare repository '<case>/clone'
                  (safe.bareRepository is 'explicit')
benign sync: rc=0 in both versions
[+] result.json written (pass=True)
```

`result.json` is machine-checked by `verify.sh` itself: it re-derives every
assertion from the observations and recomputes `evidence_digest` over the
path-free, timestamp-free observation set.

## Reproducible container

```sh
docker build -t vulnz-5903 .
docker run --rm vulnz-5903          # runs ./verify.sh with Alpine's git
```

No ports, volumes, privileged mode, host network or secrets; the harness only
uses `file://` repositories in a private temporary directory.

## What the harness does (`poc.py`)

1. Builds an attacker repository. For the malicious case its work tree also
   contains a bare layout and a committed `config`:
   `[remote "origin"] url = . ; uploadpack = "printf pwned... > <sentinel>; git-upload-pack"`.
   `kustomization.yaml` is a symlink to `.git/HEAD`.
2. Clones it exactly as the repo-server does (`git clone file://...`).
3. Simulates `util/kustomize/kustomize.go`'s write of `kustomization.yaml`.
   The write follows the symlink and overwrites `.git/HEAD` with YAML, so the
   clone's `.git` is no longer a valid git directory.
4. Runs the next `git fetch` with the environment Argo CD's
   `BuiltinGitConfigEnv` produces from `builtinGitConfig`:
   * 3.6.6 — `maintenance.autoDetach=false`, `gc.autoDetach=false`
   * 3.6.7 — the same plus `safe.bareRepository=explicit`
5. Records whether the sentinel was created, the fetch result, and a benign
   control (ordinary repo, ordinary `kustomization.yaml`) that must keep
   working in both versions.

The only difference between the two runs is the fix's config key, which is the
entire upstream delta for this vulnerability.

## Files

| file | purpose |
|---|---|
| `poc.py` | deterministic trigger/harness (vulnerable + fixed + benign control) |
| `verify.sh` | runs the harness, re-checks observations, writes `result.json` |
| `result.json` | machine observations (emitted by `verify.sh`) |
| `expected/` | captured vulnerable, fixed and benign logs |
| `fix-git-bare-repository.patch` | upstream fix commit `e1c9552` |
| `poc.json` | vulnz.watch manifest (schema 1.1) |
| `x_post.txt` | short public summary |
| `Dockerfile`, `docker-compose.yml` | pinned reproduction environment |
| `job.json` | resumable job state/checkpoints |

## Scope and fidelity

This package proves the **git implicit-bare-repository RCE**
(GHSA-32j2-vqvw-hj3m). The same multi-branch batch also carries three other
fixes (kustomize helm post-renderer argument injection, extension header
forwarding, badge SVG escaping); they are out of scope here and are not
asserted. See `analysis.md` for the exact source references and caveats.
