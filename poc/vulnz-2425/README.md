# vulnz-2425 — CAPEv2 third-party download filename traversal to RCE

* **CVE**: CVE-2026-132226 (CERT-PL, CWE-22 / CAPEC-126, CVSS 4.0 9.2)
* **Product**: CAPEv2 (`kevoreilly/CAPEv2`), web submission service
* **Vulnerable**: `5eead011d13d74cf0e8699967d36bf91e1a86db4` (2026-10-23),
  also `899e96c79569b26940031a7cd22ee81161c35f4e` (2024-05-06) named by the CNA
* **Fixed**: `3f6a2abff0eb7420f0bf78386208fe270fc16945` (2026-11-02),
  "sanitize user-supplied filename and family values (#3342)"
* **Bug class**: path traversal (arbitrary file write) leading to code execution
* **PoC type**: offline Python harness over commit-pinned upstream code

## What happens

`POST /submit/` accepts `hashes=<sha256>` (category `downloading_service`) plus
an `options` field. The view extracts `filename=` verbatim:

```python
opt_filename = get_user_filename(options, custom)          # views.py:333
details = download_from_3rdparty(samples, opt_filename, details)  # views.py:693
```

`download_from_3rdparty()` then joins it without any sanitisation:

```python
filename = f"{base_dir}/{opt_filename}"   # web_utils.py:690
details["path"] = filename                # web_utils.py:695
```

and `download_file()` writes the retrieved sample bytes to exactly that path
(`web_utils.py:935-937`). A `filename` such as
`../../../modules/processing/cape_traversal_pwn.py` therefore writes the
attacker-supplied sample outside `<tmppath>/cape-external` and into CAPE's
processing-module directory. On the next service start
(`lib/cuckoo/core/startup.py:498` → `import_package(modules.processing)`,
`lib/cuckoo/core/plugins.py`) the planted module is imported and its top-level
code runs as the `cape` user.

Default deployments have `web_auth.enabled = false`
(`conf/default/web.conf.default`), so `/submit/` is reachable unauthenticated.
With authentication enabled, any low-privileged user with submission rights
can send the same request. A local sample hash (visible in public reports) is
enough: `db.sample_path_by_hash()` serves the bytes from `storage/binaries`,
no VirusTotal/Bazaar key required.

## Run

```sh
./verify.sh          # python3, stdlib only, no network
```

or, isolated:

```sh
docker compose up --build
```

Exit code is 0 only when the vulnerable build performs the escape + code
execution and the fixed build blocks it. `result.json` is written next to
`verify.sh`; raw observations are in `expected/`.

### Expected observations

| | 5eead011d (vulnerable) | 3f6a2abff (fixed) |
|---|---|---|
| derived `filename` | `../../../modules/processing/cape_traversal_pwn.py` | same request value |
| write target | `$WORK/cuckoo/tmp/cape-external/third_party*/../../../modules/processing/cape_traversal_pwn.py` | `$WORK/cuckoo/tmp/cape-external/third_party*/cape_traversal_pwn.py` |
| outside `cape-external` | **yes** | no |
| module planted under `modules/processing/` | **yes** | no |
| module executed by CAPE loader | **yes** (`CAPE-2425-RCE-EXECUTED`) | no |

## How the harness works

`harness.py` does not re-implement the bug. It parses the vendored upstream
files with `ast` and executes only the named functions:

* `download_from_3rdparty`, `get_hash_list`, `get_file_content` and
  `download_file`'s destination-write lines from `web_utils_*.py`
* `get_user_filename`, `sanitize_filename`, `truncate_filename` from `utils.py`
* `path_*` helpers from `path_utils.py`
* `import_plugin`, `import_package` from `plugins.py` (CAPE's startup loader)

Stubbed: `db.sample_path_by_hash()` (returns one staged sample path, modelling a
local cache hit), `downloader_services.download()` (unused on a cache hit),
`cfg.cuckoo.tmppath`, and `load_plugins()` (the payload defines no plugin
class, so registration is a no-op). Everything on the vulnerable path — the
tainted value, the join, the write, the import — is upstream code.

The payload is a benign Python module that writes the literal
`CAPE-2425-RCE-EXECUTED` marker. Nothing outside the harness temp directory is
touched; the temp tree is deleted on exit.

## Files

```text
harness.py                 trigger + vulnerable/fixed driver (real upstream functions)
verify.sh                  deterministic run -> result.json, nonzero on failure
vendor/                    unmodified upstream files at the pinned commits
fix-web_utils.patch        upstream fix hunk (3f6a2abff, lib/cuckoo/common/web_utils.py)
expected/vulnerable.log    captured vulnerable observation
expected/fixed.log         captured fixed observation
result.json                machine-readable verdict
```

## Safety

`network: none`, no privileged mode, no host mounts, no secrets. The Docker
service uses `network_mode: "none"`. The harness writes only inside a fresh
`tempfile.mkdtemp()` tree and removes it in `finally`.

## Limitations

* No public exploit was available; this is a from-source reproduction of the
  CNA description, not an adaptation of third-party code.
* The RCE stage replays CAPE's real `import_package()`/`import_plugin()` with a
  class-less payload; it models the restart-triggered import, not a live
  multi-service CAPE install (which needs MongoDB, KVM and a full install).
* Exploitation in a real deployment needs one of: a locally cached sample hash
  (default, single-tenant), or a configured VT/Bazaar downloader for the hash.
  Writing into CAPE's source tree also requires the web process to run with
  write permission there (the `cape` user owns the install in the reference
  setup).
* The CNA says maintainers did not confirm a fixed range; the sanitisation
  commit `3f6a2abff` was found in upstream history and is used here as the fix.
  That commit also hardens `yara_uploader()` family/destination handling, a
  separate path issue not exercised by this PoC.
