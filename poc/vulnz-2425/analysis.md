# Analysis — CVE-2026-132226 (CAPEv2 third-party download path traversal)

## 1. Signal

* vulnz.watch signal `2425`, `cve:CVE-2026-132226`, CRITICAL, CVSS 4.0 9.2
  (`AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:L/SI:L/SA:L`).
* CNA: CERT-PL. CWE-22 / CAPEC-126. Published 2026-12-11.
* Affected repo: <https://github.com/kevoreilly/CAPEv2>.
* CNA-tested vulnerable commits: `899e96c79569b26940031a7cd22ee81161c35f4e`
  (2024-05-06) and `5eead011d13d74cf0e8699967d36bf91e1a86db4` (2026-10-23).
* No public exploit. The CVE record reports no maintainer confirmation of a
  fixed range; a sanitisation commit was nevertheless located in upstream
  history: `3f6a2abff0eb7420f0bf78386208fe270fc16945` (2026-11-02,
  "sanitize user-supplied filename and family values (#3342)").

The CVE reference listed by the CNA
(`https://cert.pl/en/posts/2026/12/CVE-2026-132225`) points at a neighbouring
advisory ID; the CVE record itself is the authoritative description and is
what this PoC follows.

## 2. Root cause

`lib/cuckoo/common/web_utils.py:download_from_3rdparty()` builds the on-disk
destination from the caller-supplied `opt_filename` with no sanitisation:

```python
# 5eead011d lib/cuckoo/common/web_utils.py:686-695
for h in get_hash_list(samples):
    base_dir = tempfile.mkdtemp(prefix="third_party", dir=folder)
    if opt_filename:
        filename = f"{base_dir}/{opt_filename}"     # <- traversal
    else:
        filename = f"{base_dir}/{sanitize_filename(h)}"
    ...
    details["path"] = filename
```

`download_file()` then writes the retrieved sample to that path with no
containment check:

```python
# 5eead011d lib/cuckoo/common/web_utils.py:935-937
path = kwargs.get("path") ...
if not path_exists(path):
    _ = path_write_file(path, kwargs["content"])
```

The only sanitised branch is the hash-derived default name; the
user-supplied name is concatenated verbatim. `sanitize_filename()` exists in
the same module and is applied everywhere else, which is what makes this an
omission rather than a design choice.

## 3. Taint flow (web submission)

```text
POST /submit/  (multipart/form-data)
  options=filename=../../../modules/processing/cape_traversal_pwn.py
  hashes=<sha256 of a sample the instance can retrieve locally>

web/submission/views.py
  parse_request_arguments()        -> options (POST field)
  get_user_filename(options, "")   -> opt_filename, verbatim  (utils.py:758)
  task_category == "downloading_service"  (views.py:466-467)
  download_from_3rdparty(samples, opt_filename, details)      (views.py:693)

lib/cuckoo/common/web_utils.py
  filename = f"{base_dir}/{opt_filename}"   (line 690)
  content  = get_file_content(db.sample_path_by_hash(h))  -- local cache hit
  download_file(**details)
    path_write_file(details["path"], content)                (line 937)
```

`get_user_filename()` is a pure option parser: it searches the
`options`/`custom` blocks for `filename=`, `file_name=` or `name=` and returns
the remainder unchanged. Nothing between the request and `path_write_file()`
normalises `..` or absolute paths.

`details["content"]` can come from two places:

1. **Local cache** — `db.sample_path_by_hash(h)` returns
   `storage/binaries/<sha256>` for a sample the instance already has. In the
   default single-tenant deployment any hash visible in a public report works,
   and an attacker can first submit their own sample, then reference its
   hash. No downloader key is needed.
2. **External service** — VirusTotal / MalwareBazaar downloaders when
   configured (`downloader_services.download(h, apikey)`). This is the path the
   "third-party download services" wording refers to.

The write is not restricted to the temp tree: `base_dir` is only a prefix, and
`../../../` escapes `<tmppath>/cape-external/`.

## 4. Authentication

`web/web/settings.py` reads `WEB_AUTHENTICATION` from `web.conf`
(`web_auth.enabled`, default `false` in `conf/default/web.conf.default`). The
submission view is decorated with
`@conditional_login_required(login_required, settings.WEB_AUTHENTICATION)`, so
on a default install `/submit/` is reachable without credentials. When
authentication is enabled the CVE still applies to any account allowed to
submit (CVSS re-scored as `PR:L`, 7.7).

## 5. From arbitrary write to code execution

CAPE imports plugin modules at service start:

```python
# lib/cuckoo/core/startup.py:498
import_package(modules.processing)

# lib/cuckoo/core/plugins.py
def import_package(package):
    prefix = f"{package.__name__}."
    for _, name, ispkg in pkgutil.iter_modules(package.__path__, prefix):
        ...
        import_plugin(name)          # importlib.import_module(name)
```

A new file in `modules/processing/` that is not listed in `processing.conf`
passes the enable/disable filter (the filter only skips modules that are
present in the config and explicitly disabled) and is imported on the next
start of the web/processor service. Its top-level statements execute as the
`cape` user on the host, i.e. outside the analysis VM. Other import roots
(`modules/reporting`, `modules/signatures`, `modules/auxiliary`,
`modules/feeds`) are loaded the same way.

## 6. The fix (3f6a2abff)

```diff
-        base_dir = tempfile.mkdtemp(prefix="third_party", dir=folder)
-        if opt_filename:
-            filename = f"{base_dir}/{opt_filename}"
-        else:
-            filename = f"{base_dir}/{sanitize_filename(h)}"
+        safe_h = sanitize_filename(path_get_filename(h))
+        if not safe_h or safe_h in (".", ".."):
+            details["errors"].append({h: "Invalid hash"})
+            continue
+        if opt_filename:
+            safe_name = sanitize_filename(path_get_filename(opt_filename))
+            if not safe_name or safe_name in (".", ".."):
+                safe_name = safe_h
+        else:
+            safe_name = safe_h
+        base_dir = tempfile.mkdtemp(prefix="third_party", dir=folder)
+        filename = f"{base_dir}/{safe_name}"
+        if os.path.dirname(os.path.realpath(filename)) != os.path.realpath(base_dir):
+            ...
+            details["errors"].append({h: "Invalid filename"})
+            continue
```

Three independent barriers: Windows/POSIX basename extraction
(`path_get_filename`), character sanitisation (`sanitize_filename`), and a
`realpath` containment assertion on the final destination. The same commit
also hardens `yara_uploader()` (family name / destination path) — a separate
path traversal that this PoC does not exercise.

## 7. How the PoC proves the delta

`harness.py` compiles only the named functions out of unmodified upstream
files (see `vendor/README.md` for commit SHAs and hashes) and executes the
same call sequence with the same tainted value:

* vulnerable `5eead011d`: `filename` escapes `cape-external`, the payload is
  written to `modules/processing/cape_traversal_pwn.py`, and the extracted
  `import_package()` imports it — the marker file is created.
* fixed `3f6a2abff`: the same request value is reduced to
  `cape_traversal_pwn.py`, the write stays inside `cape-external`, nothing is
  planted, and the loader imports only pre-existing modules.

`verify.sh` records both observations in `result.json` with `pass: true` only
if every check matches, and returns nonzero otherwise. Observations contain
only normalised paths (`$WORK`, `third_party<RANDOM>`) plus an
`evidence_digest`, so repeated runs are byte-comparable.

## 8. Impact and caveats

* Impact: unauthenticated (default config) arbitrary file write in the CAPE
  host filesystem, escalated to code execution after a service restart. Total
  technical impact per CISA SSVC.
* In a hardened install the web user may not own `modules/`; the write still
  lands wherever that user can write (e.g. other import roots, cron-adjacent
  paths).
* A real end-to-end exploit needs a retrievable sample for the chosen hash
  (local cache, or VT/Bazaar configured) and a service restart; the harness
  models retrieval and the restart-time import, not a live CAPE stack.
* The CNA did not confirm the fixed version. `3f6a2abff` is the upstream
  sanitisation commit and is a sufficient fix for this bug; installs that
  cannot upgrade can also confine the web/processor `tmppath` or reject
  `filename=` options containing path separators.

## 9. Public alternatives

None found. The vulnz.watch entry has `poc_enriched: true` but the public PoC
section lists no repository, and the CVE record carries no exploit reference.
This package is an independent source reproduction.
