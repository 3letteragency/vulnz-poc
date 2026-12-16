# Vendored upstream sources

These are unmodified upstream files from
[kevoreilly/CAPEv2](https://github.com/kevoreilly/CAPEv2), copied with
`git show <commit>:<path>`. They exist so `verify.sh` is offline and
deterministic; `harness.py` compiles only the named functions out of them with
`ast`, so the code under test is the real upstream code.

| File | Upstream path | Commit |
|---|---|---|
| `web_utils_5eead011d.py` | `lib/cuckoo/common/web_utils.py` | `5eead011d13d74cf0e8699967d36bf91e1a86db4` (vulnerable, 2026-10-23) |
| `web_utils_3f6a2abff.py` | `lib/cuckoo/common/web_utils.py` | `3f6a2abff0eb7420f0bf78386208fe270fc16945` (fixed, 2026-11-02) |
| `utils_5eead011d.py` | `lib/cuckoo/common/utils.py` | `5eead011d13d74cf0e8699967d36bf91e1a86db4` |
| `path_utils_5eead011d.py` | `lib/cuckoo/common/path_utils.py` | `5eead011d13d74cf0e8699967d36bf91e1a86db4` |
| `plugins_5eead011d.py` | `lib/cuckoo/core/plugins.py` | `5eead011d13d74cf0e8699967d36bf91e1a86db4` |

SHA-256:

```
71382988ff808160c0bcc8126a04da10b52048898bfd912657d946c96a7673a7  path_utils_5eead011d.py
a829da603d389bb6061f6d0f4bea6b2302dcf914e6283b291767baff2c96ee66  plugins_5eead011d.py
f6167ff3229ddaba44417c98d42e4741bdb813893e7ab9ea552f66aa1f7eb71a  utils_5eead011d.py
178b932aebded06a807deb2e1f936f40efa368ebd7a927ed1b6a707b13957f23  web_utils_3f6a2abff.py
84e9a2f0f5cfdf190f21cef587e7802a25aca9f10374a34610bb8657dedae5c8  web_utils_5eead011d.py
```

CAPEv2 is distributed under GPLv3; these files are included unmodified for
reproduction and retain their original copyright headers.
