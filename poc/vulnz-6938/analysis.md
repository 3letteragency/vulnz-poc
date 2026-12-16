# Analysis — CVE-2026-152952 (mcp-atlassian 0.24.0)

## Signal

- Feed entry: <https://vulnz.watch/v/6938> (`cve:CVE-2026-152952`, CRITICAL).
- CNA text: *mcp-atlassian before 0.24.1 contains a path injection and SSRF
  vulnerability that allows tool callers to make authenticated requests by
  supplying an unvalidated `attachment_id` to `confluence_download_attachment`.*
- Affected range: `mcp-atlassian < 0.24.1`; fixed release `0.24.1`.
- CWE-74 (per CNA); the observable effect is authenticated path injection and
  cross-origin credential forwarding (SSRF).

The signal has no cross-branch diff (single package release), so this PoC
compares the two published releases directly.  `MULTI_BRANCH` verification is
not applicable.

## Root cause (0.24.0)

`src/mcp_atlassian/servers/confluence.py`, `download_attachment`:

```python
attachment_id: Annotated[str, Field(description=...)]   # no pattern
...
base_url = confluence_fetcher.config.url.rstrip("/")
url = f"{base_url}/rest/api/content/{attachment_id}"
resp_meta = confluence_fetcher.confluence._session.get(url)   # credentials attached
...
download_url = attachment_data.get("_links", {}).get("download")
download_url = confluence_fetcher._resolve_attachment_download_url(download_url, ...)
data_bytes = confluence_fetcher.fetch_attachment_content(download_url)
```

Two independent gaps:

1. **Path injection.** `attachment_id` is concatenated into the REST path with
   no character check.  `att123/../../user/current` becomes
   `/rest/api/content/att123/../../user/current`; the HTTP client normalises it
   to `/rest/api/user/current`, an authenticated endpoint the tool never
   intended to call.  Any same-origin REST path reachable with the server's
   credentials can be selected the same way.
2. **No origin check on the download URL.** `fetch_attachment_content()` calls
   `self.confluence._session.get(url, ...)` on whatever absolute URL
   `_links.download` contains.  The session carries the configured Basic
   auth/PAT, so an absolute link to another origin forwards those credentials
   there.

`AttachmentsMixin.download_attachment()` (the file-writing variant) has the
same cross-origin problem.

## Fix (0.24.1, commit d8afd59)

```python
ATTACHMENT_ID_PATTERN = r"^(att)?\d+$"

def validate_attachment_id(attachment_id: str) -> str:
    if not isinstance(attachment_id, str) or not _ATTACHMENT_ID_RE.fullmatch(attachment_id):
        raise ValueError("Invalid attachment ID ...")
    return attachment_id

def _ensure_same_origin(self, url: str) -> None:
    allowed = {_origin(self.config.url)}
    client_url = getattr(self.confluence, "url", None)
    if isinstance(client_url, str) and client_url:
        allowed.add(_origin(client_url))
    if _origin(url) not in allowed:
        raise ValueError(f"Refusing to fetch attachment from a different host: {url}")
```

- The tool validates the ID *before* building/issuing the metadata request and
  declares the same regex as the MCP `Field(pattern=...)`, so protocol-level
  callers are rejected too.
- Both `fetch_attachment_content()` and the file-writing
  `download_attachment()` call `_ensure_same_origin()` before the GET; the
  origin tuple is `(scheme, host, effective-port)`.
- `_origin` treats a missing port as 80/443, so a link that merely changes the
  port is still a different origin.

## Reachability / impact

- Any MCP client allowed to call the Confluence `download_attachment` read tool
  can choose the injected ID.  The same request carries the server's
  Confluence credentials.
- Case A shows an authenticated request to `/rest/api/user/current` (a
  who-am-I endpoint) instead of an attachment.  With a suitable path an
  attacker can probe other same-origin endpoints that trust the credential
  (the request method is GET only).
- Case B shows the session following a download link to a different origin and
  sending `Authorization: Basic ...` to it.  In a deployment this is the
  credential-forwarding/SSRF primitive; an attacker who can influence the
  metadata (compromised/malicious Confluence, an open redirect on the
  configured host, or a server that echoes caller-controlled download links)
  receives the server's Atlassian credentials.
- No code execution is demonstrated; this is an SSRF/credential-exposure bug,
  not RCE.

## Proof in this package

`harness.py` imports the real release selected by `PYTHONPATH`, builds a real
`ConfluenceFetcher` pointed at a loopback HTTP listener, and calls the real
`download_attachment` coroutine with a fake FastMCP context.  Both releases are
installed in one image from PyPI with wheel hashes pinned.

- **case_a** calls `download_attachment(attachment_id="att123/../../user/current")`.
  - 0.24.0: listener records `GET /rest/api/user/current` with the expected
    Basic credential; the tool then reports no download link.
  - 0.24.1: no HTTP request at all; the tool returns
    `Invalid attachment ID ...`.
- **case_b** uses a valid `att123`; the Confluence listener returns
  `_links.download = http://127.0.0.1:<second-port>/steal`.
  - 0.24.0: the second listener records `GET /steal` with the credential; the
    tool returns an `EmbeddedResource` containing the attacker payload.
  - 0.24.1: the second listener records nothing; the tool returns
    `Failed to download attachment att123`.

`verify.sh` normalises these observations (paths, credential presence, payload
hash), pins the digest in `expected/evidence_digest.txt` and
`poc.json.verification.evidence_digest`, and exits nonzero unless the
vulnerable/fixed delta and the regression control (a valid ID still reaches
Confluence in 0.24.1) both hold.

## Caveats

- The verifier runs with `--network=none`; the "different origin" is a second
  loopback port.  The fixed check compares the full origin, including port, so
  this exercises exactly the new guard.  A public-internet cross-host fetch is
  not performed.
- The Confluence metadata in case B is synthetic.  Case A is the part that
  matches the CNA wording directly (caller-supplied `attachment_id`); case B
  covers the credential-forwarding half fixed in the same commit.
- Only 0.24.0 is exercised as vulnerable.  The advisory range is `< 0.24.1`;
  earlier releases share the unvalidated interpolation.

## Provenance

- Source: <https://github.com/sooperset/mcp-atlassian>
- Tags: `v0.24.0` (`cf313e3c26f92016d60572ca525539683592f0ab`),
  `v0.24.1` (`73879ec28e8aebdb9b2d012c2b6eeaa7da63f63e`).
- Fix commit: `d8afd59fc3a51bd8ad0c925f6e7bf1cf1c3dbac7`.
- PyPI wheels:
  - 0.24.0 `sha256:b2d2bdd3410f713de7ec75a3c5125b3398ae513141508026648867d51b794cbb`
  - 0.24.1 `sha256:a9adacc871c1d9d64c51213c4bd3d0d6385c4a727c4761ec88f326c83c3b48ac`
