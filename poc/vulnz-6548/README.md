# python3-saml metadata signature wrapping (`validate_metadata_sign`)

**vulnz-6548** · signal [`/v/6548`](https://vulnz.watch/v/6548)
**CVE-2026-152871** · CVSS 9.1 (CNA: VulnCheck, CWE-347) · bug class: auth bypass
via XML signature wrapping

| | version |
|---|---|
| vulnerable | python3-saml **1.16.0** (latest PyPI release; tag `v1.16.0`) |
| fixed | python3-saml **1.16.0 + `fix-metadata-signature-wrapping.patch`** |

`OneLogin_Saml2_Utils.validate_metadata_sign()` searches for a `ds:Signature`
under the metadata root and lets libxmlsec1 verify it.  It never checks that the
signature's `ds:Reference URI` points at the element that carries the signature,
so an attacker can paste a genuinely signed descriptor **inside** a forged root
`EntityDescriptor`: the signature still verifies (it covers the nested copy)
while the forged root — attacker `entityID`, SSO endpoint and signing
certificate — is what the consumer parses and trusts.  The SP then accepts SAML
Responses signed with the attacker key, i.e. login as any user.

There is **no upstream fix** at the time of writing: PyPI's latest release is
1.16.0, the upstream master branch still contains the same code path, and there
is no fix commit, advisory branch or changelog entry.  The patched tree in this
package is 1.16.0 plus the reference remediation in
`fix-metadata-signature-wrapping.patch` (see `analysis.md`).

## Run

```sh
./verify.sh            # human-readable log; writes result.json
./verify.sh --json     # same, then prints result.json
```

Requires Docker and Python 3.  The verifier builds the pinned image, runs it
with `--network=none`, and exercises both trees in the same container:

```
/opt/vuln/src    v1.16.0                  (vulnerable)
/opt/fixed/src   v1.16.0 + reference fix  (fixed)
```

The harness never opens a socket; it builds metadata, signs with static test
keys, and parses the result in process.

Expected (abridged; `result.json` and `expected/` are authoritative):

```
vulnerable 1.16.0
  genuine signed metadata          validate_metadata_sign -> True
  aggregate EntitiesDescriptor     validate_metadata_sign -> True   (regression)
  tampered / unsigned metadata     validate_metadata_sign -> False  (control)
  wrapped metadata                 validate_metadata_sign -> True   <-- bypass
  imported IdP                     sso=https://idp.attacker.example/sso, cert=attacker
  forged Response (attacker key)  authenticated=True nameid=admin@victim.example Role=admin
  forged Response vs trusted cert  authenticated=False

fixed 1.16.0 + reference fix
  genuine / aggregate metadata     validate_metadata_sign -> True   (no regression)
  wrapped metadata                 validate_metadata_sign -> False
                                   "Found a Reference whose URI does not point to
                                    an element that contains the signature"
  imported IdP                     keeps https://idp.trusted.example/sso + trusted cert
  forged Response                  authenticated=False
```

## Files

```text
Dockerfile                            pinned Python 3.12, vendored trees, patch applied at build
requirements.lock                     hash-pinned lxml / xmlsec / isodate
src-vuln/onelogin/                    python3-saml v1.16.0 source (unmodified)
fix-metadata-signature-wrapping.patch reference fix applied to /opt/fixed/src
harness.py                            builds genuine + wrapped metadata, runs the real SSO flow
poc.py                                driver: runs harness.py against both trees
verify.sh                             independent assertions -> result.json
fixtures/                             static test keys/certs (trusted IdP, attacker, SP)
expected/                             captured observations + pinned evidence digest
```

## Safety

`verify.sh` runs the image with `--network=none`, `--cap-drop=ALL`,
`--no-new-privileges` and no host mounts.  All keys and certificates in
`fixtures/` are throwaway test material generated for this PoC; nothing is
fetched at runtime and no real IdP/SP is contacted.  The "trusted" and
"attacker" roles exist only to model an SP that enrolls IdP metadata.
