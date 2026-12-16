# Analysis — CVE-2026-152871: python3-saml metadata signature wrapping

## Root cause

`OneLogin_Saml2_Utils.validate_metadata_sign()` (python3-saml v1.16.0,
`src/onelogin/saml2/utils.py:889-908`) is the helper an SP uses to decide
whether imported/refreshed IdP metadata is authentic:

```python
elem = OneLogin_Saml2_XML.to_etree(xml)
xmlsec.tree.add_ids(elem, ["ID"])

signature_nodes = OneLogin_Saml2_XML.query(elem, '/md:EntitiesDescriptor/ds:Signature')
if len(signature_nodes) == 0:
    signature_nodes += OneLogin_Saml2_XML.query(elem, '/md:EntityDescriptor/ds:Signature')
    ...
if len(signature_nodes) > 0:
    for signature_node in signature_nodes:
        OneLogin_Saml2_Utils.validate_node_sign(signature_node, elem, cert, ...)
    return True
```

`validate_node_sign()` simply runs `dsig_ctx.verify(signature_node)`.  The only
binding libxmlsec1 enforces is Reference URI → element: whatever element the
URI names is hashed, and if the digest and signature match the call succeeds.
Nothing verifies that the referenced element is the one the caller is about to
consume, nor that it contains the signature.  The function returns `True` if
*any* signature in the document verifies against the pinned IdP certificate.

That is the signature-wrapping gap.  The version pinned here also predates the
"same-document reference" hardening (`b03b314`, unreleased), but that is not
what this CVE is about: the Reference in this attack is a perfectly legal
same-document `#id` reference.

## Attack construction

A trusted IdP publishes self-signed metadata (this is the document the SP has
enrolled/pinned, reduced to the relevant parts):

```xml
<md:EntityDescriptor entityID="https://idp.trusted.example/metadata" ID="trusted-idp-7f3a">
  <ds:Signature>                               <!-- signed with the trusted key -->
    <ds:Reference URI="#trusted-idp-7f3a"/>
  </ds:Signature>
  <md:IDPSSODescriptor> ... trusted SSO endpoint + trusted X509Certificate ... </md:IDPSSODescriptor>
</md:EntityDescriptor>
```

The attacker, who can supply or replace the metadata the SP imports (metadata
URL under their control, admin paste box, cache/MITM of a metadata refresh),
does not need the trusted key.  They keep the genuine signature and the genuine
descriptor but move both under a new root:

```xml
<md:EntityDescriptor ID="forged-root-91c2" entityID="https://idp.trusted.example/metadata">
  <ds:Signature>                                   <!-- copied from the genuine document -->
    <ds:Reference URI="#trusted-idp-7f3a"/>        <!-- digest of the nested copy: matches -->
  </ds:Signature>
  <md:IDPSSODescriptor>                            <!-- attacker SSO endpoint + attacker cert -->
    <md:SingleSignOnService Location="https://idp.attacker.example/sso"/>
    <md:KeyDescriptor><ds:X509Certificate>ATTACKER</ds:X509Certificate></md:KeyDescriptor>
  </md:IDPSSODescriptor>
  <md:EntityDescriptor ID="trusted-idp-7f3a">      <!-- genuine signed content, signature removed -->
    ...
  </md:EntityDescriptor>
</md:EntityDescriptor>
```

Why the signature still verifies:

* the enveloped transform removes the `ds:Signature` from the hashed node-set;
  in the original document it was a child of the signed descriptor, in the
  wrapped document it is a child of the forged root, so the canonical form of
  `#trusted-idp-7f3a` (genuine descriptor without its signature) is unchanged;
* exclusive C14N keeps the namespace context stable because the nested
  descriptor carries its own `xmlns:md` declaration (the library's own
  signing path emits exactly this shape);
* `xmlsec.tree.add_ids(elem, ["ID"])` resolves `#trusted-idp-7f3a` to the
  nested descriptor and the RSA/SHA-256 signature validates.

`validate_metadata_sign()` therefore returns `True`.  The consumer then calls
`OneLogin_Saml2_IdPMetadataParser.parse()`, which takes the **first**
`//md:EntityDescriptor` (the forged root) and its child `md:IDPSSODescriptor`,
i.e. the attacker `entityID`, SSO URL and certificate.

## Impact

With the attacker certificate installed as the IdP signing certificate, the
attacker (acting as an ordinary end user, no credentials) sends a SAML
Response for any `NameID` they like, signed with their own key.  The SP
validates it against the poisoned certificate and authenticates the session.
In the harness, strict mode is enabled and the real flow is run:

* `auth.login()` → real AuthnRequest/`InResponseTo`;
* forged Response (attacker key, `admin@victim.example`, `Role=admin`,
  matching Destination/Audience/timestamps) → `process_response()`;
* `is_authenticated() == True`, `get_nameid() == "admin@victim.example"`,
  `get_attributes() == {"Role": ["admin"]}`.

The same forged Response fails against the genuine IdP certificate
(`Signature validation failed. SAML Response rejected`), so the bypass is
entirely due to the poisoned metadata, not to a weak response validation path.

Reachability: the SP must call `validate_metadata_sign()` on metadata that an
attacker can influence and then configure the IdP from that same document.
That is the documented purpose of the helper (`get_metadata()` /
`parse_remote()` / metadata refresh endpoints), so the requirement is the
standard metadata-onboarding flow.  Note that the library does not call
`validate_metadata_sign()` itself; applications do, which is why this is a
library-primitive bypass rather than a self-contained request handler bug.

## The reference fix

The patch in `fix-metadata-signature-wrapping.patch` is not an upstream
release.  Checks made on
2026-12-16: PyPI's newest python3-saml is 1.16.0; `v1.16.0` is the newest tag;
`validate_metadata_sign()` on master is unchanged; there is no commit, branch,
changelog entry or GitHub issue that fixes metadata wrapping (the only
`--grep wrapping` commit is the 2016 SAML *response* wrapping fix).  The
package therefore uses the following minimal remediation as its "fixed" build.

`fix-metadata-signature-wrapping.patch` inserts a binding check before
`validate_node_sign()`:

* every non-empty `ds:Reference URI` must be `#<ID>` of an **ancestor** of the
  signature node (so the signed bytes contain the signature and therefore
  everything the signature is attached to);
* the referenced ID must be unique in the document (no duplicate-ID
  resolution tricks).

For the attack document the signature's ancestors are the forged root
(`ID="forged-root-91c2"`) and the document, while the Reference names
`#trusted-idp-7f3a`, a sibling subtree — rejected with
`Found a Reference whose URI does not point to an element that contains the signature`.
Genuine metadata (`Reference URI == "#" + root ID`) and aggregate
`EntitiesDescriptor` metadata keep validating, which the verifier asserts as a
regression control.

Limitations of the remediation: it is a reference patch, not upstream code
review; it does not address the separate (and also unfixed at v1.16.0)
non-same-document Reference issue (`file://`, XPointer) tracked upstream as
#447, and it does not make `IdPMetadataParser` validate anything by itself.
A consumer that ignores `validate_metadata_sign()` or feeds `IdPMetadataParser`
directly is unaffected by both the bug and the patch.

## Disclosure and public PoC check

* CVE-2026-152871, assigner VulnCheck, published 2026-12-15, CWE-347,
  CVSS 4.0 9.1 (`AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N`), credit Zachariah
  Mithani (AploSec).  The CNA description matches the primitive reproduced
  here, including the nested-descriptor construction.
* VulnCheck advisory page: general description, no exploit code.
* No public PoC or exploit was found for this CVE (GitHub code/issue search,
  advisory page, OSV, NVD) on 2026-12-16.  The harness and fixtures in this
  package were written from the upstream source, not adapted from third-party
  code.

## Verification notes

* Vulnerable tree: `src-vuln/onelogin/` = `git archive v1.16.0 src/onelogin`
  (commit `6988bda`, the same code as the 1.16.0 PyPI wheel).
* Fixed tree: the same tree with `fix-metadata-signature-wrapping.patch`
  applied at image build (`patch -p1`), so the delta is exactly the patch.
* Keys/certs in `fixtures/` are static test material so the evidence digest is
  reproducible; the SAML Response timestamps are generated relative to "now"
  (±5/10 minutes) and are not part of the normalized observations.
* `verify.sh` fails closed: missing docker, build failure, digest mismatch or a
  stale `result.json` all produce `pass=false` and a nonzero exit.
