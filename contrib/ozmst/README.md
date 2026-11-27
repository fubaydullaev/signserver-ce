# Optional O‘zMSt SignServer integration readiness

Reviewed SignServer CE source: `1c0c4075c2ef1f1b0d072f6676325fd534d5ce95`.
This separate repository is outside Styx. This is a source-backed implementation
plan and edition check, not a deployed worker or signing-service implementation.
No existing worker, algorithm default or crypto token is modified.

## Edition boundary

The SignServer Community 7.7.1 release announcement says HSM Crypto Tokens require
Enterprise Edition. The current repository README positions CE for learning,
testing and prototyping. A CE proof of concept therefore starts with an available
software-key path, not an assumed PKCS#11/HSM backend. Interface/delegate classes
in the source do not demonstrate that the implementation is available in CE.

Sources:

- https://github.com/Keyfactor/signserver-ce/releases/tag/v7.7.1
- https://github.com/Keyfactor/signserver-ce/blob/1c0c4075c2ef1f1b0d072f6676325fd534d5ce95/README.md

## Actual worker/key boundaries

`signserver/modules/SignServer-Module-CMSSigner/src/main/java/org/signserver/module/cmssigner/PlainSigner.java`
selects the configured/default signature algorithm, obtains its private key and
provider from the crypto instance, and uses two paths:

- Raw/NONEwith signing creates JCA Signature and calls initSign directly
  (lines 378–379); it does not supply the explicit O‘zMSt profile spec.
- Normal message signing uses JcaContentSignerBuilder (line 403), which needs a
  signature AlgorithmIdentifier as well as a usable key/provider.

The client-side hash path sets parameters for its existing PSS/composite cases;
that is not an O‘zMSt S-box/control binding. Merely configuring the new JCA name
would therefore fail for the current explicit prototype. Do not silently choose
a table, nonce encoding, control value or production OID to make it run.

`server/cryptotokens/KeystoreCryptoToken.java` (under the SignServer-Server source
package org/signserver) loads JKS/PKCS12 keys. The in-memory prototype numerical
keys intentionally have no PKCS#8/X.509 encoding and cannot be advertised as
persistable JKS/PKCS12 entries. `CryptoServiceLocatorV2.java` discovers PKCS#11
implementations via ServiceLoader or a legacy delegate class; it does not by itself
supply a CE hardware implementation. The parent POM pins BC artifacts to 1.84.

The software PKI/operator boundaries are exercised by the four standalone JUnit
prerequisite tests in the separate EJBCA fork at
`C:/zProjects/ozmst-ejbca-ce/contrib/ozmst/OzmstPkiReadinessTest.java`.
They run against the actual 1.84 operator jars and the independent modified BC
provider: explicit raw/message primitives work; prototype operator identifiers and
key encodings remain unavailable; an existing Ed25519 CSR round-trip succeeds and
a changed signature rejects. Those are prerequisite tests, not SignServer worker,
CMS/PDF/XML/TSA or deployed-service tests. See the shared roadmap's
interop/keyfactor-pki-readiness-validation.json for precise evidence.

## Implementation sequence

1. Resolve and implement authoritative key/signature/parameter encodings and BC
   operator/key-converter support, with shared malformed/profile tests.
2. Extend the actual algorithm/key utilities and software crypto-token path for
   the documented key type, preserving algorithm defaults and GOST behavior.
   Define how validated explicit parameters reach the signer; no hidden defaults.
3. Add worker parameter validation/lifecycle support for the approved profile and
   test plain signatures with the actual crypto instance and persistence backend.
4. Run request, streaming, repeated-sign, malformed-data/profile, activation,
   deactivation and error-path tests. Independently verify every produced format.
5. Add CMS/certificate-dependent formats only after their AlgorithmIdentifier,
   digest/signature attributes and certificate bindings are established. Run the
   relevant module suites and actual server deployment/integration tests.

A custom in-memory test token could demonstrate arithmetic, but cannot replace the
required key persistence and certificate/profile workflow. HSM integration also
requires a permitted available backend and public device/mechanism definitions,
then real device tests. Production mappings, upstream scope agreement and actual
end-to-end signing remain open; no upstream message or deployment occurred here.

## Recorded native prerequisite evidence

The four PKI prerequisite tests also pass on native Linux JDK 17.0.21.1+2,
with three child processes rejecting changed signature, malformed key and
truncated fixtures. The fresh canonical source audit covers 3,886 EJBCA and
2,284 SignServer regular files, unchanged after testing. Verified revisions:
EJBCA f85a4d106945dadc00af616e2ac897b843a45d2e and SignServer
73109b33acad2def9220039626573ebc643e0a98. Retained native root:
`/var/tmp/ozmst-keyfactor-readiness.eCtDEJ`. Source/dependency hashes and precise
scope are in the roadmap workspace's interop/keyfactor-pki-readiness-validation.json.
These are prerequisite tests, not complete application builds or server workflows.
