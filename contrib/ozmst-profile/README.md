# Candidate Ozmst profile evidence checks

This shared tool does not install a national parameter table or register a
production OID. It inspects local public DER/PEM certificate and CSR metadata
and compares it to an explicitly provided candidate profile. No private keys,
certificate subject values, public-key bytes or signature bytes are printed.
The checker does not contact the network or verify signatures or trust chains.

Run the synthetic tests:

    python -B contrib/ozmst-profile/test_profile_evidence.py

Inspect a public PKCS#10 or X.509 sample (choose its actual type):

    python -B contrib/ozmst-profile/profile_evidence.py --kind csr --sample sample.csr
    python -B contrib/ozmst-profile/profile_evidence.py --kind certificate --sample sample.cer

Provide `--profile path/to/profile.json` to check explicitly supplied numerical
parameters and, optionally, compare the sample's encoding. The file must
contain `source` (authority, document, reference strings), `curve` (oid, p,
a, b, q, gx, gy unsigned hex strings, h integer), `hash` (oid, sbox_hex:
128 explicit K1..K8 bytes), optionally `cipher` with the same fields,
`signature_profile_oid`, and `pki` with separate `public_key` and `signature`
entries. Each PKI entry specifies `oid`, `parameter_der` (complete lowercase
hex DER, or JSON null for absent), `encoding` (raw, octet_string, or
der_integer_pair), and either exact `payload_bytes` or maximum
`integer_bytes` for the pair. All identifiers must be specified explicitly.

The checker exercises the previously implemented numerical domain bounds
(256-bit field, 255/256-bit order, cofactor 1..4), probable-prime, generator and
subgroup checks, substitution byte range, and exact sample OID/parameter
DER and public-key/signature payload shape. It reports possible octet-string
and integer-pair shapes without inferring which one an issuer intends.
These checks do not verify authority, security, certificate signatures,
private-key encoding or production-profile approval. The test profile is
synthetic and its illustrative OID association must never be used as a
production mapping.

## Outstanding authoritative data

The published OID names give identifiers, not the underlying numerical curve
or S-box definitions. We still need the authoritative tables and binding
rules for A/B/C/D and XchA/B/C, hash test/A, cipher test/A, and combined
signature test/A/B/C/D; the exact DER AlgorithmIdentifier, SPKI, PKCS#8,
signature and CMS encodings; and public issuer test specimens with expected
verification results. The 128-bit hash text describes 16-byte message
blocks, two 32-byte trailers and two trailer blocks. It requires clarification
of the actual serialized trailer sequence, checksum modulus and byte order.
The explicit-trailer adapter in the crypto forks accepts a caller-selected
32- or 64-byte byte sequence and does not assign a production interpretation.

Sources checked on 2026-12-21 include the locally retained standard text, the
[2026 research paper](https://al-fargoniy.uz/index.php/journal/article/view/1399)
and the [official E-IMZO documents page](https://e-imzo.soliq.uz/documents/).
None of these observations establishes a complete authoritative profile.
The supplied standards PDFs and CNG code are excluded.

## Published research interpretation of 128-bit framing

Orif Allanov's 2026 cryptanalysis of Ozmst 285:2024 algorithm 1 (pp. 259–260)
describes two trailer blocks, checksum reduction modulo the block width,
big-endian length encoding and initialization from the first block. This
supports studying a two-trailer 128-bit interpretation alongside the
literal 256-bit trailer widths in the standard text. The paper also reports
cryptanalytic concerns about the 128-bit mode.

The research-only helper emits a 32-byte trailer: 16-byte bit length followed
by 16-byte checksum. It counts the original message length, zero fills a
partial final block, and reduces the checksum modulo 2^128. The caller
explicitly chooses the checksum byte order for both block interpretation
and serialization; the reviewed research does not settle this detail.

    python -B contrib/ozmst-profile/framing128.py message.bin --checksum-byte-order big
    python -B contrib/ozmst-profile/test_framing128.py

The result can be supplied to existing explicitly framed crypto adapters.
The cases are independent serialization tests, not official known-answer
vectors. The helper selects no default production profile and makes no
claim of deployment security or authoritative OID binding.

Source: https://al-fargoniy.uz/index.php/journal/article/view/1399

## Public GOST reference comparison

RFC 4357 sections 11.1, 11.2 and 11.4 publish GOST reference parameters
under the original Russian OIDs. The numerical catalog contains six curve
identifiers (including exchange aliases), two digest S-boxes and five
cipher S-boxes. S-box nibbles are unpacked and transposed into K1..K8 row
order, and the curve cofactor is inferred from the Hasse interval and q.
Exact numerical matches can be compared against any explicitly supplied
candidate profile. An equal value does not establish an Ozmst OID binding.

    python -B contrib/ozmst-profile/reference_compare.py --profile candidate.json
    python -B contrib/ozmst-profile/reference_compare.py --sample sample.cer --kind certificate
    python -B contrib/ozmst-profile/test_reference_compare.py

The certificate shape check compares the RFC 4491 structural convention,
including an encapsulated 64-octet public key, two parameter OIDs, a raw
64-octet signature, and omitted signature parameters. It does not infer
coordinate or scalar byte order from lengths. The public RFC 4491 section
4.2 example certificate uses its original GOST OIDs and has a verified
self-signature with little-endian x||y, big-endian s||r and a little-endian
digest integer. The test fixture's TBSCertificate digest was computed
with the explicit RFC 4357 CryptoPro hash table using the independent
libsodium digest implementation. The Python arithmetic checks the fixture
and rejects two altered inputs. No certificate trust-chain validation or
national-profile assignment is implied.

Sources: https://www.rfc-editor.org/rfc/rfc4357 and
https://www.rfc-editor.org/rfc/rfc4491#section-4.2.

Independent native checks exercised all six original RFC curve identifiers
with the three private scalars 1, 2 and q-1 and six boundary digest values:
108 generated signatures verified and 108 zero-signature inputs rejected.
The same companion verified the public RFC 4491 signature after explicit
byte-order conversion, and the public Annex C test-table fixture exactly
matches RFC 4357 digest TestParamSet. These are scoped reference checks. The five RFC cipher tables each passed 16 direct-reference block comparisons and decryption round trips (80 each).

## Public specimen candidate search and legacy E-IMZO evidence

The public ImzoKit SDK's legacy mobile hash vectors identify the CryptoPro
digest table. Independently hashing its published eleven byte-input tests with
our native explicit-table implementation matched ten with RFC 4357 digest
OID 1.2.643.2.2.30.1; the test table 1.2.643.2.2.30.0 matched none. The
empty-message case differed: the current explicit-table implementation
absorbs an extra zero block, while the public SDK expects the conventional
two-trailer empty digest. This is a legacy compatibility observation; it
does not identify a production Ozmst 285:2024 parameter OID. Existing
explicit-table API behavior has been preserved.

Source: https://github.com/ulugbek-erkinov/imzokit/blob/8c9ede17ffa19aac0b3da774cab51ccef68a190a/spec/vectors/ozdst1106.json

For a public DER CSR or self-issued X.509 certificate, the candidate search
uses the supplied Ozmst-enabled libsodium library to hash the actual signed
DER using both RFC 4357 digest tables. It enumerates the four distinct
reference curves (retaining the aliases), raw or OCTET STRING key
encodings, coordinate order and byte order, raw or DER pair signature
encodings, scalar order and digest integer byte order. It accepts matches
only after curve/subgroup validation and signature verification.

    python -B contrib/ozmst-profile/candidate_pki_search.py --sample public.csr --kind csr --libsodium path/to/libsodium.dll
    python -B contrib/ozmst-profile/test_candidate_pki_search.py

The synthetic CSR has explicitly invented national OID associations for
testing and contains no real subject identity. Its digests were calculated
using the native explicit-table hash implementation. No private key,
subject attributes, public key values or signature bytes from an input
specimen are printed. A match is evidence about that specimen and the
finite reference catalog; no match may mean the specimen uses another
curve, table, encoding or algorithm. Certificate chain trust and national
production assignments are outside this search.

Public E-IMZO download and documentation pages and the government-issued
certificate registry law were reviewed. No publicly downloadable,
independently authenticated Ozmst 2024 DER specimen or numeric production
crosswalk was established by that search. Existing standards PDFs are
local and are excluded from the published test artifacts.

Reproduce the legacy vector comparison using the pinned public JSON linked
above (download it separately):

    python -B contrib/ozmst-profile/check_legacy_hash_vectors.py --vectors ozdst1106.json --libsodium path/to/libsodium.dll

The synthetic CSR and RFC 4491 public certificate each produced a single
verified candidate combination in a full-message native digest run:
CryptoPro-A/XchA alias pair, CryptoPro digest table, wrapped little-endian
x||y public key, raw big-endian s||r signature, little-endian digest integer.
Only the RFC sample has an independently published GOST encoding.

## Explicit legacy empty-message compatibility

The five crypto implementations expose an explicit two-trailer empty-input
choice. Existing explicit-table constructors/functions and test registrations
retain the extra zero message block for an empty input; all other input
lengths produce identical outputs under the two choices.

- GOST OpenSSL provider: supply uint `ozmst-empty-block=0` with the explicit
  digest initialization parameters, along with the caller's S-box.
- Bouncy Castle Java: `new OZMST285Algorithm2Digest(sBox, false)`.
- Bouncy Castle C#: `new OzMSt285Algorithm2Digest(sBox, false)`.
- Botan: `OZMST285_Alg2_Explicit(sbox, false)` (internal explicit prototype).
- libsodium: `crypto_hash_ozmst285_alg2_ex(..., 0)` or
  `crypto_hash_ozmst285_alg2_final_ex(..., 0)`; the original API retains mode 1.

The Java and C# choice is immutable per digest instance, copied when
creating a copy and retained by reset. Botan new-object and copy operations
preserve the mode. The EVP setting is copied with the context and may be
selected during explicit initialization. The libsodium streaming mode is
selected at finalization without changing the state structure.

The public legacy E-IMZO vector comparison can now be run with the
explicit native option:

    python -B contrib/ozmst-profile/check_legacy_hash_vectors.py --vectors ozdst1106.json --libsodium path/to/libsodium.dll --legacy-empty

The explicit CryptoPro table matches all eleven public legacy examples
with mode 0. Mode 1 retains its earlier empty digest and matches ten.
This interoperability choice does not bind the national 2024 hash OID;
the caller must continue to supply an explicit table.

Source: https://github.com/ulugbek-erkinov/imzokit/blob/8c9ede17ffa19aac0b3da774cab51ccef68a190a/spec/vectors/ozdst1106.json

Additional production research (2026-12-22): Presidential resolution PQ-293,
Appendix 2 topic 7, schedules research and implementation of asymmetric
parameter-generation algorithms through 2028. The 2026 Xayitov/Isakov paper
reports research curve construction under Ozmst 286 requirements. These
materials contain no official association of specific national production
curve OIDs with numerical parameters. The public legacy digest evidence
also does not establish the 2024 S-box assignments.

Sources: https://lex.uz/docs/-7067656 and
https://spaceknowladge.com/index.php/JOISR/article/download/6420/6653/12013

## TC26 reference expansion and cross-library interoperability

The extended catalog adds the 256-bit TC26 A curve from RFC 7836 Appendix
A.2 (cofactor four) and the original TC26 B/C/D OIDs from RFC 9215
Appendix C, whose numerical domains equal CryptoPro A/B/C respectively.
The base RFC 4357 catalog remains available separately. The public
specimen scanner now searches five distinct numerical domains under ten
original reference identifiers, preserving aliases. The profile comparator
reports TC26 numerical matches separately. No national Ozmst alias is
assigned. The 2024 national production bindings remain unverified.

The test-only `tc26-cases.vec` contains 36 cases across TC26 A–D with
three deliberately public scalar values and three digest boundary values.
`tc26-signatures.vec` contains 180 generated signatures from the five
independent OpenSSL, Botan, Java, C# and libsodium implementations. The
actual backends completed 900 verification operations and 3,600 invalid
scalar rejections. The standalone Python test independently verifies all
180 signatures and checks the case and participant inventory.

    python -B contrib/ozmst-profile/test_tc26_reference.py
    python -B contrib/ozmst-profile/test_tc26_signature_exchange.py

The public legacy digest corpus `legacy-hash-interop.vec` encodes the
eleven pinned ImzoKit inputs as exact bytes or a deterministic 100,000-byte
pattern. The five actual backends passed all eleven in both compatibility
modes (110 checks). Language-specific runners are included in their
respective crypto forks, with the shared native Python runner available
in every fork. The original-policy empty digest is intentionally
different; all nonempty outputs coincide.

    python -B contrib/ozmst-profile/test_legacy_hash_interop.py --libsodium path/to/libsodium.dll

The C/C++ and managed runners need the Ozmst-enabled provider or the
appropriate fork build. They take the shared vector file as their first
argument. The signature exchange uses public synthetic scalars and
previously verified scoped native/managed backend builds; this evidence
does not establish full upstream test-suite coverage or PKI trust.

Sources: https://www.rfc-editor.org/rfc/rfc7836#appendix-A.2
and https://www.rfc-editor.org/rfc/rfc9215#appendix-C.

## Synthetic PKI signature exchange

The public test corpus contains 180 complete objects produced from 36
synthetic TBS/content inputs with five real signature backends: 60
PKCS#10 CSRs, 80 X.509 certificates (issuer and leaf pairs), and 40
attached CMS SignedData objects with an external signer certificate.
This exercises issuer-key verification, CMS issuer-and-serial binding
and both raw and OCTET STRING public-key encapsulation. Every profile
contains an explicitly selected TC26 reference curve and CryptoPro
digest table. The national OIDs used in these fixtures are deliberately
test-only associations; they must not be used as production mappings.

The narrow explicit verifier checks exact algorithm identifiers,
signed DER/content, signer subgroup membership and signature arithmetic.
It supports direct attached CMS id-data with one signer, no signed
attributes, and a separately supplied signer certificate. It verifies
the certificate issuer name; certificate signatures are tested separately.
It does not perform certificate trust or policy validation.

All 180 synthetic objects verify independently with the native explicit
digest adapter. All extracted signatures were tested through the five
actual cryptographic backends (900 positive, 3600 boundary rejections).
The 36 exact signed-message digests matched all five backends under
both empty-message modes (360 comparisons). OpenSSL and Java/C# ASN.1
PKI parsers each completed 180 byte-for-byte structural DER round trips;
Botan's generic recursive DER decoder also completed 180. These scoped
backend comparisons used the retained verified builds. They do not
establish automatic native national PKI algorithm registration.

    python -B contrib/ozmst-profile/test_pki_exchange.py --libsodium path/to/libsodium.dll
    python -B contrib/ozmst-profile/test_legacy_hash_interop.py --libsodium path/to/libsodium.dll --vectors contrib/ozmst-profile/pki-hash.vec --count 36
    python -B contrib/ozmst-profile/prepare_pki_exchange.py export --output local-test-folder

The language-specific digest runners take pki-hash.vec and the expected
count 36. The language-specific DER runners consume the generated
pki-der.vec file. The prepare/assemble actions generate the test TBS
inputs and package public test signatures; pki-cases.vec and
pki-signatures.vec record the actual 36 cases and 180 signatures.
No certificate from a real person or an operational private key is
included. The published test scalars are deliberately synthetic.

Public structural specifications:
https://www.rfc-editor.org/rfc/rfc2986,
https://www.rfc-editor.org/rfc/rfc5280, and
https://www.rfc-editor.org/rfc/rfc5652.
Public searches of the national algorithm and parameter OIDs yielded
no authoritative 2024 national curve, S-box or PKI profile assignment.

## Extended CMS, key containers and constrained certificate paths

The explicit-profile CMS verifier supports attached or detached id-data
with one signer, direct signatures or DER signed attributes. It validates
contentType and messageDigest, optional signingTime syntax, attribute
uniqueness and canonical SET ordering, and signs/verifies the universal
SET tag encoding as required by RFC 5652. The caller supplies detached
content and the external signer certificate; missing or mismatched content
and signer identity are rejected.

The bounded leaf-first path checker verifies exact issuer names, validity
intervals, pinned self-signed root, CA BasicConstraints and path length,
KeyUsage keyCertSign if present, and each certificate signature. It requires
a single explicit profile and rejects unsupported critical extensions.
Revocation, full RFC 5280 name/policy constraints and application trust
stores remain outside this prototype.

The synthetic PrivateKeyInfo uses a caller-selected algorithm identifier
and a wrapped 32-byte little-endian scalar. This is an explicitly chosen
test encoding. PKCS8 encryption uses PBES2/PBKDF2-HMAC-SHA256 with AES-256-CBC
and PKCS7 padding. PFX v3 contains one encrypted shrouded private-key bag,
three public X.509 certificate bags, matching localKeyId and an RFC 7292
SHA-256 password integrity MAC. The MAC is verified before key decryption
and the decoded private scalar is checked against the leaf public key.
No operational private keys are included; the fixture password and
private scalars are deliberately public synthetic values.

The shared fixture contains 180 signed objects (60 certificates, 120 CMS
objects, 60 detached), 20 three-certificate chains, and 20 encrypted
PKCS8/PFX sets. All five backend signature implementations verified 900
extracted signatures and rejected 3600 invalid scalar inputs. The 52
exact content/DER hashes passed both modes in all five backends (520
comparisons). OpenSSL, Java/C#, and Botan reproduced 720 DER encodings.
OpenSSL standard PKCS8/PFX APIs, Java/C# parsers with standard crypto,
and the Botan and libsodium native AES adapters decrypted all 20 key
sets. The actual MAC and association checks were exercised.

    python -B contrib/ozmst-profile/test_extended_pki.py --digest path/to/libsodium.dll --aes path/to/libsodium.dll
    python -B contrib/ozmst-profile/prepare_extended_pki.py export --output local-test-folder

The Botan AES bridge is selected explicitly with --botan-bridge (and
--runtime-dir if a Windows runtime DLL directory is required). The
OpenSSL and BC key-container interop runners consume exported
key-containers.vec. The digest runners take extended-hash.vec and the
expected count 52; DER runners consume exported extended-der.vec.
The prepare/assemble actions reproduce synthetic container creation
with freshly generated salts and IVs. The published signatures and
test cases record actual scoped backend exchanges.

This is a constrained interoperability implementation with explicitly
selected test mappings. It does not register national private-key
encoding, certificate trust or production OID defaults. Multiple CMS
signers, embedded signer-certificate/CRL sets, arbitrary content types,
full certificate-path policy and actual hardware/application integration
are still separate work.

Sources: https://www.rfc-editor.org/rfc/rfc5652,
https://www.rfc-editor.org/rfc/rfc5208,
https://www.rfc-editor.org/rfc/rfc7292, and
https://www.rfc-editor.org/rfc/rfc5280.

## Multiple signers and revocation interoperability

The explicit-profile CMS verifier now accepts multiple issuer-and-serial
signers with embedded X.509 certificates and direct complete CRLs. All
signers must validate, roots must be provided independently, and CRL
issuer, validity, signature, key usage and revoked serials are checked.
The corpus contains 36 signature cases and 180 signatures from the five
existing backend implementations, assembled into 20 two-signer groups
with attached, detached and revoked variants.

    python -B contrib/ozmst-profile/test_multi_cms.py --digest path/to/libsodium.dll

This fixture checks valid attached/detached CMS, revoked signers, wrong
content, absent trust, duplicate signer IDs, corrupted CRLs and expired
CRLs. The Java PKIX test bridge uses the standard BC path validator on the
same public synthetic certificates and CRLs (40 accepted, 20 revoked).
The separate application operator test exercises CSR creation, enrollment
verification and tamper rejection (20 each). The OpenSC test fixture
exercises a synthetic PKCS#11 raw-signing session with explicit test key
and vendor mechanism, including size queries, retry and logout.

The bridge registrations are process-local, with synthetic numeric
profiles only. The portable verifier supports bounded direct chains and
direct complete CRLs; generalized CMS certificate choices, indirect/delta
CRLs and all path-policy combinations are outside its scope. Physical
token drivers and deployed CA/signing servers require separate validation.
National curve, S-box and PKI production assignments remain unverified.
Sources: https://www.rfc-editor.org/rfc/rfc5652 and
https://www.rfc-editor.org/rfc/rfc5280.

### Java application interoperability

With the OZmst-enabled BC core/provider classes and matching bcpkix and
bcutil libraries on the Java classpath, compile the three public test
runners in this directory. Run each in a separate JVM:

    java -cp <compiled-classes-and-BC-libraries> PkixExplicitInterop multi-cases.vec pkix.vec
    java -cp <compiled-classes-and-BC-libraries> ApplicationExplicitInterop multi-cases.vec pkix.vec
    java -cp <compiled-classes-and-BC-libraries> CmsExplicitInterop multi-cases.vec cms-operator.vec

The CMS runner exercises the real BC CMS operator API. It verifies 80
signers (20 attached and 20 detached two-signer envelopes), checks
embedded object counts and rejects 20 altered detached payloads. These
tests exercise the provider/operator interfaces; they use public
synthetic keys and do not configure or deploy EJBCA or SignServer.

## Additional certificate-path policies and CRL formats

The portable explicit-profile verifier processes complete version 1 and
version 2 CRLs, numbered direct complete/delta pairs, reason codes,
invalidity dates, and key identifiers. It validates both CRL signatures
and validity intervals, requires matching delta/base issuer and authority
key identifiers, rejects incompatible numbering, and processes
removeFromCRL for certificate holds. Unsupported scopes and indirect
CRLs fail closed in this portable verifier.

    python -B contrib/ozmst-profile/test_crl_formats.py --digest path/to/libsodium.dll --signer path/to/ozmst286.dll

The signed fixtures are generated with the published public synthetic
keys and four explicit TC26 candidate curves. They cover version 1
complete CRLs, delta revocation/removal, missing bases, mismatched
authority identifiers, zero CRL number, corrupted signatures, permanent
revocation and unsupported scopes.

The Java application adapter uses BC's standard PKIX validator for
explicit policy, policy mapping, anyPolicy inhibition, DNS name
constraints, delegated CRL issuers, indirect and delta CRLs, and target
constraints. The Java regression exercised 140 valid and 180 invalid
cases. All registrations and numeric curve mappings are synthetic.
The OpenSC dynamic fixture tests the vendor mechanism using a public
scalar, with key discovery, non-exportability checks, signature-size
queries, repeated initialization and independent EC verification.
A physical token and deployed CA/signing-server tests remain pending.

Recent research on O‘zMSt 286:2024 discusses candidate domain generation
and verifiability of international curves. These publications and the
Uzbek draft cryptographic-module requirements do not establish national
production OID assignments or production S-box tables.

References:
- https://www.rfc-editor.org/rfc/rfc5280
- https://spaceknowladge.com/index.php/JOISR/article/view/6421
- https://spaceknowladge.com/index.php/JOISR/article/view/6420
- https://project.tris.uz/doc-list/226

In the Java test classpath from the previous section, compile
PkixPolicyValidator.java and PolicyExplicitInterop.java alongside
PkixExplicitInterop.java. Run the policy suite in a fresh JVM:

    java -cp <compiled-classes-and-BC-libraries> PolicyExplicitInterop multi-cases.vec pkix.vec

PkixPolicyValidator accepts an explicit trust set, leaf-first path,
validation time, initial policy set, revocation options, certificates/CRLs
and optional target selector. The calling application supplies a
configured BC provider; synthetic OID registration is limited to tests.

For native cross-library PKIX tests, the numbered complete CA CRL now
includes signed Freshest CRL distribution information, allowing OpenSSL
to select the supplied delta CRL. The Java exporter still validates the
full corpus before completion; no network retrieval is needed.

## Stock SignServer deployed signing probe

Run with PowerShell 7.4 or newer and Docker:

    pwsh -File contrib/ozmst-profile/test-stock-deployment.ps1

The probe starts the official pinned SignServer Community image in a
disposable network-disabled container. It creates an internal software
token and a PlainSigner worker, generates an RSA key, checks the key via
the deployed CLI, creates a CSR, and requests a real signature through
the local HTTP endpoint. The signature is independently verified against
the CSR public key using .NET cryptography. It then checks the failure
of key generation for the OZmSt key OID 1.2.860.3.15.2.1.2.1 with the stock
BC provider. All worker configuration, temporary files and credentials are
ephemeral. No ports are published.

The baseline identifies the provider key-generation dependency. Positive
deployed OZmSt signing still requires an explicit-profile provider and
compatible application configuration.

Reference: https://docs.keyfactor.com/container/9.6.2-7.8.1/signserver/signserver-container-set

## Explicit OZmSt internal token and EJBCA enrollment

The software keystore token supports generation of algorithm 2 keys
using the numeric key OID 1.2.860.3.15.2.1.2.1 and the configured curve
OID as key specification. Set SIGNATUREALGORITHM explicitly on the
token and signing workers. The BC provider enforces the configured key,
curve, hash and signature association. Missing profile configuration,
unknown curves and mismatched signature OIDs fail closed. The
application does not infer a signature algorithm from a numeric key OID.

Compile the changed AlgorithmConstants, AlgorithmTools and
KeystoreCryptoToken classes against the actual Java 21 SignServer EAR
libraries. For a disposable test installation, patch the local
SignServer-Server jar using patch-application-jars.py and mount it
at the source lib directory from which the container builds its EAR.
The same utility patches EJBCA's cesecore-common and cesecore-x509ca
JARs using their separate compiled class outputs. It expects
app-stock/ejbca-compile/lib, app-stock/signserver-compile/lib and the
app-patches/ejbca and app-patches/signserver class directories under
the local BC bundle directory. These local patched artifacts are not
release JARs.

Start the isolated deployments with the BC fork's packaged provider,
utility and PKI JARs mounted both in WildFly and in the application
library directories. Use the explicit synthetic profile JVM property.
Configure an INTERNAL KeystoreCryptoToken, PlainSigner and CMSSigner
worker with the numeric signature OID 1.2.860.3.15.2.1.2.2.2.2 for
the synthetic curve parameter 1.2.860.3.15.2.1.2.1.1.

    signserver generatekey TOKEN_ID -keyalg 1.2.860.3.15.2.1.2.1 -keyspec 1.2.860.3.15.2.1.2.1.1 -alias generated
    signserver testkey TOKEN_ID generated
    signserver generatecertreq PLAIN_WORKER_ID CN=OzmstGeneratedSigner 1.2.860.3.15.2.1.2.2.2.2 /tmp/ozmst-generated.csr -alias generated

Enroll the CSR through the EJBCA fork's explicit certificate and
end-entity profiles. Import the issued leaf and CA certificate chain
with importcertificatechain, and reload the token and workers.
Send the same public message to the plain and CMS worker endpoints.
The generated private key never leaves the internal SignServer token.

VerifyGeneratedDeployment.java checks the actual CSR signature, the
issued certificate's public key, its path to the supplied issuing CA,
the raw signature, signed CMS attributes and embedded signer certificate.
It accepts a directory containing ozmst-generated.csr,
ozmst-generated-issued.pem, ozmst-management-ca.pem,
ozmst-generated-message.txt, ozmst-generated.sig and ozmst-generated.cms.
It writes ozmst-generated-der.cms for independent native verification.
Use the BC bundle classpath and explicit profile JVM property.

    python -B verify_deployment_native.py RESULT_DIRECTORY . EXPLICIT_DIGEST_DLL generated

This verifies the generated CSR and both signatures with the independent
native digest and Python elliptic-curve arithmetic, and rejects
tampering. VerifyDeployment.java also verifies the separate imported-key
workflow using pkix.vec and the original pinned synthetic certificate.

In the deployed tests, the token generated a fresh OZmSt key, produced
its CSR, obtained an issued certificate from EJBCA and imported the
chain. The plain worker returned a 64-byte signature and the CMS
worker returned an attached signed-data object. Both verified with
the independent native digest/EC implementation. The unknown curve
and mismatched signature-profile requests failed, and the generated
key remained functional. The tests use synthetic explicit parameters.

## Offline issuer and rollover checks

Run from this directory using the synthetic provider bundle with the BC Java
fork's main provider classes from 74c8906 (CertPathValidatorUtilities,
ReasonsMask and RFC3280CertPathUtilities). Use a separate output directory
and put that directory first in RUN_CP followed by the provider classpath.

    javac -cp PROVIDER_CP -d OUTPUT NamedInterop.java PkixExplicitInterop.java PkixPolicyValidator.java
    java -cp RUN_CP NamedInterop multi-cases.vec issuer-controls.vec --issuer-controls
    java -cp RUN_CP NamedInterop multi-cases.vec named-lists.vec

The runner pins one anchor and checks the supporting signers at a fixed
historical time. The 240 issuer checks distinguish malformed lists from
revocation and valid paths. The 820 rollover checks exercise named direct
and delegated lists. Both use offline evidence through PkixPolicyValidator.
These commands exercise the profile adapter. They do not deploy a server
or enable an online distribution point.

## SignServer 7.7.1 CRLValidator integration

Use JDK 21 and the synthetic provider bundle described above. Append the
SignServer EAR lib directory wildcard to the classpath after the provider
jars. Include OUTPUT first in RUN_CP.

    javac -proc:none -cp PROVIDER_AND_SERVER_CP -d OUTPUT PkixExplicitInterop.java ServerCrlInterop.java
    java -cp RUN_CP ServerCrlInterop multi-cases.vec pkix.vec

The test supplies a local chain, trust decision and file URLs to the real
CRLValidator.validate method. It exercises CRL loading and BC validation
without a database or web endpoint. The application uses wall time. Run
within the test chain validity window from December 21, 2026 through
November 30, 2027 UTC. The runner refreshes nextUpdate with public toy
issuer scalars and checks the issuer keys before signing. Each profile
must return VALID, DONTVERIFY for revocation, DONTVERIFY for a bad
signature, then VALID again. The diagnostic checks target the English
messages from the tested provider.

## ValidationServiceWorker HTTP integration

Use the same test provider, JDK, clock window and classpath as ServerCrlInterop.
Include the SignServer configuration resources. The isolated image test used
conf/cesecore.properties with intresources.preferredlanguage=en and
intresources.secondarylanguage=en on the classpath.

    javac -proc:none -cp PROVIDER_AND_SERVER_CP -d OUTPUT PkixExplicitInterop.java ServerCrlInterop.java WorkerCrlInterop.java
    java -cp RUN_CP WorkerCrlInterop multi-cases.vec pkix.vec

WorkerCrlInterop calls ValidationServiceWorker.processData with the default
validation service and a configured CRLValidator. Each profile reuses one
worker and two loopback URLs on an ephemeral port. It requires two HTTP
GETs per request and checks valid, revoked, invalid signature and valid
again in sequence. The server stops in a finally block. Across 20 profiles
the expected total is 160 GETs for 80 decisions. This runs in-process with
no database or external endpoint. No application server boot is required.

## Deployed WildFly ValidationWS test

Use PowerShell 7, Docker with the pinned local SignServer CE image and JDK
21 during the ServerCrlInterop date window. Supply the rebuilt synthetic
BC bundle (bcprov.jar, bcpkix.jar, bcutil.jar, synthetic-profiles.properties)
and a separate directory of extracted SignServer 7.7.1 EAR lib jars.

    ./test-validation-http.ps1 -ProviderDir PROVIDER_DIRECTORY -ServerLib EAR_LIBRARY_DIRECTORY

The script starts a disposable server with networking disabled and no
published ports. Workers 7011 through 7030 each use one synthetic profile. A loopback
HTTP service supplies root and issuer lists. For each worker it submits the same
certificate through ValidationWSService/ValidationWS four times and checks
VALID, DONTVERIFY with a revocation diagnostic, DONTVERIFY with a signature
diagnostic and VALID after restoration. It checks four GETs for each of 40 URLs.
The worker uses NOAUTH solely inside this isolated synthetic container.

### Worker key binding

PlainSigner and CMSSigner now check explicit algorithm 2 signature OIDs
against the signing certificate using the configured BC verifier. Plain
signing without a certificate uses the acquired public key for that
request. That fallback cannot establish identity across independent
requests. Configure a signing certificate to pin the expected identity.
The streaming check receives the bytes sent to ContentSigner, including
DER signed attributes when present. A mismatch aborts signature delivery.
An attached CMS stream may already contain content. Discard incomplete
responses on errors. No signing retry is performed by the wrapper.

Compile OzmstSignerBinding, PlainSigner and CMSSigner with the fork's
patched SignServer-Server JAR, the explicit provider bundle and the 7.7.1
EAR libraries. Include the resulting classes first on RUN_CP. Use JDK 21.

    javac -proc:none -cp RUN_CP -d OUTPUT WorkerBindingTest.java
    java -Dorg.bouncycastle.ozmst.algorithm2.config=synthetic-profiles.properties -cp RUN_CP org.signserver.module.cmssigner.WorkerBindingTest

The harness creates two disposable keys with the same curve and signature
OID. It checks the original, a replacement and the restored signer for
direct bytes, streamed bytes and CMS with and without signed attributes.
It also checks changed content, missing verification keys and RSA
pass-through. It runs locally without an HSM or an application server.

### Deployed worker key replacement

Run from the profile directory in a checkout containing the CMSSigner
module sources. Use PowerShell 7.4+, JDK 21, the pinned local CE 7.7.1
image, the explicit BC bundle, extracted EAR lib directory and the fork's
patched SignServer-Server-7.7.1.jar described above.

    ./test-worker-binding.ps1 -ProviderDir PROVIDER_DIRECTORY -ServerLib EAR_LIBRARY_DIRECTORY -PatchedServer PATCHED_SERVER_JAR

The script builds both workers in a temporary directory and deploys the
patched module inside a fresh container with Docker networking disabled.
The loopback HTTPS endpoint uses disposable self-signed TLS and NOAUTH.
The internal software token generates two keys. A short-lived synthetic
issuer signs the original worker's verified CSR. Only public certificate
material, the message and responses cross the container boundary.

The same certificate chain remains configured while DEFAULTKEY changes
from original to replacement and back. Original and restored requests
must produce verifiable plain and attached CMS signatures. Each negative
request must return HTTP 500 with an HTML error response and a new
signing key mismatch diagnostic. The test rejects generic outages.
This checks alias substitution on a software token. Physical disconnection
and vendor-specific token events require separate deployment evidence.

### Optional complete and delta evidence in CRLValidator

Set WORKER<ID>.VAL1.USEDELTACRLS=true in the worker configuration and
supply the root, complete issuer and delta URLs through the existing
VAL1.ISSUER1.CRLPATHS setting. Replace VAL1 with the validator number
in use. The default is false. Invalid Boolean text fails initialization.
This setting enables the BC PKIX delta processing option for evidence
already loaded by the application. It does not require a delta on every
path or add a new network lookup. If an update is too old or needs a
newer base, the authenticated complete CRL still governs the decision.
An empty delta cannot clear a base revocation.

Run the following from a checkout containing the fork's CRLValidator.java
and the same EAR libraries and profile bundle as the HTTP test above.

    ./test-validation-http.ps1 -ProviderDir PROVIDER_DIRECTORY -ServerLib EAR_LIBRARY_DIRECTORY -Delta

This mode builds the validator into a temporary copy of the server JAR.
Twenty workers each fetch three loopback URLs for thirteen SOAP requests.
Complete issuer list 10 starts clear. An empty delta, a revoking delta,
a delta needing base 11, a superseded delta 9, a bad signature, a second
revoking delta lookup and restoration of the clear evidence exercise
the same URLs. Each diagnostic and each URL count is checked. The local
ServerCrlInterop runner also checks disabled mode, invalid configuration
and permanent revocation in the base. Tests use explicit synthetic keys
and the fixture validity window documented above.

The remaining six decisions per worker check hold and removal using
controlled snapshots of complete list 20. A hold survives an empty update
and a removal that needs a newer complete list. A corrupted removal must
produce the delta signature diagnostic. Only an authenticated, eligible
removeFromCRL clears the matching hold. A separate base with the same
fixture serial revoked for keyCompromise stays revoked with either a
removal or an empty update. The runner asserts the specific reason on
rejection. The variants are independent test inputs, not a chronological
publication sequence. The deployment expects 260 decisions and 780
HTTP requests in delta mode. The default full-list mode is unchanged.

### Same-name CRL signer rollover

For a direct CRL signing CA replacement with the same subject, put the
single Base64 DER certificate (no PEM armor or line breaks) in
WORKER<ID>.VAL1.ISSUER1.CRLSIGNERCERT. Keep the original certificate in
CERTCHAIN and supply CRLs through the normal issuer settings. Use the
validator and issuer numbers appropriate to the worker. USEDELTACRLS
is a separate validator option. A deployment needs the fork validator
and BC provider versions used by these tests.

The linked certificate must have a distinct public key, the issuer's
subject and issuer names, CA basic constraints, cRLSign permission and
a signature from the original issuer. It is supplied as path evidence.
The original trust anchor remains the only anchor. The worker checks the
link and the request certificate against each supplied same-name signer
group independently. If both groups are provided, both must establish
status. A clear old list cannot cancel a newer signer's revocation, and
a delta cannot release a hold under another key. Supply complete coverage
for each group. This option targets a single replacement per issuer.
It does not discover arbitrary new anchors or fetch URLs from the link.

Run with the fork worker class first in RUN_CP, or run the isolated SOAP
test against the pinned SignServer image:

    java -cp RUN_CP ServerCrlInterop multi-cases.vec pkix.vec linked-lists.vec
    ./test-validation-http.ps1 -ProviderDir PROVIDER_DIRECTORY -ServerLib EAR_LIBRARY_DIRECTORY -Rollover

The 20-profile linked-lists.vec corpus is shared with the Java fork.
The fixture re-signs public CRLs to use the same test validity window as
the complete-list checks. The local runner expects 1060 decisions, including
absent links and invalid configuration. The local matrix includes two
orders for contradictory complete and partitioned delta evidence, with
duplicate releases and duplicate revocations as controls. Lists 4 and 5
disagree under one current issuer, while 14 and 15 share a partition.
Only an explicit signed-conflict response passes these rejection cases.

For a reproducible local run compile the current fork validation classes
from the BC Java tree together with the server. In particular, use the
same revision for CertPathValidatorUtilities, ReasonsMask and
RFC3280CertPathUtilities. The standalone matrix uses JDK 21. Put the new
classes before the synthetic provider jars and the server EAR libraries.
An older bundle containing only the rolling signer changes can fail
reason coverage at lists 9 and 10 before the conflict cases are reached.
The following paths are relative to the BC Java provider source directory.

    javac -proc:none -cp PROVIDER_AND_SERVER_CP -d OUTPUT org/bouncycastle/jce/provider/CertPathValidatorUtilities.java org/bouncycastle/jce/provider/ReasonsMask.java org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java

Use that OUTPUT directory first when compiling and running the server
fixture. No new deployment results are implied by the local matrix.
The deployed matrix uses workers
7011 through 7030 and tests both list orders, signer and leaf revocation,
hold release, permanent revocation and an unmatched delta. It checks 220
decisions and four hundred forty loopback GETs. Use a fresh container for
each mode. The delta-only and rollover switches are mutually exclusive.

### Reason partitions during same-name rollover

Use the same isolated deployment and compiled classes as the rollover
test. This is a separate deployment mode. Select one evidence matrix at
a time.

    ./test-validation-http.ps1 -ProviderDir PROVIDER_DIRECTORY -ServerLib EAR_LIBRARY_DIRECTORY -ReasonPartitions

Two signed replacement lists cover complementary subsets of revocation
reasons. The original issuer's complete list cannot provide the missing
reasons for the replacement, even if it says the leaf is clear. Neither
list ordering may hide an entry for the leaf or its CRL signer. Scoped
deltas include key compromise, CA compromise and cessation of operation.
The runner also serves identical copies and conflicting versions under
three distinct loopback URLs. Twenty deployed workers each check eighteen
SOAP responses and three HTTP GETs per request (360 decisions, 1080 GETs).

In the configured rollover mode, after signature verification the worker
compares the signed TBSCertList fields of numbered lists from the same
signing key, issuer name and encoded issuing distribution point. If the
same number and scope carry different content, the result is DONTVERIFY
with a conflict diagnostic, independent of which list arrived first.
The test includes complete and delta lists with the same number but
different signed content. This conservative rule rejects those pairs
even if an issuer can demonstrate equivalent status through a different
encoding. Duplicate identical signed content remains acceptable.
The comparison applies only to lists supplied together in one request.
It is not a persistent sequence cache. Unnumbered lists have no number
to compare and follow the original provider checks.
