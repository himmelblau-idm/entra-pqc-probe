# entra-pqc-probe

A manual Linux interoperability probe for Microsoft Entra ID. It joins test devices, requests a primary refresh token (PRT) using their device certificates, and tries to use the returned session key. It reports both classical and post-quantum changes. Separate suites check tenant discovery metadata and TLS.

## Build

Clone with submodules. Install a current Rust toolchain, Python 3.12 or later with development headers and venv, OpenSSL development headers, libudev development headers, pkg-config, a C compiler, Git and Make. The TLS suite uses the system openssl CLI. OpenSSL 3.5 or newer includes the ML-KEM TLS groups.

```sh
git clone --recurse-submodules https://github.com/himmelblau-idm/entra-pqc-probe.git
cd entra-pqc-probe
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
make build
```

The build applies the patches in `patches/` to disposable copies of the two pinned upstream trees. The native module uses libhimmelblau for broker authentication, discovery, DRS join, nonce acquisition, PRT issuance and the v3 exchange. The interactive login uses the FIDO handler from msal_example. The probe uses software keys to exercise types outside the TPM provider's interface. hsm-crypto and compact-jwt handle the broker's v3 response path.

## Run

Preview the matrix locally, then run the RSA control in a test tenant with an account permitted to join devices. Supply the tenant GUID and the account's UPN.

```sh
python -m entra_probe plan
python -m entra_probe run --suite broker --tenant "$TENANT_ID" --username "$UPN" \
    --device RSA-2048 --csr RS256 --transport RSA-2048 --assertion RS256
```

To try an ML-DSA device key against the known RSA transport, or to run all suites and review the results with Codex:

```sh
python -m entra_probe run --suite broker --tenant "$TENANT_ID" --username "$UPN" \
    --device ML-DSA-65 --transport RSA-2048
python -m entra_probe run --tenant "$TENANT_ID" --username "$UPN" --codex
```

An unrestricted broker run attempts **208 joins** and up to **928 device assertions**. Each accepted join creates a directory device. The database records its unique `pqc-probe-…` name before sending the request and its device ID on issuance, so you can reconcile and remove test devices afterward. Keys are ephemeral. Use `--start` and `--limit` with both `plan` and `run` to select the same slice when working within a device quota. The sequence starts with the control and first exercises single-role changes. Each accepted join is reused across all compatible assertion signatures. Runs are sequential and stop on throttling, HTTP authorization failures, or a server outage.

| Stage | Inputs or evidence |
| --- | --- |
| Device certificate | RSA-2048/3072/4096 with PKCS#1 v1.5 or PSS and SHA-256/384/512, P-256/384/521 with ECDSA, Ed25519, Ed448, ML-DSA-44/65/87. A returned certificate must contain the submitted public key. The issuer's signature OID is recorded separately. |
| Transport registration | Independent CNG public blobs for RSA-2048/3072/4096, ECDH P-256/384/521 and ML-KEM-768/1024. A successful join establishes that the request was accepted. |
| Device proof and PRT session | The certificate's key signs a fresh libhimmelblau PRT request for each compatible JOSE algorithm. The probe records the server-selected session JWE `alg` and `enc` before trying to unwrap the encrypted key. |
| Session use | For A256GCM envelopes, the client implements RSA-OAEP with SHA-1/256/384/512 and ECDH-ES or ECDH-ES+A256KW. It verifies possession through the broker's HS256 v3 exchange and records the response envelope and successful access-token receipt separately. A new ML-KEM envelope is reported as a lead until its wire format can be implemented and verified. |
| TLS 1.3 | One key-exchange group and cipher suite per certificate-verified handshake against login, device registration, Graph and Intune enrollment. Classical, standalone ML-KEM and hybrid groups are included. |
| OIDC | The tenant's v1 and v2 discovery documents are checked for advertised algorithm lists, PKCE methods and capabilities such as KDF versions. |

The broker does not have a negotiation field to request every conceivable session wrapper or response cipher. Those fields are observed on real responses, and an unfamiliar identifier remains reportable even if the local decoder rejects it. The initial matrix covers device join and PRT v3. Hello provisioning, PRT v2 renewal, and Intune application-layer crypto are outside this matrix.

## Protocol versions

The default run includes the version suite. To preview or run it independently:

```sh
python -m entra_probe plan --suite versions
python -m entra_probe run --suite versions --tenant "$TENANT_ID" --username "$UPN"
```

Each operation sends its current version as a control, followed by three numeric successors. For example, discovery tests `1.9 → 1.10, 1.11, 2.0`, the Windows API bearer exchange tests `2.2 → 2.3, 2.4, 3.0`, and the PRT exchange tests `3.0 → 3.1, 3.2, 4.0`. A three-part version such as `2.0.1` gets a patch, minor and major increment. The offline plan shows library defaults. Join, DRS nonce and Hello use the tenant's advertised service version as their starting point when available. The suite changes one version input per experiment and holds the cryptographic profile at RSA-2048/RS256.

| Operations | Version input |
| --- | --- |
| OIDC metadata, signing keys, Office federation discovery, Graph `/me` | Version in the URL path |
| User realm, DRS discovery, nonce and join | `api-version` query parameter |
| OAuth refresh, device authorization, nonce, broker issuance, signed authorization and exchange | OAuth endpoint path, including the unversioned v1 control where applicable. Device authorization stops when the code is issued. |
| PRT issuance, v2 bearer exchange, renewal, device and user P2P certificates | `windows_api_version` form field |
| PRT v3 exchange | `prt_protocol_version` form field, with a real signed request and access-token validation |
| Legacy browser SSO and SID resolution | Signed refresh-token and device credential `windows_api_version` claims, SID lookup's signed `version` claim and outer `windows_api_version` |
| Hello key registration (`--include-hello`) | Discovered key service `api-version` |
| Intune (`--include-intune`) | Graph service endpoint discovery path and enrollment, details, status, policies and device-state `api-version` queries |

A version-only run can join up to five Entra devices, four through the join matrix and one for the sealed-PRT workflows. Names and returned IDs are recorded for cleanup. Add `--include-hello` to register a disposable Hello public key. Add `--include-intune` to enroll up to four Intune devices, then exercise check-in against the control enrollment using the Linux broker identity and the tenant's service endpoints. Both switches also work with `plan --suite versions` and `run --suite all`.

An OIDC document can be served from a new URL while still advertising the old issuer and token endpoint. The report records that alias. A valid response to a newer input with no independent version declaration appears in the report as **accepted, version unconfirmed**. Explicit service advertisements have their own findings. Version tests use the existing message formats, so a rejection cannot exclude a newer protocol that requires different messages, keys or grants. A failed control is recorded and independent candidates are still attempted. Operations requiring a control certificate, PRT or Intune device use that control's artifacts.

## Evidence and Codex review

Each run writes one Markdown file beside the SQLite database and prints its absolute path to stdout. Interactive authentication prompts still appear in the terminal. The default filename is `entra-probe-<run-uuid>.md`. Use `--output PATH` to choose a different file. Reports contain the original evidence, including server responses, and are created with owner-only permissions.

The report shows collection status, first-seen findings, changes in DRS advertisements, verified TLS handshakes, protocol-version outcomes and grouped diagnostics. Event references lead to the full evidence appendix. Each observation is also committed to SQLite as it arrives. The report includes the observations collected before a stop or interruption. Exit 0 means collection completed with no new findings, 2 means it completed with new findings, and 1 indicates a stopped run or a reporting or review error.

Generate a report from an existing run without repeating measurements:

```sh
python -m entra_probe report --run "$RUN_ID" --db probe.sqlite
```

To include a single Codex assessment, use `run --codex` during collection or `review` afterward:

```sh
python -m entra_probe review --run "$RUN_ID" --db probe.sqlite --output assessment.md
```

Review requires a signed-in Codex CLI supporting `codex exec --json --ephemeral --ignore-user-config`. Every recorded observation, including routine results and original error bodies, is passed without redaction. Large runs are reviewed in batches and synthesized into one assessment. A failed review leaves the evidence report available. Older databases can be reported on directly. Their completion status and historical first-seen counts are marked unavailable.

## Tests

`make test` builds the patched dependencies and runs the offline tests. GitHub Actions also builds the probe and a pinned Mittelblau test server, then tests OIDC metadata, checks a verified TLS handshake, and runs the normal CLI through interactive fixture login and the full broker matrix in a container with loopback networking only. CI checks individual server rejections, successful joins and encrypted PRT v3 exchanges. A failed login, local provider error or missing case fails the job. CI also checks the outcomes of 100 version cases against Mittelblau, including catch-all routes and the rejected PRT 4.0 request. A test-only fixture observer checks the version values actually received in query strings, forms and signed credentials. A separate loopback receiver checks the five Intune operations, including the normal defaults after the overrides. The server's accepted CSR algorithms, transport key formats and permitted PRT signatures are asserted independently.

Protocol references include [MS-DVRJ](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dvrj/fbac29b8-92dd-4757-8fd9-c004b9efb6e3), [MS-OAPXBC session-key response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-oapxbc/d3f8893c-a715-412a-97d1-5ffed2c3b3d5), [CNG ML-KEM public blobs](https://learn.microsoft.com/en-us/windows/win32/seccng/bcrypt/ns-bcrypt-bcrypt_mlkem_key_blob) and the [IANA JOSE registry](https://www.iana.org/assignments/jose/jose.xhtml).
