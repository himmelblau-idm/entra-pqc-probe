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

An unrestricted broker run attempts **208 joins** and up to **928 device assertions**. Each accepted join creates a directory device. The log records its unique `pqc-probe-…` name before sending the request and its device ID on issuance, so you can reconcile and remove test devices afterward. Keys are ephemeral. Use `--start` and `--limit` with both `plan` and `run` to select the same slice when working within a device quota. The sequence starts with the control and first exercises single-role changes. Each accepted join is reused across all compatible assertion signatures. Runs are sequential and stop on throttling, HTTP authorization failures, or a server outage.

| Stage | Inputs or evidence |
| --- | --- |
| Device certificate | RSA-2048/3072/4096 with PKCS#1 v1.5 or PSS and SHA-256/384/512, P-256/384/521 with ECDSA, Ed25519, Ed448, ML-DSA-44/65/87. A returned certificate must contain the submitted public key. The issuer's signature OID is recorded separately. |
| Transport registration | Independent CNG public blobs for RSA-2048/3072/4096, ECDH P-256/384/521 and ML-KEM-768/1024. A successful join establishes that the request was accepted. |
| Device proof and PRT session | The certificate's key signs a fresh libhimmelblau PRT request for each compatible JOSE algorithm. The probe records the server-selected session JWE `alg` and `enc` before trying to unwrap the encrypted key. |
| Session use | For A256GCM envelopes, the client implements RSA-OAEP with SHA-1/256/384/512 and ECDH-ES or ECDH-ES+A256KW. It verifies possession through the broker's HS256 v3 exchange and records the response envelope and successful access-token receipt separately. A new ML-KEM envelope is reported as a lead until its wire format can be implemented and verified. |
| TLS 1.3 | One key-exchange group and cipher suite per certificate-verified handshake against login, device registration, Graph and Intune enrollment. Classical, standalone ML-KEM and hybrid groups are included. |
| OIDC | The tenant's v1 and v2 discovery documents are checked for advertised algorithm lists, PKCE methods and capabilities such as KDF versions. |

The broker does not have a negotiation field to request every conceivable session wrapper or response cipher. Those fields are observed on real responses, and an unfamiliar identifier remains reportable even if the local decoder rejects it. The initial matrix covers device join and PRT v3. Hello provisioning, PRT v2 renewal, and Intune application-layer crypto are outside this matrix.

## Evidence and Codex review

The runner prints first-seen findings at CRITICAL level and commits each event to SQLite (`probe.sqlite` by default). Repeated observations remain in the event history. The tenant, case, stage, and evidence identifier determine whether an alert is new. First-run TLS and OIDC findings establish a local inventory. An advertised algorithm, an unfamiliar server response, and an end-to-end PRT exchange are reported as distinct outcomes.

DRS join and broker nonce, issuance and v3 HTTP errors retain status and original diagnostic text. New diagnostics are flagged even if they contain no recognizable algorithm name. The run UUID is printed at startup. Exit 0 means the run completed without a new finding, 2 means it completed with new findings (including diagnostics), and 1 means it stopped early. Consult the individual outcomes for failures on repeat runs.

```sh
python -m entra_probe review --run "$RUN_ID" --db probe.sqlite
```

Review requires a signed-in Codex CLI supporting `codex exec --ephemeral --ignore-user-config`. It passes every recorded observation, including routine results and the original recorded error bodies, without redaction. It runs after collection. Its analysis is printed to the terminal. The output never feeds back into the request matrix.

## Tests

`make test` builds the patched dependencies and runs the offline tests. GitHub Actions also builds the probe and a pinned Mittelblau test server, then tests OIDC metadata, checks a verified TLS handshake, and runs the normal CLI through interactive fixture login and the full broker matrix in a container with loopback networking only. CI checks individual server rejections, successful joins and encrypted PRT v3 exchanges. A failed login, local provider error or missing case fails the job. The server's accepted CSR algorithms, transport key formats and permitted PRT signatures are asserted independently.

Protocol references include [MS-DVRJ](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dvrj/fbac29b8-92dd-4757-8fd9-c004b9efb6e3), [MS-OAPXBC session-key response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-oapxbc/d3f8893c-a715-412a-97d1-5ffed2c3b3d5), [CNG ML-KEM public blobs](https://learn.microsoft.com/en-us/windows/win32/seccng/bcrypt/ns-bcrypt-bcrypt_mlkem_key_blob) and the [IANA JOSE registry](https://www.iana.org/assignments/jose/jose.xhtml).
