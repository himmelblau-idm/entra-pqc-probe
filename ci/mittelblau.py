"""Run the production CLI against an isolated, real Mittelblau server."""
from collections import Counter
from contextlib import closing
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

import pexpect


def expectations(db):
    rows = db.execute("SELECT stage,profile,outcome,evidence FROM events ORDER BY id")
    joins, assertions, exchanges, errors = {}, {}, {}, {}
    attempts = []
    for stage, profile, outcome, evidence in rows:
        data = json.loads(evidence)
        if stage == "join attempt":
            attempts.append(profile)
        if outcome == "error":
            assert data.get("status") == 400, (stage, profile, data)
            assert json.loads(data["body"])["error"] == "invalid_grant", data
            errors[stage, profile] = data
        elif stage == "join":
            assert outcome == "certificate key matched"
            joins[profile] = data
        elif stage == "PRT issuance":
            assert data == {"alg": "RSA-OAEP", "enc": "A256GCM"}, (profile, data)
            assertions[profile] = data
        elif stage == "PRT v3 exchange":
            assert data["response"] == {"alg": "dir", "enc": "A256GCM"}, (profile, data)
            exchanges[profile] = data

    # This oracle is independent of production case generation. Mittelblau
    # checks any valid CSR, requires a 2048-bit RSA transport, and verifies RS256.
    rsa = ("RSA-2048", "RSA-3072", "RSA-4096")
    rsa_algs = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512")
    supported = dict.fromkeys(rsa, rsa_algs)
    supported.update({k: (a,) for k, a in [
        ("P-256", "ES256"), ("P-384", "ES384"), ("P-521", "ES512"),
        ("Ed25519", "Ed25519"), ("Ed448", "Ed448"),
        ("ML-DSA-44", "ML-DSA-44"), ("ML-DSA-65", "ML-DSA-65"), ("ML-DSA-87", "ML-DSA-87")]})
    transports = (*rsa, "P-256", "P-384", "P-521", "ML-KEM-768", "ML-KEM-1024")
    expected_attempts, expected_joins, expected_prts, expected_errors = [], set(), set(), set()
    for device, algorithms in supported.items():
        for csr in algorithms:
            for transport in transports:
                profile = f"device={device} csr={csr} transport={transport}"
                expected_attempts.append(profile)
                if transport != "RSA-2048":
                    expected_errors.add(("join", profile))
                    continue
                expected_joins.add(profile)
                for alg in algorithms:
                    case = f"{profile} assertion={alg}"
                    if alg == "RS256":
                        expected_prts.add(case)
                    else:
                        expected_errors.add(("PRT issuance", case))

    assert Counter(attempts) == Counter(expected_attempts), "incomplete or duplicated join plan"
    for observed, expected in [(joins, expected_joins), (assertions, expected_prts),
                               (exchanges, expected_prts), (errors, expected_errors)]:
        assert set(observed) == expected, (set(observed) - expected, expected - set(observed))
    print(f"{len(attempts)} join profiles, {len(joins)} certificates matched, "
          f"{len(exchanges)} PRT v3 exchanges, {len(errors)} expected server rejections", flush=True)


def version_expectations(db):
    # Independent of the production catalog. Several Mittelblau handlers
    # ignore a version selector while others reject it or advertise v2.
    expected = {}
    def group(sites, numbers, candidate, failed_control=None):
        for site in sites.split():
            for index, version in enumerate(numbers.split()):
                expected[f"{site}={version}"] = candidate if index else (failed_control or "control succeeded")
    hint = "accepted, version unconfirmed"
    group("oidc", "2.0 2.1 2.2 3.0", "different version advertised")
    group("jwks", "2.0 2.1 2.2 3.0", 404)
    group("graph-me", "1.0 1.1 1.2 2.0", 404)
    group("federation", "2.1 2.2 2.3 3.0", 404)
    group("drs-nonce oauth-nonce-path prt-issue-path hello-key legacy-authorize-path", "1.0 1.1 1.2 2.0", hint)
    group("drs-join prt-issue-windows oauth-refresh-path oauth-device-code-path", "2.0 2.1 2.2 3.0", hint)
    group("legacy-renew", "2.2 2.3 2.4 3.0", hint)
    group("legacy-sso-device legacy-sso-refresh", "2.0.1 2.0.2 2.1 3.0", hint)
    group("user-realm", "2.1 2.2 2.3 3.0", hint)
    group("drs-discovery", "1.9 1.10 1.11 2.0", hint)
    group("prt-exchange-protocol", "3.0 3.1 3.2 4.0", 400)
    group("prt-exchange-path", "2.0 2.1 2.2 3.0", 400)
    group("legacy-p2p-device", "2.0 2.1 2.2 3.0", 400, 400)
    group("legacy-p2p-user", "1.0 1.1 1.2 2.0", 400, 400)
    group("legacy-bearer", "2.2 2.3 2.4 3.0", 400, 400)
    group("legacy-sid-windows", "2.2 2.3 2.4 3.0", 404, 404)
    group("legacy-sid-payload", "1.0 1.1 1.2 2.0", 404, 404)
    rows = db.execute("SELECT profile,outcome,evidence FROM events WHERE stage='protocol version'").fetchall()
    assert Counter(row[0] for row in rows) == Counter(expected.keys()), "missing or duplicate version requests"
    for profile, outcome, evidence in rows:
        data = json.loads(evidence)
        actual = data.get("status") if outcome == "error" else outcome
        assert actual == expected[profile], (profile, expected[profile], outcome, data)
        if outcome == "different version advertised":
            assert data["declared"] == "2.0", data
    print(f"{len(rows)} protocol version observations matched Mittelblau expectations", flush=True)


def version_fields(root, tenant, domain):
    rows = [json.loads(line) for line in (root / "versions.jsonl").read_text().splitlines()]
    def fields(path):
        return [row["fields"] for row in rows if row["path"] == path]

    for path, numbers in [(f"/{domain}/Discover", "1.9 1.10 1.11 2.0"),
                          (f"/EnrollmentServer/nonce/{tenant}/", "1.0 1.1 1.2 2.0"),
                          ("/EnrollmentServer/device/", "2.0 2.1 2.2 3.0"),
                          ("/EnrollmentServer/key/", "1.0 1.1 1.2 2.0")]:
        assert {row["api-version"] for row in fields(path)} == set(numbers.split()), path

    for version in ("3.0", "3.1", "3.2", "4.0"):
        assert {"prt_protocol_version": version} in fields(f"/{tenant}/oauth2/v2.0/token")
    for version in ("2.0.1", "2.0.2", "2.1", "3.0"):
        for first, other in [("x-ms-devicecredential", "x-ms-refreshtokencredential"),
                             ("x-ms-refreshtokencredential", "x-ms-devicecredential")]:
            assert {first: version, other: "2.0.1"} in fields(f"/{tenant}/oauth2/authorize")
    for version in ("2.2", "2.3", "2.4", "3.0"):
        assert {"signed.version": "1.0", "windows_api_version": version} in fields(f"/{tenant}/sidtoname")
    for version in ("1.0", "1.1", "1.2", "2.0"):
        assert {"signed.version": version, "windows_api_version": "2.2"} in fields(f"/{tenant}/sidtoname")


def check_report(db, directory, terminal_path):
    run, status = db.execute("SELECT run,status FROM runs").fetchone()
    assert status == "Completed", status
    path = directory / f"entra-probe-{run}.md"
    assert terminal_path == str(path), terminal_path
    document = path.read_text()
    count, last = db.execute("SELECT count(*),max(id) FROM events WHERE run=?", (run,)).fetchone()
    assert f"**{count} observations**" in document
    assert document.count("\n### Event ") == count
    assert f"\n### Event {last}\n" in document


def main():
    binary = str(Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        subprocess.run([binary, "pki", directory], check=True)
        fixture = json.loads((root / "fixture.json").read_text())
        for hostname in fixture["hosts"]:
            addresses = {e[4][0] for e in socket.getaddrinfo(hostname, 443)}
            assert addresses == {"127.0.0.1"}, (hostname, addresses)
        env = dict(os.environ, SSL_CERT_FILE=str(root / "ca.pem"), NO_PROXY="*", no_proxy="*")
        server = subprocess.Popen([binary, "serve", directory])
        try:
            for _ in range(200):
                if server.poll() is not None:
                    raise RuntimeError("Mittelblau exited before it was ready")
                try:
                    with socket.create_connection(("127.0.0.1", 443), timeout=.2):
                        break
                except OSError:
                    time.sleep(.05)
            else:
                raise RuntimeError("Mittelblau never became ready")
            metadata_db = root / "oidc.sqlite"
            metadata = subprocess.run([sys.executable, "-m", "entra_probe", "run", "--suite", "metadata",
                                       "--tenant", fixture["tenant"], "--db", str(metadata_db)],
                                      env=env, capture_output=True, text=True)
            assert metadata.returncode == 2, "expected initial OIDC inventory"
            with closing(sqlite3.connect(metadata_db)) as db:
                check_report(db, root, metadata.stdout.strip())
                observed = db.execute("SELECT profile, evidence FROM events WHERE outcome='advertised'").fetchall()
                assert any(profile == "v2/id_token_signing_alg_values_supported"
                           and json.loads(evidence)["value"] == "RS256" for profile, evidence in observed)

            # The fixture's HTTPS front end is OpenSSL, independent of its
            # application-layer algorithms. Check a real verified TLS handshake.
            from entra_probe.discovery import handshake
            handshake("login.microsoftonline.com", "X25519", "TLS_AES_256_GCM_SHA384", ca_file=root / "ca.pem")
            for suite, extra in [("versions", ["--include-hello"]), ("broker", [])]:
                db_file = root / f"{suite}.sqlite"
                args = ["-m", "entra_probe", "run", "--suite", suite, "--interval", "0",
                        "--db", str(db_file), "--tenant", fixture["tenant"], "--username", fixture["user"], *extra]
                cli = pexpect.spawn(sys.executable, args, encoding="utf-8", env=env, timeout=900)
                try:
                    cli.logfile_read = sys.stdout
                    cli.expect_exact("Authentication code: ")
                    cli.sendline(fixture["tap"])
                    cli.expect(pexpect.EOF)
                    terminal_path = cli.before.strip().splitlines()[-1]
                finally:
                    cli.close()
                assert cli.exitstatus == 2, f"expected new observations, got exit {cli.exitstatus}"
                with closing(sqlite3.connect(db_file)) as db:
                    check_report(db, root, terminal_path)
                    if suite == "versions":
                        version_expectations(db)
                        version_fields(root, fixture["tenant"], fixture["domain"])
                    else:
                        expectations(db)
        finally:
            server.terminate()
            server.wait(timeout=10)


if __name__ == "__main__":
    main()
