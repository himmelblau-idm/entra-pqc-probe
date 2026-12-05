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
                                       "--tenant", fixture["tenant"], "--db", str(metadata_db)], env=env)
            assert metadata.returncode == 2, "expected initial OIDC inventory"
            with closing(sqlite3.connect(metadata_db)) as db:
                observed = db.execute("SELECT profile, evidence FROM events WHERE outcome='advertised'").fetchall()
                assert any(profile == "v2/id_token_signing_alg_values_supported"
                           and json.loads(evidence)["value"] == "RS256" for profile, evidence in observed)

            # The fixture's HTTPS front end is OpenSSL, independent of its
            # application-layer algorithms. Check a real verified TLS handshake.
            from entra_probe.discovery import handshake
            handshake("login.microsoftonline.com", "X25519", "TLS_AES_256_GCM_SHA384", ca_file=root / "ca.pem")
            db_file = root / "run.sqlite"
            args = ["-m", "entra_probe", "run", "--suite", "broker", "--interval", "0",
                    "--db", str(db_file), "--tenant", fixture["tenant"], "--username", fixture["user"]]
            cli = pexpect.spawn(sys.executable, args, encoding="utf-8", env=env, timeout=900)
            try:
                cli.logfile_read = sys.stdout
                cli.expect_exact("Authentication code: ")
                cli.sendline(fixture["tap"])
                cli.expect(pexpect.EOF)
            finally:
                cli.close()
            assert cli.exitstatus == 2, f"expected new observations, got exit {cli.exitstatus}"
            with closing(sqlite3.connect(db_file)) as db:
                expectations(db)
        finally:
            server.terminate()
            server.wait(timeout=10)


if __name__ == "__main__":
    main()
