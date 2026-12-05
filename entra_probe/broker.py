import logging
import time
import uuid
from itertools import product

from cryptography import x509

from . import crypto


def matrix(devices, transports, csr_alg=None, assertion=None):
    cases = []
    for device, transport in product(dict.fromkeys(devices), dict.fromkeys(transports)):
        allowed = crypto.algorithms(device)
        signatures = tuple(a for a in allowed if assertion is None or a == assertion)
        for csr in allowed:
            if signatures and (csr_alg is None or csr_alg == csr):
                cases.append((device, csr, transport, signatures))
    # Learn the effect of changing one key role before trying interactions.
    # A tenant with a low device quota should still reach PQ candidates early.
    def changed_roles(case):
        device, csr, transport, _ = case
        return sum((device != "RSA-2048", csr != crypto.algorithms(device)[0], transport != "RSA-2048"))
    return sorted(cases, key=changed_roles)


def run(session, cases, report, interval):
    for device, csr_alg, transport, signatures in cases:
        profile = f"device={device} csr={csr_alg} transport={transport}"
        stage = "key generation"
        try:
            device_key, transport_key = crypto.generate(device), crypto.generate(transport)
            request = crypto.csr(device_key, csr_alg)
            blob = crypto.transport_blob(transport, transport_key)
            name = f"pqc-probe-{uuid.uuid4().hex[:12]}"
            report.event("join attempt", profile, "started", {"device_name": name})
            time.sleep(interval)
            stage = "join"
            cert_der, device_id = session.join(name, request, blob)
            report.event("joined device", profile, "issued", {"device_name": name, "device_id": device_id})
            logging.info("Joined %s (device ID %s)", name, device_id)
            cert = x509.load_der_x509_certificate(bytes(cert_der))
            if crypto.public_der(cert.public_key()) != crypto.public_der(device_key.public_key()):
                raise ValueError("issued certificate contains a different public key")
            baseline = (device, csr_alg, transport) == ("RSA-2048", "RS256", "RSA-2048")
            issuer_alg = cert.signature_algorithm_oid.dotted_string
            report.event(stage, profile, "certificate key matched", {"issuer_signature_oid": issuer_alg},
                         alert=None if baseline and issuer_alg == "1.2.840.113549.1.1.11" else "NEW JOIN PROFILE ACCEPTED",
                         identity=issuer_alg)
        except Exception as exc:
            report.error(stage, profile, exc)
            continue

        for alg in signatures:
            case = f"{profile} assertion={alg}"
            stage = "PRT issuance"
            try:
                time.sleep(interval)
                prt = session.issue(bytes(cert_der), alg, lambda data: crypto.sign(device_key, alg, data))
                envelope = prt.envelope
                if not envelope:
                    raise ValueError("PRT response missing session_key_jwe")
                protected = crypto.header(envelope.split(".", 1)[0])
                label = f"{protected['alg']}/{protected['enc']}"
                report.event(stage, case, "issued", {"alg": protected["alg"], "enc": protected["enc"]},
                             alert=None if baseline and alg == "RS256" and label == "RSA-OAEP/A256GCM"
                             else "NEW PRT ISSUANCE OR ENVELOPE", identity=label)
                stage = "session key unwrap"
                key = crypto.unwrap(envelope, transport_key)
                report.event(stage, case, "unwrapped", {"envelope": label}, identity=label)
                stage = "PRT v3 exchange"
                response = {}
                def observe(encoded):
                    h = crypto.header(encoded)
                    response.update(alg=h["alg"], enc=h["enc"])
                    suite = f"{h['alg']}/{h['enc']}"
                    report.event("PRT v3 response header", case, "observed", response,
                                 alert=None if suite == "dir/A256GCM" else "NEW SERVER ENVELOPE", identity=suite)
                time.sleep(interval)
                session.exchange(prt, key, observe)
                result = f"{label} -> " + (f"{response['alg']}/{response['enc']}" if response else "JSON")
                report.event(stage, case, "access token received", {"response": response or "JSON"},
                             alert=None if baseline and alg == "RS256" and label == "RSA-OAEP/A256GCM"
                             else "CONFIRMED NEW PRT CAPABILITY", identity=result)
            except Exception as exc:
                report.error(stage, case, exc)
