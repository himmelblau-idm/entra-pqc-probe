import base64
import datetime
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

from entra_probe import broker, crypto, discovery
from entra_probe.report import Report, StopRun, load_run, review


def encoded(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def protected(alg, enc="A256GCM"):
    return encoded(json.dumps(dict(alg=alg, enc=enc)).encode())


class Crypto(unittest.TestCase):
    def test_each_csr_and_assertion(self):
        for device in crypto.DEVICES:
            key = crypto.generate(device)
            for alg in crypto.algorithms(device):
                with self.subTest(device=device, alg=alg):
                    request = x509.load_der_x509_csr(crypto.csr(key, alg))
                    self.assertTrue(request.is_signature_valid)
                    self.assertEqual(crypto.public_der(key.public_key()), crypto.public_der(request.public_key()))
                    data = b"protected.payload"
                    sig = crypto.sign(key, alg, data)
                    if isinstance(key, rsa.RSAPrivateKey):
                        md = crypto.DIGEST[alg[2:]]()
                        key.public_key().verify(sig, data, crypto.rsa_padding(alg, md), md)
                    elif isinstance(key, ec.EllipticCurvePrivateKey):
                        width = (key.key_size + 7) // 8
                        self.assertEqual(len(sig), width * 2)
                        der = utils.encode_dss_signature(int.from_bytes(sig[:width]), int.from_bytes(sig[width:]))
                        key.public_key().verify(der, data, ec.ECDSA(crypto.DIGEST[alg[2:]]()))
                    else:
                        key.public_key().verify(sig, data)
                        with self.assertRaises(InvalidSignature):
                            key.public_key().verify(sig, data + b"!")

    def test_cng_layouts(self):
        for name in crypto.TRANSPORTS:
            key = crypto.generate(name)
            blob = crypto.transport_blob(name, key)
            if name in crypto.RSA:
                self.assertEqual(blob[:4], b"RSA1")
                self.assertEqual(int.from_bytes(blob[4:8], "little"), key.key_size)
                self.assertEqual(int.from_bytes(blob[27:], "big"), key.public_key().public_numbers().n)
            elif name in crypto.CURVES:
                self.assertEqual(blob[8:], key.public_key().public_bytes(
                    serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)[1:])
            else:
                self.assertEqual(blob[:4], b"MLKP")
                label_len = int.from_bytes(blob[4:8], "little")
                self.assertEqual(blob[12:12+label_len].decode("utf-16-le"), name.split("-")[-1] + "\0")
                self.assertEqual(int.from_bytes(blob[8:12], "little"), len(blob[12+label_len:]))
                self.assertEqual(blob[12+label_len:], key.public_key().public_bytes_raw())

    def test_standard_ecdh_wrap(self):
        from cryptography.hazmat.primitives.keywrap import aes_key_wrap
        recipient, sender = crypto.generate("P-384"), crypto.generate("P-384")
        def epk(key):
            n = key.public_key().public_numbers()
            return dict(kty="EC", crv="P-384", x=encoded(n.x.to_bytes(48)), y=encoded(n.y.to_bytes(48)))
        h = {"alg": "ECDH-ES+A256KW", "enc": "A256GCM", "epk": epk(sender), "apu": encoded(b"A")}
        kek = crypto.ecdh_key(sender, dict(h, epk=epk(recipient)))
        secret = bytes(range(32))
        env = encoded(json.dumps(h).encode()) + "." + encoded(aes_key_wrap(kek, secret)) + "..."
        self.assertEqual(crypto.unwrap(env, recipient), secret)


class TestTenant:
    """Issues a real certificate and wraps a session key using the submitted public blob."""
    def __init__(self):
        self.ca = crypto.generate("RSA-2048")
        self.secret = bytes(range(32))
        self.reject = False
        self.unknown = False

    def join(self, name, csr, transport):
        req = x509.load_der_x509_csr(csr)
        assert req.is_signature_valid
        self.device = req.public_key()
        self.transport = rsa.RSAPublicNumbers(65537, int.from_bytes(transport[27:], "big")).public_key()
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(req.subject).issuer_name(req.subject)
                .public_key(self.device).serial_number(1).not_valid_before(now)
                .not_valid_after(now + datetime.timedelta(days=1)).sign(self.ca, hashes.SHA256()))
        return cert.public_bytes(serialization.Encoding.DER), "fixture-id"

    def issue(self, cert, alg, sign):
        sig = sign(b"test assertion")
        der = utils.encode_dss_signature(int.from_bytes(sig[:48]), int.from_bytes(sig[48:]))
        self.device.verify(der, b"test assertion", ec.ECDSA(hashes.SHA384()))
        if self.reject:
            raise RuntimeError(json.dumps({"status": 400, "body": '  {"note":"confidential tenant detail"}\n'}))
        wrap = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
        cipher = self.transport.encrypt(self.secret, wrap)
        alg = "future-wrap" if self.unknown else "RSA-OAEP-256"
        return SimpleNamespace(envelope=protected(alg) + "." + encoded(cipher) + "...")

    def exchange(self, prt, key, observe):
        assert key == self.secret
        observe(protected("dir"))


class Evidence(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.report = Report(Path(self.tmp.name) / "r.db", "test")
        self.addCleanup(self.report.db.close)
        self.tenant = TestTenant()
        self.cases = [("P-384", "ES384", "RSA-2048", ("ES384",))]

    def test_signature_and_session_key_used_in_successive_stages(self):
        broker.run(self.tenant, self.cases, self.report, 0)
        self.assertEqual(self.report.errors, 0)
        self.assertGreater(self.report.new, 0)
        count = self.report.new
        broker.run(self.tenant, self.cases, self.report, 0)
        self.assertEqual(self.report.new, count)
        self.assertEqual(self.report.db.execute("SELECT count(*) FROM events WHERE outcome='access token received'").fetchone()[0], 2)

    def test_unknown_wrap_is_reported_before_local_failure(self):
        self.tenant.unknown = True
        broker.run(self.tenant, self.cases, self.report, 0)
        records = self.report.db.execute("SELECT outcome,evidence FROM events").fetchall()
        self.assertTrue(any(o == "issued" and "future-wrap" in e for o, e in records))
        self.assertFalse(any(o == "access token received" for o, _ in records))
        self.assertEqual(self.report.errors, 1)

    def test_error_and_routine_evidence_reach_codex_verbatim(self):
        self.tenant.reject = True
        broker.run(self.tenant, self.cases, self.report, 0)
        reply = json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "Reviewed"}})
        with patch("entra_probe.report.subprocess.run", return_value=SimpleNamespace(stdout=reply)) as invoke:
            self.assertEqual(review(load_run(self.report.db, self.report.run).events), "Reviewed")
        batch = json.loads(invoke.call_args.kwargs["input"])
        self.assertTrue(any(e["outcome"] == "certificate key matched" for e in batch))
        self.assertEqual(batch[-1]["evidence"]["body"], '  {"note":"confidential tenant detail"}\n')
        self.assertTrue(invoke.call_args.kwargs["check"])

    def test_throttling_is_recorded_before_stopping(self):
        with self.assertRaises(StopRun):
            self.report.error("join", "p", RuntimeError('{"status":429,"body":"slow down","retry_after":"45"}'))
        self.assertEqual(self.report.errors, 1)

    def test_tls_incomplete_handshake_cannot_confirm_capability(self):
        with patch("entra_probe.discovery.subprocess.run", return_value=SimpleNamespace(returncode=0, stdout="", stderr="DONE")):
            with self.assertRaises(ValueError):
                discovery.handshake("localhost", "X25519", "TLS_AES_256_GCM_SHA384")
