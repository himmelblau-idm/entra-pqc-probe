"""Provider-backed PKCS#10, CNG public blobs and JOSE encodings."""
import base64
import json
import struct

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, mldsa, mlkem, padding, rsa, utils
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap

DIGEST = {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}
RSA = ("RSA-2048", "RSA-3072", "RSA-4096")
CURVES = {"P-256": ec.SECP256R1, "P-384": ec.SECP384R1, "P-521": ec.SECP521R1}
DSA = {"ML-DSA-44": mldsa.MLDSA44PrivateKey, "ML-DSA-65": mldsa.MLDSA65PrivateKey,
       "ML-DSA-87": mldsa.MLDSA87PrivateKey}
KEM = {"ML-KEM-768": mlkem.MLKEM768PrivateKey, "ML-KEM-1024": mlkem.MLKEM1024PrivateKey}
ED = {"Ed25519": ed25519.Ed25519PrivateKey, "Ed448": ed448.Ed448PrivateKey}
DEVICES = (*RSA, *CURVES, *ED, *DSA)
TRANSPORTS = (*RSA, *CURVES, *KEM)
CSR_CN = "7E980AD9-B86D-4306-9425-9AC066FB014A"


def algorithms(device):
    if device in RSA:
        return tuple(f"{family}{size}" for family in ("RS", "PS") for size in DIGEST)
    if device in CURVES:
        return ({"P-256": "ES256", "P-384": "ES384", "P-521": "ES512"}[device],)
    return (device,)


def generate(name):
    if name in RSA:
        return rsa.generate_private_key(65537, int(name.split("-")[1]))
    if name in CURVES:
        return ec.generate_private_key(CURVES[name]())
    return (ED | DSA | KEM)[name].generate()


def rsa_padding(alg, digest):
    if alg.startswith("PS"):
        return padding.PSS(mgf=padding.MGF1(digest), salt_length=digest.digest_size)
    return padding.PKCS1v15()


def csr(key, alg):
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, CSR_CN)]))
    if isinstance(key, rsa.RSAPrivateKey):
        digest = DIGEST[alg[2:]]()
        request = builder.sign(key, digest, rsa_padding=rsa_padding(alg, digest))
    elif isinstance(key, ec.EllipticCurvePrivateKey):
        request = builder.sign(key, DIGEST[alg[2:]]())
    else:
        request = builder.sign(key, None)
    return request.public_bytes(serialization.Encoding.DER)


def sign(key, alg, data):
    if isinstance(key, rsa.RSAPrivateKey):
        digest = DIGEST[alg[2:]]()
        return key.sign(data, rsa_padding(alg, digest), digest)
    if isinstance(key, ec.EllipticCurvePrivateKey):
        signature = key.sign(data, ec.ECDSA(DIGEST[alg[2:]]()))
        width = (key.key_size + 7) // 8
        return b"".join(n.to_bytes(width, "big") for n in utils.decode_dss_signature(signature))
    return key.sign(data)


def public_der(key):
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def transport_blob(name, key):
    pub = key.public_key()
    if name in RSA:
        nums = pub.public_numbers()
        exponent = nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")
        modulus = nums.n.to_bytes((key.key_size + 7) // 8, "big")
        return struct.pack("<4s5I", b"RSA1", key.key_size, len(exponent), len(modulus), 0, 0) + exponent + modulus
    if name in CURVES:
        point = pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        magic = {"P-256": b"ECK1", "P-384": b"ECK3", "P-521": b"ECK5"}[name]
        return struct.pack("<4sI", magic, (key.key_size + 7) // 8) + point[1:]
    param = (name.split("-")[-1] + "\0").encode("utf-16-le")
    material = pub.public_bytes_raw()
    return struct.pack("<4sII", b"MLKP", len(param), len(material)) + param + material


def unb64(value):
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


def header(encoded):
    value = json.loads(unb64(encoded))
    if not isinstance(value, dict) or not all(isinstance(value.get(k), str) and value[k] for k in ("alg", "enc")):
        raise ValueError("incomplete protected JWE header")
    return value


def ecdh_key(key, h):
    pub = h["epk"]
    curves = {c().name: n for n, c in CURVES.items()}
    if pub["kty"] != "EC" or pub["crv"] != curves[key.curve.name]:
        raise ValueError("unexpected ECDH peer key")
    point = ec.EllipticCurvePublicNumbers(int.from_bytes(unb64(pub["x"]), "big"),
                                          int.from_bytes(unb64(pub["y"]), "big"), key.curve).public_key()
    def field(data):
        return struct.pack(">I", len(data)) + data
    alg_id = h["enc"] if h["alg"] == "ECDH-ES" else h["alg"]
    info = field(alg_id.encode()) + field(unb64(h.get("apu", ""))) + field(unb64(h.get("apv", "")))
    return ConcatKDFHash(hashes.SHA256(), 32, info + struct.pack(">I", 256)).derive(key.exchange(ec.ECDH(), point))


def unwrap(envelope, key):
    protected, encrypted, _iv, _ciphertext, _tag = envelope.split(".")
    h = header(protected)
    alg = h["alg"]
    if h.get("crit") or h.get("zip") or h["enc"] != "A256GCM":
        raise NotImplementedError("unimplemented JWE profile")
    if alg in ("RSA-OAEP", "RSA-OAEP-256", "RSA-OAEP-384", "RSA-OAEP-512") and isinstance(key, rsa.RSAPrivateKey):
        digest = hashes.SHA1() if alg == "RSA-OAEP" else DIGEST[alg.rsplit("-", 1)[1]]()
        cek = key.decrypt(unb64(encrypted), padding.OAEP(padding.MGF1(digest), digest, None))
    elif alg in ("ECDH-ES", "ECDH-ES+A256KW") and isinstance(key, ec.EllipticCurvePrivateKey):
        cek = ecdh_key(key, h)
        if alg == "ECDH-ES+A256KW":
            cek = aes_key_unwrap(cek, unb64(encrypted))
        elif encrypted:
            raise ValueError("unexpected encrypted key in ECDH-ES")
    else:
        raise NotImplementedError("no implemented key agreement for this wire profile")
    # MS-OAPXBC uses the JWE encrypted-key field as the session key, even if
    # the server also supplied an IV or an encrypted payload. The subsequent
    # authenticated exchange verifies possession of that key.
    if alg.startswith("RSA-OAEP"):
        cek = cek[:32]
    if len(cek) != 32:
        raise ValueError("unexpected session key length")
    return cek
