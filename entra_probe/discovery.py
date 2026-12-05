import itertools
import json
import subprocess
import time
import urllib.error
import urllib.request

HOSTS = ("login.microsoftonline.com", "enterpriseregistration.windows.net", "graph.microsoft.com",
         "enrollment.manage.microsoft.com")
GROUPS = ("X25519", "P-384", "P-521", "X448", "X25519MLKEM768", "SecP256r1MLKEM768",
          "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024")
CIPHERS = ("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256")


def metadata(tenant, report):
    for version, path in (("v1", ""), ("v2", "/v2.0")):
        url = f"https://login.microsoftonline.com/{tenant}{path}/.well-known/openid-configuration"
        try:
            with urllib.request.urlopen(url, timeout=20) as response:
                doc = json.load(response)
            for field, values in doc.items():
                if not isinstance(values, list) or not ("alg" in field or field in ("capabilities", "code_challenge_methods_supported")):
                    continue
                for value in values:
                    if isinstance(value, str):
                        report.event("OIDC metadata", f"{version}/{field}", "advertised", {"value": value},
                                     alert="NEW ADVERTISED CAPABILITY", identity=value)
        except urllib.error.HTTPError as exc:
            report.error("OIDC metadata", version, RuntimeError(json.dumps({
                "status": exc.code, "body": exc.read().decode(errors="replace"), "retry_after": exc.headers.get("Retry-After")})))
        except (OSError, ValueError) as exc:
            report.error("OIDC metadata", version, exc)


def handshake(host, group, cipher, port=443, ca_file=None):
    args = ["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host,
            "-verify_hostname", host, "-verify_return_error", "-tls1_3", "-groups", group,
            "-ciphersuites", cipher, "-brief"]
    if ca_file:
        args.extend(["-CAfile", str(ca_file)])
    result = subprocess.run(args, input="", text=True, capture_output=True, timeout=15)
    output = result.stdout + result.stderr
    # Only one group and one cipher were offered. s_client can exit 0 on EOF.
    if (result.returncode or "Protocol version: TLSv1.3" not in output or
            f"Ciphersuite: {cipher}" not in output or "Verification: OK" not in output):
        raise ValueError(output or f"OpenSSL exited {result.returncode}")
    return output


def tls(report, interval):
    for host, group, cipher in itertools.product(HOSTS, GROUPS, CIPHERS):
        profile = f"{host} {group} {cipher}"
        try:
            time.sleep(interval)
            evidence = handshake(host, group, cipher)
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            report.error("TLS 1.3", profile, exc)
        else:
            report.event("TLS 1.3", profile, "negotiated", {"openssl": evidence},
                         alert="NEW NEGOTIATED TLS CAPABILITY")
