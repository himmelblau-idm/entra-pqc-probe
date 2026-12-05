"""Measure one wire selector at a time with the ordinary cryptographic profile."""
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from urllib import error, parse, request

from cryptography import x509

from . import crypto

# Operations sharing a selector can have different server implementations.
# Keep an independent control and history for each.
DEFAULTS = {
    "oidc": "2.0", "jwks": "2.0", "federation": "2.1", "user-realm": "2.1",
    "drs-discovery": "1.9", "drs-nonce": "1.0", "drs-join": "2.0",
    "oauth-device-code-path": "2.0", "legacy-authorize-path": "1.0",
    "oauth-refresh-path": "2.0", "oauth-nonce-path": "1.0",
    "prt-issue-windows": "2.0", "prt-issue-path": "1.0",
    "prt-exchange-protocol": "3.0", "prt-exchange-path": "2.0",
    "legacy-p2p-device": "2.0", "legacy-p2p-user": "1.0", "legacy-bearer": "2.2",
    "legacy-renew": "2.2", "legacy-sid-windows": "2.2", "legacy-sid-payload": "1.0",
    "legacy-sso-device": "2.0.1", "legacy-sso-refresh": "2.0.1",
    "graph-me": "1.0", "hello-key": "1.0", "intune-endpoints": "1.0", "intune-enroll": "1.0",
    "intune-details": "1.0", "intune-status": "1.0", "intune-policies": "1.0",
    "intune-state": "16.4",
}
SERVICES = {"drs-discovery": "ServicesService", "drs-join": "DeviceJoinService",
            "drs-nonce": "NonceService", "hello-key": "KeyProvisioningService"}
STAGE = "protocol version"
VERSION = re.compile(r"[0-9]{1,4}\.[0-9]{1,4}(?:\.[0-9]{1,4})?")


def candidates(baseline):
    if not VERSION.fullmatch(baseline):
        raise ValueError(f"cannot generate numeric successors for {baseline!r}")
    major, minor, *patch = map(int, baseline.split("."))
    if patch:
        return (f"{major}.{minor}.{patch[0] + 1}", f"{major}.{minor + 1}", f"{major + 1}.0")
    return (f"{major}.{minor + 1}", f"{major}.{minor + 2}", f"{major + 1}.0")


@dataclass
class Result:
    evidence: dict = field(default_factory=dict)
    # Only an independent service declaration on the response can identify a version.
    declared: str | None = None


def series(report, interval, site, baseline, send, after_control=None):
    control = None
    try:
        versions = (baseline, *candidates(baseline))
    except ValueError as exc:
        report.error(STAGE, site, exc)
        return
    for version in versions:
        profile = f"{site}={version}"
        time.sleep(interval)
        try:
            result = send(version)
        except Exception as exc:
            report.error(STAGE, profile, exc)
            continue
        evidence = dict(result.evidence, requested=version, baseline=baseline)
        if version != baseline:
            evidence["control_succeeded"] = control is not None
        if result.declared:
            evidence["declared"] = result.declared
        if version == baseline:
            control = result
            outcome, alert = "control succeeded", None
        elif result.declared == version:
            outcome, alert = "version advertised", "NEW ADVERTISED PROTOCOL VERSION"
        elif result.declared:
            outcome, alert = "different version advertised", None
        else:
            outcome, alert = "accepted, version unconfirmed", "INVESTIGATE ACCEPTED VERSION INPUT"
        report.event(STAGE, profile, outcome, evidence, alert=alert, identity=result.declared or "")
        if result.declared and result.declared != version and VERSION.fullmatch(result.declared):
            if tuple(map(int, result.declared.split("."))) > tuple(map(int, baseline.split("."))):
                report.event("advertised protocol version", site, "advertised",
                             {"requested": version, "advertised": result.declared},
                             alert="NEW ADVERTISED PROTOCOL VERSION", identity=result.declared)
        if version == baseline and after_control is not None:
            after_control()
    return control


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def get_json(url, token=None):
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        with request.build_opener(NoRedirect).open(request.Request(url, headers=headers), timeout=20) as resp:
            body = resp.read().decode(errors="replace")
            status = resp.status
    except error.HTTPError as exc:
        with exc:
            raise RuntimeError(json.dumps({"status": exc.code, "body": exc.read().decode(errors="replace"),
                                           "retry_after": exc.headers.get("Retry-After")})) from exc
    try:
        doc = json.loads(body)
        if not isinstance(doc, dict):
            raise ValueError("expected an object")
    except ValueError as exc:
        raise RuntimeError(json.dumps({"status": status, "body": body, "reason": str(exc)})) from exc
    return doc


def document(site, version, tenant, username, token=None):
    login = f"https://login.microsoftonline.com/{tenant}"
    domain = username.rsplit("@", 1)[1]
    if site == "oidc":
        doc = get_json(f"{login}/v{version}/.well-known/openid-configuration")
        issuer, endpoint = doc.get("issuer"), doc.get("token_endpoint")
        if not isinstance(issuer, str) or not isinstance(endpoint, str) or not doc.get("jwks_uri"):
            raise ValueError(f"incomplete OIDC discovery document: {doc}")
        # A catch-all can serve the v2 document at every requested path.
        def route_version(url, pattern):
            parts = parse.urlsplit(url)
            match = re.fullmatch(pattern, parts.path, re.IGNORECASE)
            if parts.scheme == "https" and parts.netloc == "login.microsoftonline.com" and match:
                return match[1]
        issuer_version = route_version(issuer, rf"/{re.escape(tenant)}/v([0-9.]+)")
        endpoint_version = route_version(endpoint, rf"/{re.escape(tenant)}/oauth2/v([0-9.]+)/token")
        declared = issuer_version if issuer_version == endpoint_version else None
        return Result({"issuer": issuer, "token_endpoint": endpoint, "jwks_uri": doc["jwks_uri"]}, declared)
    if site == "jwks":
        doc = get_json(f"{login}/discovery/v{version}/keys")
        keys = doc.get("keys")
        if isinstance(keys, list) and keys and all(isinstance(k, dict) and k.get("kty") for k in keys):
            return Result({"key_types": sorted({k["kty"] for k in keys})})
    elif site == "federation":
        url = f"https://odc.officeapps.live.com/odc/v{version}/federationProvider"
        doc = get_json(url + "?" + parse.urlencode({"domain": domain}))
        if doc.get("tenantId", "").lower() == tenant and doc.get("authority_host") and doc.get("graph"):
            return Result({"tenant": tenant, "authority_host": doc["authority_host"]})
    elif site == "user-realm":
        url = "https://login.microsoftonline.com/common/userrealm/" + parse.quote(username, safe="")
        doc = get_json(url + "?" + parse.urlencode({"api-version": version}))
        if doc.get("account_type") or doc.get("NameSpaceType"):
            return Result({"account_type": doc.get("account_type") or doc["NameSpaceType"]})
    elif site == "intune-endpoints":
        path = "servicePrincipals/appId=0000000a-0000-0000-c000-000000000000/endpoints"
        doc = get_json(f"https://graph.microsoft.com/v{version}/{path}", token)
        if isinstance(doc.get("value"), list) and any(e.get("providerName") and e.get("uri") for e in doc["value"]):
            context = doc.get("@odata.context", "")
            match = re.fullmatch(r"https://graph\.microsoft\.com/v([0-9.]+)/\$metadata(?:#.*)?", context)
            return Result({"endpoints": doc["value"]}, match[1] if match else None)
    elif site == "graph-me":
        doc = get_json(f"https://graph.microsoft.com/v{version}/me?$select=id", token)
        if doc.get("id"):
            context = doc.get("@odata.context", "")
            match = re.fullmatch(r"https://graph\.microsoft\.com/v([0-9.]+)/\$metadata(?:#.*)?", context)
            return Result({"id": doc["id"], "context": context}, match[1] if match else None)
    else:
        raise ValueError(f"unknown document type {site}")
    raise ValueError(f"unexpected {site} document: {doc}")


def run(session, tenant, username, report, interval, hello=False, intune=False):
    advertised = session.advertised_versions()
    defaults = dict(DEFAULTS)
    def record_services(values):
        for service, version in values.items():
            baseline = next((DEFAULTS[k] for k, name in SERVICES.items() if name == service), None)
            report.event("DRS service version", service, "advertised", {"version": version},
                         alert="NEW DRS SERVICE VERSION" if version != baseline else None, identity=version)

    record_services(advertised)
    for site, service in SERVICES.items():
        if site != "drs-discovery" and service in advertised:
            defaults[site] = advertised[service]

    def discover(version):
        services = session.discover_version(version)
        record_services(services)
        return Result({"services": services}, services.get("ServicesService"))

    def check(site, send, after_control=None):
        return series(report, interval, site, defaults[site], send, after_control)

    for site in ("oidc", "jwks", "federation", "user-realm"):
        check(site, lambda v: document(site, v, tenant, username))
    check("drs-discovery", discover)
    check("drs-nonce", lambda v: completed(session.nonce_version, v, False))
    check("oauth-nonce-path", lambda v: completed(session.nonce_version, v, True))
    check("oauth-device-code-path", lambda v: completed(session.device_code_version, v))
    check("oauth-refresh-path", lambda v: completed(session.refresh_version, v))

    control_device = None

    def join(v):
        nonlocal control_device
        device, transport = crypto.generate("RSA-2048"), crypto.generate("RSA-2048")
        csr, blob = crypto.csr(device, "RS256"), crypto.transport_blob("RSA-2048", transport)
        name = "pqc-probe-" + uuid.uuid4().hex[:12]
        report.event("version join attempt", f"drs-join={v}", "started", {"device_name": name})
        cert, device_id = session.join(name, csr, blob, v)
        report.event("version joined device", f"drs-join={v}", "issued", {"device_name": name, "device_id": device_id})
        cert = bytes(cert)
        if crypto.public_der(x509.load_der_x509_certificate(cert).public_key()) != crypto.public_der(device.public_key()):
            raise ValueError("certificate key mismatch")
        if v == defaults["drs-join"]:
            control_device = cert, device, transport
        return Result({"device_id": device_id, "device_name": name, "certificate_key_matched": True})

    def check_control_prt():
        control_cert, device, transport = control_device
        control_prt = None

        def issue(v, path):
            nonlocal control_prt
            prt = session.issue(control_cert, "RS256", lambda data: crypto.sign(device, "RS256", data), v, path)
            key = crypto.unwrap(prt.envelope, transport)
            if not path and v == defaults["prt-issue-windows"]:
                control_prt = prt, key
            return Result({"session_key_unwrapped": True})

        check("prt-issue-windows", lambda v: issue(v, False))
        check("prt-issue-path", lambda v: issue(v, True))
        if control_prt:
            def exchange(v, path):
                headers = []
                session.exchange(*control_prt, lambda h: headers.append(crypto.header(h)), v, path)
                return Result({"access_token_received": True, "response_headers": headers})
            check("prt-exchange-protocol", lambda v: exchange(v, False))
            check("prt-exchange-path", lambda v: exchange(v, True))
        else:
            report.event(STAGE, "prt-exchange", "skipped", {"requires": "control PRT"})

    if check("drs-join", join, check_control_prt) is None:
        report.event(STAGE, "prt", "skipped", {"requires": "control device certificate"})

    legacy_ready = False
    name = "pqc-probe-" + uuid.uuid4().hex[:12]
    report.event("version join attempt", "legacy broker", "started", {"device_name": name})
    try:
        legacy = session.legacy(name)
    except Exception as exc:
        report.error("legacy setup", "device", exc)
    else:
        report.event("version joined device", "legacy broker", "issued", {"device_name": name, "device_id": legacy.device_id})
        for site in ("legacy-p2p-device", "legacy-sid-windows", "legacy-sid-payload"):
            check(site, lambda v: completed(legacy.check, site, v, username))
        try:
            legacy.bootstrap(session)
        except Exception as exc:
            report.error("legacy setup", "sealed PRT", exc)
        else:
            legacy_ready = True
            for site in ("legacy-p2p-user", "legacy-bearer", "legacy-renew", "legacy-sso-device", "legacy-sso-refresh", "legacy-authorize-path"):
                check(site, lambda v: completed(legacy.check, site, v, username))

    if hello:
        key = crypto.public_der(crypto.generate("RSA-2048").public_key())
        check("hello-key", lambda v: completed(session.hello_version, v, key))

    # Acquire Graph consent only when this surface is reached. Never attach
    # its bearer token to an OIDC/ODC request or forward it across redirects.
    token = session.graph_token()
    check("graph-me", lambda v: document("graph-me", v, tenant, username, token))
    if intune:
        if not legacy_ready:
            report.event(STAGE, "intune", "skipped", {"requires": "sealed PRT for Linux broker"})
            return
        graph = legacy.intune_graph_token()
        control = check("intune-endpoints", lambda v: document("intune-endpoints", v, tenant, username, graph))
        if control:
            endpoints = json.dumps({"value": control.evidence["endpoints"]})
            run_intune(legacy.intune(username.rsplit("@", 1)[1], endpoints), check, report)
        else:
            report.event(STAGE, "intune", "skipped", {"requires": "control Intune endpoints"})


def completed(method, *args):
    method(*args)
    return Result()


def run_intune(client, check, report):
    def enroll(v):
        name = "pqc-probe-" + uuid.uuid4().hex[:12]
        report.event("version Intune enrollment", f"intune-enroll={v}", "started", {"device_name": name})
        device_id = client.enroll(v, name)
        return Result({"device_name": name, "device_id": device_id, "certificate_key_matched": True})

    control = check("intune-enroll", enroll)
    if control is None:
        report.event(STAGE, "intune-checkin", "skipped", {"requires": "control Intune enrollment"})
        return
    for op in ("details", "status", "policies", "state"):
        check("intune-" + op, lambda v: completed(client.check, op, v, control.evidence["device_name"],
                                                  control.evidence["device_id"]))
