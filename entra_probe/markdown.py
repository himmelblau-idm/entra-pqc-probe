"""Render a run from its recorded evidence, independently of Codex."""
from collections import Counter, defaultdict
from html import escape
from itertools import groupby
import json
import os
from pathlib import Path
import re
import tempfile


def cell(value):
    text = escape(" ".join(str(value).split()), quote=False)
    return re.sub(r"([\\|\[\]*`~]|(?<!\w)_|_(?!\w))", r"\\\1", text)


def table(lines, headings, rows):
    lines.extend(["| " + " | ".join(headings) + " |", "| " + " | ".join("---" for _ in headings) + " |"])
    lines.extend("| " + " | ".join(row) + " |" for row in rows)
    lines.append("")


def refs(ids):
    def link(i):
        return f"[{i}](#event-{i})"
    groups = groupby(enumerate(sorted(set(ids))), key=lambda pair: pair[1] - pair[0])
    spans = []
    for _, group in groups:
        numbers = [number for _, number in group]
        spans.append(link(numbers[0]) if len(numbers) == 1 else f"{link(numbers[0])}–{link(numbers[-1])}")
    return ", ".join(spans)


def diagnostic(evidence):
    body = evidence.get("body", evidence.get("detail", ""))
    message = str(body)
    try:
        parsed = json.loads(body)
    except (ValueError, TypeError):
        parsed = None
    if isinstance(parsed, dict):
        error = parsed.get("odata.error", parsed)
        if isinstance(error, dict):
            detail = error.get("error_description") or error.get("message") or error.get("Message")
            if isinstance(detail, dict):
                detail = detail.get("value")
            if isinstance(detail, str):
                # Keep volatile trace data in the evidence appendix.
                message = re.split(r"\s+Trace ID:\s*[0-9a-f-]{36}", detail, maxsplit=1, flags=re.I)[0]
    message = re.sub(r"^Connecting to [^\n]+\n", "", message)
    message = re.sub(r"^[\da-fA-F]+:(?=error:)", "", message.strip())
    if "status" in evidence:
        return f"HTTP {evidence['status']}" + (f" · {message}" if message else "")
    return message or evidence.get("type", "Error")


def discovery_changes(lines, events):
    maps = [e for e in events if e["stage"] == "protocol version" and e["profile"].startswith("drs-discovery=")
            and isinstance(e["evidence"].get("services"), dict)]
    control = next((e for e in maps if e["outcome"] == "control succeeded"), None)
    if not control:
        return
    baseline = control["evidence"]["services"]
    changes = defaultdict(list)
    for e in maps:
        services = e["evidence"]["services"]
        for name in baseline.keys() | services.keys():
            if baseline.get(name) != services.get(name):
                changes[name, baseline.get(name, "absent"), services.get(name, "absent")].append(e)
    if changes:
        lines.extend(["## Changes in DRS advertisements", ""])
        table(lines, ["Service", "Control", "Advertised", "Discovery requests", "Events"], [
            (cell(name), cell(old), cell(new), ", ".join(cell(e["evidence"].get("requested", e["profile"])) for e in group),
             refs([control["id"], *(e["id"] for e in group)]))
            for (name, old, new), group in sorted(changes.items())])


def measurements(lines, events):
    hosts, versions = defaultdict(list), defaultdict(list)
    for e in events:
        if e["stage"] == "TLS 1.3":
            hosts[e["profile"].partition(" ")[0]].append(e)
        elif e["stage"] == "protocol version":
            versions[e["profile"].partition("=")[0]].append(e)
    if hosts:
        lines.extend(["## TLS handshakes", ""])
        rows = []
        for host, group in hosts.items():
            negotiated = [e for e in group if e["outcome"] == "negotiated"]
            profiles = [f'{cell(e["profile"].partition(" ")[2])} ({refs([e["id"]])})' for e in negotiated]
            rows.append((cell(host), str(len(group)), str(len(negotiated)), ", ".join(profiles) or "None recorded"))
        table(lines, ["Endpoint", "Observations", "Negotiated", "Verified group and cipher"], rows)
    if versions:
        lines.extend(["## Protocol version checks", ""])
        rows = []
        for site, group in versions.items():
            observations = []
            for e in group:
                outcome = e["outcome"]
                data = e["evidence"]
                if outcome == "error" and "status" in data:
                    outcome = f"HTTP {data['status']}"
                version = e["profile"].partition("=")[2]
                observations.append(f'{cell(version)} {cell(outcome)} ({refs([e["id"]])})'.strip())
            rows.append((cell(site), " · ".join(observations)))
        table(lines, ["Operation", "Requested version and outcome"], rows)


def render(run, assessment=None):
    errors = [e for e in run.events if e["outcome"] == "error"]
    first_seen = str(len(run.alerts)) if run.alerts is not None else "unavailable for this older run"
    lines = ["# Entra interoperability report", "", f"**Run** {cell(run.id)}  ", f"**Tenant** {cell(run.tenant)}  "]
    if run.suite:
        lines.append(f"**Suite** {cell(run.suite)}  ")
    lines.append(f"**Collection** {cell(run.status)}" + (f" · {cell(run.reason)}" if run.reason else ""))
    if run.started:
        lines.extend(["", f"Started {cell(run.started)} UTC" +
                      (f" · Finished {cell(run.finished)} UTC" if run.finished else "")])
    lines.extend(["", f"**{len(run.events)} observations** · **{len(errors)} diagnostics** · "
                  f"**First-seen findings** {first_seen}", ""])
    if assessment:
        lines.extend(["## Codex assessment", "", assessment, ""])
    discovery_changes(lines, run.events)
    if run.alerts:
        labels = defaultdict(list)
        for i, label in run.alerts.items():
            labels[label].append(i)
        lines.extend(["## First-seen findings", ""])
        table(lines, ["Finding", "Count", "Events"], [(cell(k), str(len(v)), refs(v)) for k, v in labels.items()])
    if run.events:
        stages = defaultdict(Counter)
        for e in run.events:
            stages[e["stage"]][e["outcome"]] += 1
        lines.extend(["## Coverage", ""])
        table(lines, ["Stage", "Recorded outcomes"], [(cell(stage), ", ".join(f"{cell(k)} ({n})" for k, n in counts.items()))
                                                       for stage, counts in stages.items()])
    if errors:
        groups = defaultdict(list)
        for e in errors:
            scope = e["profile"].split(" ", 1)[0] if e["stage"] == "TLS 1.3" else e["stage"]
            groups[scope, diagnostic(e["evidence"])].append(e["id"])
        lines.extend(["## Diagnostics", ""])
        table(lines, ["Stage or TLS endpoint", "Response or local error", "Count", "Events"],
              [(cell(scope), cell(msg), str(len(ids)), refs(ids)) for (scope, msg), ids in groups.items()])
    capabilities = defaultdict(list)
    for e in run.events:
        data = e["evidence"]
        if e["stage"] == "OIDC metadata" and e["outcome"] == "advertised":
            capabilities[e["profile"], str(data.get("value"))].append(e["id"])
        elif e["stage"] == "join" and "issuer_signature_oid" in data:
            capabilities["Device certificate issuer signature", data["issuer_signature_oid"]].append(e["id"])
        elif "alg" in data and "enc" in data:
            capabilities[e["stage"], f"{data['alg']} / {data['enc']}"].append(e["id"])
        elif e["stage"] == "protocol version":
            for header in data.get("response_headers", []):
                if isinstance(header, dict) and "alg" in header and "enc" in header:
                    capabilities["PRT exchange response", f"{header['alg']} / {header['enc']}"].append(e["id"])
    if capabilities:
        lines.extend(["## Observed capabilities", ""])
        table(lines, ["Source", "Value", "Events"], [
            (cell(source), cell(value), refs(ids)) for (source, value), ids in capabilities.items()])
    measurements(lines, run.events)
    lines.extend(["## Recorded evidence", ""])
    if not run.events:
        lines.append("No observations were recorded.")
    else:
        lines.extend(["<details>", "<summary>Show every event and its original evidence</summary>", ""])
    for e in run.events:
        lines.extend([f"### Event {e['id']}", "",
                      f"**{cell(e['stage'])}** · {cell(e['profile'])} · {cell(e['outcome'])} · {cell(e['at'])} UTC", ""])
        # Indented code treats even arbitrary Markdown fences and HTML as literal evidence.
        payload = json.dumps(e["evidence"], indent=2, ensure_ascii=False)
        lines.extend("    " + line for line in payload.split("\n"))
        lines.append("")
    if run.events:
        lines.append("</details>")
    return "\n".join(lines).rstrip() + "\n"


def save(path, run, assessment=None):
    path = Path(path)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as temp:
        try:
            temp.write(render(run, assessment))
            temp.close()
            os.replace(temp.name, path)
        finally:
            Path(temp.name).unlink(missing_ok=True)
