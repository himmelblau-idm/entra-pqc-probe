import argparse
import math
import os
import sqlite3
import sys
import uuid
from contextlib import closing
from pathlib import Path

from . import broker, crypto, discovery, markdown, versions
from .report import Report, ReviewError, StopRun, load_run, review


def filters(parser):
    parser.add_argument("--start", type=int, default=1, help="first join profile (one-based)")
    parser.add_argument("--limit", type=int, help="maximum number of join profiles")
    parser.add_argument("--device", action="append", choices=crypto.DEVICES)
    parser.add_argument("--transport", action="append", choices=crypto.TRANSPORTS)
    parser.add_argument("--csr", help="only this PKCS#10 signature algorithm")
    parser.add_argument("--assertion", help="only this device assertion signature algorithm")


def report_path(database, run, output):
    db = Path(database).resolve()
    path = Path(output).absolute() if output else db.with_name(f"entra-probe-{run}.md")
    if path.resolve() in {db, *(Path(str(db) + suffix) for suffix in ("-shm", "-wal", "-journal"))}:
        raise ValueError("The report path would overwrite the evidence database")
    return path


def publish(args, run, with_codex):
    path = report_path(args.db, run.id, args.output)
    # Keep a usable file even if the reviewer is interrupted or unavailable.
    markdown.save(path, run)
    success = True
    if with_codex:
        try:
            assessment = review(run.events)
        except (ReviewError, KeyboardInterrupt) as exc:
            assessment = f"Review incomplete. {exc or 'Interrupted by the runner.'}"
            print("Codex review incomplete. See the report for details.", file=sys.stderr)
            success = False
        markdown.save(path, run, assessment)
    print(path)
    return success


def main(argv=None):
    p = argparse.ArgumentParser(description="Measure Entra cryptographic interoperability")
    commands = p.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan", help="list cases offline")
    plan.add_argument("--suite", choices=("broker", "versions"), default="broker")
    filters(plan)
    run = commands.add_parser("run", help="interactive tenant measurements")
    run.add_argument("--tenant", type=uuid.UUID, required=True, help="test tenant GUID")
    run.add_argument("--username", help="test account UPN, required for broker tests")
    run.add_argument("--suite", choices=("broker", "metadata", "tls", "versions", "all"), default="all")
    run.add_argument("--interval", type=float, default=2, help="seconds between cases (default 2)")
    run.add_argument("--db", default="probe.sqlite")
    run.add_argument("--codex", action="store_true", help="review this run's original evidence after collection")
    for parser in (plan, run):
        parser.add_argument("--include-hello", action="store_true", help="register a disposable Hello key in version tests")
        parser.add_argument("--include-intune", action="store_true", help="enroll disposable Intune devices and test check-in versions")
    filters(run)
    ai = commands.add_parser("review", help="write an existing run's report with a Codex assessment")
    export = commands.add_parser("report", help="write an existing run's report offline")
    for parser in (ai, export):
        parser.add_argument("--run", required=True, type=uuid.UUID, help="recorded run UUID")
        parser.add_argument("--db", default="probe.sqlite")
    for parser in (run, ai, export):
        parser.add_argument("-o", "--output", type=Path, help="Markdown file (default: beside the database)")
    args = p.parse_args(argv)
    os.umask(0o077)
    if args.command in ("review", "report"):
        uri = Path(args.db).resolve().as_uri() + "?mode=ro"
        try:
            with closing(sqlite3.connect(uri, uri=True)) as db:
                db.execute("BEGIN")
                recorded = load_run(db, str(args.run))
            return 0 if publish(args, recorded, args.command == "review") else 1
        except (OSError, ValueError, sqlite3.Error) as exc:
            print(f"Could not write report: {exc}", file=sys.stderr)
            return 1
    if args.suite not in ("versions", "all") and (args.include_hello or args.include_intune):
        p.error("--include-hello and --include-intune require the versions suite")
    if args.suite == "versions" and (args.start != 1 or args.limit is not None or args.device or
                                     args.transport or args.csr or args.assertion):
        p.error("--start, --limit and crypto filters apply to broker cases")
    if args.command == "plan" and args.suite == "versions":
        for site, base in versions.DEFAULTS.items():
            if (site == "hello-key" and not args.include_hello) or (site.startswith("intune-") and not args.include_intune):
                continue
            print(f"{site} control={base} candidates={','.join(versions.candidates(base))}")
        return 0
    cases = list(broker.matrix(args.device or crypto.DEVICES, args.transport or crypto.TRANSPORTS,
                               args.csr, args.assertion))
    if args.start < 1 or (args.limit is not None and args.limit < 1):
        p.error("--start and --limit must be positive")
    start = args.start - 1
    cases = cases[start:None if args.limit is None else start + args.limit]
    if not cases:
        p.error("no compatible broker cases match the filters")
    if args.command == "plan":
        for device, csr, transport, assertions in cases:
            print(f"device={device} csr={csr} transport={transport} assertions={','.join(assertions)}")
        print(f"{len(cases)} join attempts, up to {sum(len(c[3]) for c in cases)} PRT assertions", file=sys.stderr)
        return 0
    if not math.isfinite(args.interval) or args.interval < 0:
        p.error("--interval must be finite and non-negative")
    if args.suite in ("all", "broker", "versions") and not args.username:
        p.error("--username is required for broker and version tests")
    tenant = str(args.tenant)
    if args.output:
        try:
            path = report_path(args.db, None, args.output)
            if not path.parent.is_dir() or path.is_dir():
                p.error("--output must name a file in an existing directory")
        except ValueError as exc:
            p.error(str(exc))
    report = Report(args.db, tenant, args.suite)
    status, reason = "Completed", None
    try:
        if args.suite in ("metadata", "all"):
            discovery.metadata(tenant, report)
        if args.suite in ("tls", "all"):
            discovery.tls(report, args.interval)
        if args.suite in ("versions", "broker", "all"):
            from ._probe_native import Session
            session = Session(tenant, args.username)
            if args.suite in ("versions", "all"):
                versions.run(session, tenant, args.username, report, args.interval, args.include_hello, args.include_intune)
            if args.suite in ("broker", "all"):
                broker.run(session, cases, report, args.interval)
    except StopRun as exc:
        status, reason = "Stopped", str(exc)
    except KeyboardInterrupt:
        status, reason = "Interrupted", "Interrupted by the runner"
    except Exception as exc:
        status, reason = "Stopped", "Runner error (see diagnostics)"
        try:
            report.error("runner", args.suite, exc)
        except StopRun:
            pass
    try:
        report.finish(status, reason)
        published = publish(args, load_run(report.db, report.run), args.codex)
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"Could not write report for run {report.run}: {exc}", file=sys.stderr)
        return 1
    finally:
        report.db.close()
    return 1 if status != "Completed" or not published else (2 if report.new else 0)


if __name__ == "__main__":
    sys.exit(main())
