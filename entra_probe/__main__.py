import argparse
import logging
import math
import os
import sqlite3
import sys
import uuid
from contextlib import closing

from . import broker, crypto, discovery, versions
from .report import Report, StopRun, review


def filters(parser):
    parser.add_argument("--start", type=int, default=1, help="first join profile (one-based)")
    parser.add_argument("--limit", type=int, help="maximum number of join profiles")
    parser.add_argument("--device", action="append", choices=crypto.DEVICES)
    parser.add_argument("--transport", action="append", choices=crypto.TRANSPORTS)
    parser.add_argument("--csr", help="only this PKCS#10 signature algorithm")
    parser.add_argument("--assertion", help="only this device assertion signature algorithm")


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
    ai = commands.add_parser("review", help="send an existing run to Codex")
    ai.add_argument("--run", required=True)
    ai.add_argument("--db", default="probe.sqlite")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    os.umask(0o077)
    if args.command == "review":
        with closing(sqlite3.connect(args.db)) as db:
            review(db, args.run)
        return 0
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
    report = Report(args.db, tenant)
    stopped = False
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
                logging.info("Up to %d additional test devices will be joined", len(cases))
                broker.run(session, cases, report, args.interval)
    except StopRun as exc:
        stopped = True
        logging.error("Run stopped: %s", exc)
    except KeyboardInterrupt:
        stopped = True
        logging.warning("Interrupted. Recorded observations are available for review.")
    except Exception as exc:
        stopped = True
        try:
            report.error("runner", args.suite, exc)
        except StopRun:
            pass
    finally:
        logging.info("Run %s: %d new findings, %d diagnostics", report.run, report.new, report.errors)
        try:
            if args.codex:
                review(report.db, report.run)
        finally:
            report.db.close()
    return 1 if stopped else (2 if report.new else 0)


if __name__ == "__main__":
    sys.exit(main())
