import argparse
import logging
import math
import os
import sqlite3
import sys
import uuid
from contextlib import closing

from . import broker, crypto, discovery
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
    filters(commands.add_parser("plan", help="list broker cases offline"))
    run = commands.add_parser("run", help="interactive tenant measurements")
    run.add_argument("--tenant", type=uuid.UUID, required=True, help="test tenant GUID")
    run.add_argument("--username", help="test account UPN, required for broker tests")
    run.add_argument("--suite", choices=("broker", "metadata", "tls", "all"), default="all")
    run.add_argument("--interval", type=float, default=2, help="seconds between cases (default 2)")
    run.add_argument("--db", default="probe.sqlite")
    run.add_argument("--codex", action="store_true", help="review this run's original evidence after collection")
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
    if args.suite in ("all", "broker") and not args.username:
        p.error("--username is required for broker tests")
    tenant = str(args.tenant)
    report = Report(args.db, tenant)
    stopped = False
    try:
        if args.suite in ("metadata", "all"):
            discovery.metadata(tenant, report)
        if args.suite in ("tls", "all"):
            discovery.tls(report, args.interval)
        if args.suite in ("broker", "all"):
            from ._probe_native import Session
            logging.info("Up to %d test devices will be joined", len(cases))
            session = Session(tenant, args.username)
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
