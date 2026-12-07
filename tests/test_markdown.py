import io
import json
import os
import sqlite3
import stat
import tempfile
import unittest
import uuid
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from entra_probe import markdown
from entra_probe.__main__ import main
from entra_probe.report import Report, batches, load_run


class MarkdownReports(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / "history.sqlite"
        self.tenant = str(uuid.uuid4())

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([*args, "--db", str(self.db)])
        return code, out.getvalue().splitlines(), err.getvalue()

    def collect(self, collect, *args):
        with patch("entra_probe.discovery.metadata", side_effect=collect):
            return self.cli("run", "--suite", "metadata", "--tenant", self.tenant, *args)

    def test_path_only_repeated_findings_and_stopped_diagnostics(self):
        def observations(tenant, report):
            report.event("TLS 1.3", "login.test P-384 AES", "negotiated", {"openssl": "verified"}, alert="New TLS")
            report.error("protocol version", "exchange=4.0", ValueError(json.dumps(
                {"status": 500, "body": '{"error_description":"Expected parameter test_field"}'})))
        for n in (2, 0):
            code, paths, err = self.collect(observations)
            self.assertEqual((code, len(paths), err), (1, 1, ""))
            path = Path(paths[0])
            self.assertEqual(path.parent, self.db.parent)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            doc = path.read_text()
            for text in ("Stopped", "HTTP 500", "P-384 AES", "Expected parameter test_field",
                         f"**First-seen findings** {n}", "**1 diagnostics**"):
                self.assertIn(text, doc)
            self.assertEqual(doc.count("### Event "), 2)
        self.assertEqual(len(list(self.root.glob("*.md"))), 2)

    def test_completed_and_empty_interrupted_run(self):
        def collect(tenant, report):
            report.event("OIDC metadata", "v2/signing", "advertised", {"value": "RS256"}, alert="NEW")
        self.assertEqual(self.collect(collect)[0], 2)
        self.assertEqual(self.collect(collect)[0], 0)
        code, paths, err = self.collect(KeyboardInterrupt())
        self.assertEqual((code, err), (1, ""))
        self.assertIn("Interrupted", Path(paths[0]).read_text())
        self.assertIn("No observations", Path(paths[0]).read_text())

    def test_old_database_comparison_and_literal_evidence(self):
        run = str(uuid.uuid4())
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("CREATE TABLE events(id INTEGER PRIMARY KEY, at, tenant, run, stage, profile, outcome, evidence)")
            for i, v, version in [(1, "1.9", "2.0"), (2, "1.10", "3.0"), (3, "1.11", "3.0")]:
                db.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?,?)", (i, "test time", "tenant", run,
                           "protocol version", "drs-discovery=" + v, "control succeeded" if i == 1 else "accepted, version unconfirmed",
                           json.dumps({"requested": v, "services": {"Join": version}, "body": "  |\n```\n</details>\n"})))
            db.commit()
        before = self.db.read_bytes()
        target = self.root / "custom.md"
        self.assertEqual(self.cli("report", "--run", run, "-o", str(target)), (0, [str(target)], ""))
        doc = target.read_text()
        self.assertIn("| Join | 2.0 | 3.0 | 1.10, 1.11 |", doc)
        self.assertIn("Completion not recorded", doc)
        self.assertIn("unavailable for this older run", doc)
        self.assertIn(json.dumps("  |\n```\n</details>\n"), doc)
        self.assertEqual(self.db.read_bytes(), before)
        self.assertEqual(self.cli("report", "--run", run, "-o", str(self.db))[0], 1)
        self.assertEqual(self.db.read_bytes(), before)

    def test_review_captures_noisy_launcher_and_synthesizes_all_batches(self):
        report = Report(self.db, "tenant", "broker")
        for i in range(3):
            report.event("stage", str(i), "result", {"raw": f"secret {i}"})
        report.finish("Completed")
        run = report.run
        report.db.close()
        launcher = self.root / "codex"
        record = self.root / "requests.jsonl"
        launcher.write_text("""#!/usr/bin/env python3
import json, os, sys
assert '--json' in sys.argv
data = json.load(sys.stdin)
with open(os.environ['CAPTURE'], 'a') as out:
    print(json.dumps(data), file=out)
text = 'Unified findings from events 1–3.' if isinstance(data[0], str) else 'Batch note'
print('Updating launcher. Raw stdin: ' + repr(data))
print('Session transcript', file=sys.stderr)
print(json.dumps({'type':'item.completed', 'item':{'type':'agent_message','text':text}}))
print(json.dumps({'type':'turn.completed'}))
print(text)
""")
        launcher.chmod(0o700)
        with patch.dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ["PATH"], CAPTURE=str(record)), \
                patch("entra_probe.report.batches", side_effect=lambda data: batches(data, max_bytes=100)):
            code, paths, err = self.cli("review", "--run", run)
        self.assertEqual((code, len(paths), err), (0, 1, ""))
        doc = Path(paths[0]).read_text()
        self.assertEqual(doc.count("Unified findings"), 1)
        for noise in ("Batch note", "Updating launcher", "Session transcript", "Raw stdin"):
            self.assertNotIn(noise, doc)
        requests = [json.loads(line) for line in record.read_text().splitlines()]
        self.assertEqual([r[0]["evidence"]["raw"] for r in requests[:-1]], ["secret 0", "secret 1", "secret 2"])
        self.assertEqual(requests[-1], ["Batch note"] * 3)

    def test_reviewer_failure_retains_measurements(self):
        def collect(tenant, report):
            report.event("stage", "profile", "observed", {"raw": "saved evidence"})
        with patch.dict(os.environ, PATH=str(self.root)):
            code, paths, err = self.collect(collect, "--codex")
        self.assertEqual(code, 1)
        self.assertEqual(len(paths), 1)
        self.assertIn("review incomplete", err)
        self.assertIn("saved evidence", Path(paths[0]).read_text())
        self.assertIn("Review incomplete", Path(paths[0]).read_text())

    def test_group_tls_resets_without_losing_original_evidence(self):
        report = Report(self.db, "tenant")
        for i in range(2):
            report.error("TLS 1.3", f"host.test group{i} cipher", ValueError(f"Connecting to 192.0.2.{i}\nwrite:errno=104\n"))
        doc = markdown.render(load_run(report.db, report.run))
        report.db.close()
        self.assertIn("| host.test | write:errno=104 | 2 |", doc)
        self.assertIn("192.0.2.0", doc)
        self.assertIn("192.0.2.1", doc)

    def test_unknown_run_creates_neither_database_nor_report(self):
        code, paths, err = self.cli("report", "--run", str(uuid.uuid4()))
        self.assertEqual((code, paths), (1, []))
        self.assertTrue(err)
        self.assertFalse(list(self.root.iterdir()))
