import json
import unittest
from unittest.mock import patch

from entra_probe import versions
from entra_probe.report import Report, StopRun


class VersionMeasurements(unittest.TestCase):
    def setUp(self):
        self.report = Report(":memory:", "tenant")
        self.addCleanup(self.report.db.close)

    def rows(self):
        return [(outcome, json.loads(evidence)) for outcome, evidence in
                self.report.db.execute("SELECT outcome,evidence FROM events ORDER BY id")]

    def test_numeric_successors(self):
        cases = {"1.9": ("1.10", "1.11", "2.0"), "2.0.1": ("2.0.2", "2.1", "3.0"),
                 "16.4": ("16.5", "16.6", "17.0"), "3.0": ("3.1", "3.2", "4.0")}
        for base, expected in cases.items():
            self.assertEqual(versions.candidates(base), expected)
        for invalid in ("beta", "2.0/evil", "2", "1."):
            with self.assertRaises(ValueError):
                versions.candidates(invalid)

    def test_known_alias_hint_advertisement_and_repeat(self):
        def send(version):
            declared = {"2.0": "2.0", "2.1": "2.0", "3.0": "3.0"}.get(version)
            return versions.Result({"issuer": "fixture"}, declared)
        for _ in range(2):
            versions.series(self.report, 0, "oidc", "2.0", send)
        self.assertEqual([row[0] for row in self.rows()[:4]], [
            "control succeeded", "different version advertised", "accepted, version unconfirmed", "version advertised"])
        self.assertEqual(self.report.new, 2)
        self.assertEqual(len(self.rows()), 8)

    def test_canonical_upgrade_advertised_on_an_older_path(self):
        versions.series(self.report, 0, "oidc", "2.0", lambda _: versions.Result({}, "4.0"))
        self.assertEqual(self.report.new, 1)
        found = self.report.db.execute("SELECT evidence FROM events WHERE stage='advertised protocol version'").fetchone()
        self.assertEqual(json.loads(found[0])["advertised"], "4.0")

    def test_failed_control_does_not_mask_new_version(self):
        def send(version):
            if version == "1.0":
                raise RuntimeError(json.dumps({"status": 404, "body": "gone"}))
            return versions.Result()
        self.assertIsNone(versions.series(self.report, 0, "test", "1.0", send))
        self.assertEqual(self.rows()[0][1]["body"], "gone")
        self.assertFalse(self.rows()[1][1]["control_succeeded"])

    def test_throttle_stops_without_further_versions(self):
        def send(version):
            raise RuntimeError(json.dumps({"status": 429, "retry_after": "10", "body": "later"}))
        with self.assertRaises(StopRun):
            versions.series(self.report, 0, "test", "1.0", send)
        self.assertEqual(len(self.rows()), 1)

    def test_oidc_documents_require_tenant_specific_version_evidence(self):
        login = "https://login.microsoftonline.com/tenant"
        for issuer_base, token_base, expected in [(login, login, "3.0"), (login, login + "-other", None),
                                                  ("https://other.test/tenant", login, None)]:
            doc = {"issuer": issuer_base + "/v3.0", "token_endpoint": token_base + "/oauth2/v3.0/token",
                   "jwks_uri": login + "/keys"}
            with patch.object(versions, "get_json", return_value=doc) as get:
                result = versions.document("oidc", "3.0", "tenant", "u@domain")
                self.assertEqual(result.declared, expected)
                get.assert_called_once_with(login + "/v3.0/.well-known/openid-configuration")

    def test_graph_version_must_come_from_graph(self):
        for url, expected in [("https://graph.microsoft.com/v1.0/$metadata#users/$entity", "1.0"),
                              ("https://example.org/v2.0/$metadata", None)]:
            with patch.object(versions, "get_json", return_value={"id": "test", "@odata.context": url}) as get:
                result = versions.document("graph-me", "2.0", "tenant", "u@domain", "token")
                get.assert_called_once_with("https://graph.microsoft.com/v2.0/me?$select=id", "token")
                self.assertEqual(result.declared, expected)

    def test_intune_operations_use_the_control_device(self):
        from unittest.mock import Mock
        client = Mock()
        client.enroll.side_effect = ["control", "other", "other", "other"]
        def check(site, send):
            return versions.series(self.report, 0, site, versions.DEFAULTS[site], send)
        versions.run_intune(client, check, self.report)
        self.assertEqual(client.check.call_count, 16)
        name = client.enroll.call_args_list[0].args[1]
        self.assertTrue(all(call.args[2:] == (name, "control") for call in client.check.call_args_list))
