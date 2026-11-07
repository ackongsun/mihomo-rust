"""Unprivileged contracts for the synthetic controller interoperability fixture."""
import http.client
import json
import os
import unittest
from unittest.mock import patch

import controller_interop as subject


class ConfigurationContractTests(unittest.TestCase):
    def test_only_synthetic_loopback_resources_are_configured(self):
        config = subject.configuration(12001, 12002, 12003, 12004, 12005)
        self.assertEqual(config["external-controller"], "127.0.0.1:12001")
        self.assertEqual(config["rules"], ["MATCH,REJECT"])
        self.assertFalse(config["dns"]["enable"])
        self.assertFalse(config["geo-auto-update"])
        self.assertNotIn("profile", config)  # Exercise Go's default store-selected.
        self.assertEqual({node["server"] for node in config["proxies"]}, {"127.0.0.1"})
        self.assertIn(subject.ENCODED_NAME, [node["name"] for node in config["proxies"]])
        self.assertEqual(config["proxy-groups"][1]["proxies"], ["choice", "REJECT"])
        self.assertTrue(all(value.startswith("http://127.0.0.1:12005/")
                            for value in config["geox-url"].values()))

    def test_percent_encoding_is_one_path_segment_including_unicode_and_slashes(self):
        self.assertEqual(subject.named_path("proxies", "组 /%?"), "/proxies/%E7%BB%84%20%2F%25%3F")
        self.assertEqual(subject.named_path("group", "nested", "delay"), "/group/nested/delay")

    def test_environment_drops_inherited_proxy_and_configuration_overrides(self):
        with patch.dict(os.environ, {"HTTP_PROXY": "synthetic", "https_proxy": "synthetic",
                                     "ALL_PROXY": "synthetic", "CLASH_HOME_DIR": "synthetic",
                                     "MIHOMO_CONFIG": "synthetic"}):
            environment = subject.fixture_environment()
        self.assertEqual(environment["NO_PROXY"], "*")
        self.assertFalse(any(key.upper() in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"}
                             or key.startswith(("CLASH_", "MIHOMO_")) for key in environment))


class ResponseContractTests(unittest.TestCase):
    def test_group_alias_comparison_ignores_only_top_level_group_order(self):
        canonical = {"proxies": [
            {"name": "choice", "all": ["node-a", "node-b"], "now": "node-a",
             "history": [{"time": "synthetic", "delay": 12}], "extra": {"url": {"alive": True}}},
            {"name": "nested", "all": ["choice", "REJECT"], "now": "choice",
             "history": [], "extra": {}},
        ], "synthetic-field": "retained"}
        reordered = dict(canonical, proxies=list(reversed(canonical["proxies"])))
        subject.assert_collection_alias("/group", canonical, reordered)
        self.assertEqual(canonical["proxies"][0]["name"], "choice")
        self.assertEqual(reordered["proxies"][0]["name"], "nested")
        for change in [
            {"all": ["node-b", "node-a"]}, {"now": "node-b"},
            {"history": [{"time": "synthetic", "delay": 13}]},
            {"extra": {"url": {"alive": False}}}, {"new-field": "must-compare"},
        ]:
            changed = dict(canonical, proxies=[dict(canonical["proxies"][0], **change), canonical["proxies"][1]])
            with self.assertRaises(AssertionError):
                subject.assert_collection_alias("/group", canonical, changed)
        for changed in [dict(reordered, **{"synthetic-field": "changed"}),
                        dict(canonical, proxies=canonical["proxies"][:1])]:
            with self.assertRaises(AssertionError):
                subject.assert_collection_alias("/group", canonical, changed)
        with self.assertRaises(AssertionError):
            subject.assert_collection_alias("/rules", canonical, reordered)

    def test_fixed_error_checks_status_message_and_exact_object_shape(self):
        subject.expect_error(subject.Response(400, {}, b'{"message":"Body invalid"}'), 400, "Body invalid")
        for status, body in [
            (401, b'{"message":"Body invalid"}'),
            (400, b'{"message":"Bad request"}'),
            (400, b'{"message":"Body invalid","extra":true}'),
            (400, b'[]'),
        ]:
            with self.assertRaises(AssertionError):
                subject.expect_error(subject.Response(status, {}, body), 400, "Body invalid")

    def test_comma_separated_headers_accept_optional_whitespace(self):
        for value in ["GET,PATCH", "GET, PATCH", " GET , PATCH "]:
            self.assertEqual(subject.header_tokens(value), {"GET", "PATCH"})
        self.assertEqual(subject.header_tokens(""), set())

    def test_response_work_is_bounded_and_invalid_json_is_rejected(self):
        response = subject.Response(200, {}, b'{"ok":true}')
        self.assertEqual(response.json(), {"ok": True})
        for body in [b"", b"not-json", b"{} {}"]:
            with self.assertRaises(AssertionError):
                subject.Response(200, {}, body).json()
        with self.assertRaises(AssertionError):
            subject.Response(200, {}, b"x" * (subject.MAX_BODY + 1))

    def test_proxy_views_require_real_typed_capabilities_and_bounded_history(self):
        view = {"name": "node-a", "type": "Http", "udp": False, "alive": True,
                "history": [], "extra": {}}
        subject.assert_view(view, "node-a")
        for invalid in [dict(view, name="other"), dict(view, udp="false"),
                        dict(view, history=[{}] * 11), dict(view, alive="true")]:
            with self.assertRaises(AssertionError):
                subject.assert_view(invalid, "node-a")


class LocalEndpointContractTests(unittest.TestCase):
    def test_origin_get_body_uses_a_status_that_permits_a_body(self):
        with subject.HeadOrigin() as origin:
            connection = http.client.HTTPConnection("127.0.0.1", origin.port, timeout=2)
            try:
                connection.request("GET", "/data")
                with connection.getresponse() as response:
                    self.assertEqual(response.status, 200)
                    self.assertEqual(response.read(), b"controller-data-path")
            finally:
                connection.close()

    def test_head_origin_records_exact_requests_without_redirect_following(self):
        with subject.HeadOrigin() as origin:
            connection = http.client.HTTPConnection("127.0.0.1", origin.port, timeout=2)
            try:
                connection.request("HEAD", "/redirect")
                with connection.getresponse() as response:
                    self.assertEqual(response.status, 302)
                    self.assertEqual(response.read(), b"")
            finally:
                connection.close()
            self.assertEqual(origin.records(), [("HEAD", "/redirect")])

    def test_connect_fixture_rejects_foreign_targets_without_dialing(self):
        with subject.HeadOrigin() as origin, subject.ConnectProxy(origin.port) as proxy:
            connection = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=2)
            try:
                connection.request("CONNECT", "198.51.100.1:443")
                with connection.getresponse() as response:
                    self.assertEqual(response.status, 403)
            finally:
                connection.close()
            self.assertEqual(origin.records(), [])
            self.assertEqual(proxy.count(), 0)


if __name__ == "__main__":
    unittest.main()
