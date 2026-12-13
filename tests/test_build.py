import importlib.util
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("build", Path(__file__).parents[1] / "scripts" / "build.py")
build = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(build)


class RuleSetParsingTests(unittest.TestCase):
    def test_domain_types_are_preserved(self):
        domains, subnets = build.parse_ruleset({"version": 3, "rules": [
            {"domain": ["EXAMPLE.com"]},
            {"domain_suffix": ["sub.example.com"]},
            {"domain_keyword": ["needle"]},
            {"domain_regex": ["^foo\\.example\\.com$"]},
        ]}, "fixture")
        self.assertEqual(subnets, [])
        self.assertIn({"domain": "example.com"}, domains)
        self.assertIn({"domain_suffix": "sub.example.com"}, domains)
        self.assertIn({"domain_keyword": "needle"}, domains)
        self.assertIn({"domain_regex": "^foo\\.example\\.com$"}, domains)

    def test_cidr_is_canonicalized(self):
        domains, subnets = build.parse_ruleset({"version": 3, "rules": [
            {"ip_cidr": ["192.0.2.1", "2001:db8::1/32"]}
        ]}, "fixture")
        self.assertEqual(domains, [])
        self.assertEqual(set(subnets), {"192.0.2.1/32", "2001:db8::/32"})

    def test_domain_and_ip_alternatives_can_be_split(self):
        domains, subnets = build.parse_ruleset({"version": 3, "rules": [
            {"domain_suffix": ["example.com"], "ip_cidr": ["192.0.2.0/24"]}
        ]}, "fixture")
        self.assertEqual(domains, [{"domain_suffix": "example.com"}])
        self.assertEqual(subnets, ["192.0.2.0/24"])

    def test_mixed_selectors_with_extra_condition_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "cannot preserve"):
            build.parse_ruleset({"version": 3, "rules": [
                {"domain_suffix": ["example.com"], "ip_cidr": ["192.0.2.0/24"], "port": [443]}
            ]}, "fixture")

    def test_unknown_selector_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "cannot preserve"):
            build.parse_ruleset({"version": 3, "rules": [{"port": [443]}]}, "fixture")

    def test_wildcard_custom_domain_means_suffix(self):
        self.assertEqual(build.normalize_domain("*.Example.COM."), "example.com")

    def test_leading_dot_suffix_is_preserved(self):
        domains, subnets = build.parse_ruleset({"version": 3, "rules": [
            {"domain_suffix": [".ua"]}
        ]}, "fixture")
        self.assertEqual(domains, [{"domain_suffix": ".ua"}])
        self.assertEqual(subnets, [])

    def test_text_source_can_contain_leading_dot_suffix(self):
        self.assertEqual(build.normalize_domain(".ua", "fixture:1", allow_leading_dot=True), ".ua")

    def test_invalid_domain_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "invalid domain"):
            build.normalize_domain("https://example.com")

    def test_domain_review_list_preserves_selector_type(self):
        rendered = build.render_domain_list([
            {"domain_suffix": "example.com"},
            {"domain": "exact.example.org"},
            {"domain_keyword": "needle"},
        ])
        self.assertIn("# selector: domain\nexact.example.org", rendered)
        self.assertIn("# selector: domain_suffix\nexample.com", rendered)
        self.assertIn("# selector: domain_keyword\nneedle", rendered)
        self.assertIn("not a Podkop-importable", rendered)

    def test_subnet_review_list_is_normalized_text(self):
        self.assertEqual(
            build.render_subnet_list(["192.0.2.0/24"]),
            "# Review only; one normalized IP/CIDR per line.\n192.0.2.0/24\n",
        )

    def test_local_list_source_is_loaded_from_direction_directory(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            source_dir = Path(temp_dir) / "vpn"
            source_dir.mkdir()
            (source_dir / "additional.lst").write_text("glassdoor.com\n", encoding="utf-8")
            stage = Path(temp_dir) / "stage"
            stage.mkdir()
            document = build.source_data({
                "name": "custom-domains",
                "path": "additional.lst",
                "format": "lst",
                "kind": "domains",
            }, stage, "sing-box", source_dir)
        self.assertEqual(document, {"version": 3, "rules": [{"domain_suffix": ["glassdoor.com"]}]})

    def test_local_list_source_cannot_escape_direction_directory(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            source_dir = Path(temp_dir) / "vpn"
            source_dir.mkdir()
            stage = Path(temp_dir) / "stage"
            stage.mkdir()
            with self.assertRaisesRegex(ValueError, "escapes"):
                build.source_data({
                    "name": "outside-file",
                    "path": "../secret.lst",
                    "format": "lst",
                    "kind": "domains",
                }, stage, "sing-box", source_dir)

    def test_empty_local_domain_list_is_valid(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            source_dir = Path(temp_dir) / "direct"
            source_dir.mkdir()
            (source_dir / "additional.lst").write_text("", encoding="utf-8")
            stage = Path(temp_dir) / "stage"
            stage.mkdir()
            document = build.source_data({
                "name": "custom-domains",
                "path": "additional.lst",
                "format": "lst",
                "kind": "domains",
            }, stage, "sing-box", source_dir)
        self.assertEqual(document, {"version": 3, "rules": []})

    def test_domain_selectors_are_aggregated_without_losing_types(self):
        aggregated = build.aggregate_domain_selectors([
            {"domain_suffix": "example.com"},
            {"domain_suffix": "example.org"},
            {"domain": "exact.example.net"},
        ])
        self.assertEqual(aggregated, [{
            "domain": ["exact.example.net"],
            "domain_suffix": ["example.com", "example.org"],
        }])


if __name__ == "__main__":
    unittest.main()
