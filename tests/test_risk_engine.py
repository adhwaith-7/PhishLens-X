
import unittest

from backend.detection.risk_engine import calculate_risk


class TestRiskEngine(unittest.TestCase):

    def setUp(self):
        self.url_analysis = {
            "scheme": "https",
            "suspicious_keyword_count": 0,
            "is_ip_address": False,
            "has_at_symbol": False
        }

        self.unicode_analysis = {
            "contains_unicode": False,
            "mixed_scripts": False,
            "confusable_characters": []
        }

        self.brand_findings = []

    def calculate(
        self,
        external,
        redirect=None,
        registration=None
    ):
        return calculate_risk(
            self.url_analysis,
            self.unicode_analysis,
            self.brand_findings,
            external,
            redirect,
            registration
        )

    def test_clean_url(self):
        external = {
            "enabled": True,
            "urlhaus": {"status": "not_found"},
            "virustotal": {
                "status": "found",
                "analysis_stats": {
                    "malicious": 0,
                    "suspicious": 0
                },
                "total_engines": 93
            }
        }

        result = self.calculate(external)

        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["severity"], "Informational")
        self.assertEqual(result["evidence_count"], 0)

    def test_urlhaus_confirmed_match(self):
        external = {
            "enabled": True,
            "urlhaus": {
                "status": "found",
                "matched": True
            },
            "virustotal": {"status": "not_found"}
        }

        result = self.calculate(external)

        self.assertEqual(result["risk_score"], 45)
        self.assertEqual(result["severity"], "Medium")
        self.assertEqual(result["evidence_count"], 1)

    def test_virustotal_three_detections(self):
        external = {
            "enabled": True,
            "urlhaus": {"status": "not_found"},
            "virustotal": {
                "status": "found",
                "analysis_stats": {
                    "malicious": 3,
                    "suspicious": 0
                },
                "total_engines": 93
            }
        }

        result = self.calculate(external)

        self.assertEqual(result["risk_score"], 15)
        self.assertEqual(result["severity"], "Informational")
        self.assertEqual(result["evidence_count"], 1)

    def test_virustotal_six_detections(self):
        external = {
            "enabled": True,
            "urlhaus": {"status": "not_found"},
            "virustotal": {
                "status": "found",
                "analysis_stats": {
                    "malicious": 6,
                    "suspicious": 0
                },
                "total_engines": 93
            }
        }

        result = self.calculate(external)

        self.assertEqual(result["risk_score"], 25)
        self.assertEqual(result["severity"], "Low")
        self.assertEqual(result["evidence_count"], 1)
    
    # Domain registration tests

    def test_domain_registered_within_30_days(self):
        result = self.calculate(
            {"enabled": False},
            registration={
                "status": "success",
                "domain_age_days": 30
            }
        )

        self.assertEqual(result["risk_score"], 20)

    def test_domain_age_boundaries(self):
        cases = [
            (31, 15),
            (90, 15),
            (91, 10),
            (180, 10),
            (181, 5),
            (365, 5),
            (366, 0)
        ]

        for age, expected_score in cases:
            with self.subTest(domain_age_days=age):
                result = calculate_risk(
                    self.url_analysis,
                    self.unicode_analysis,
                    self.brand_findings,
                    {"enabled": False},
                    registration_analysis={
                        "status": "success",
                        "domain_age_days": age
                    }
                )

                self.assertEqual(
                    result["risk_score"],
                    expected_score
                )

    def test_invalid_domain_age_ignored(self):
        for age in ("30", -1, None, True):
            with self.subTest(domain_age=age):
                result = calculate_risk(
                    self.url_analysis,
                    self.unicode_analysis,
                    self.brand_findings,
                    {"enabled": False},
                    registration_analysis={
                        "status": "success",
                        "domain_age_days": age
                    }
                )

                self.assertEqual(result["risk_score"], 0)

    # Redirect tests

    def test_redirect_loop(self):
        result = calculate_risk(
            self.url_analysis,
            self.unicode_analysis,
            self.brand_findings,
            {"enabled": False},
            redirect_analysis={
                "status": "redirect_loop",
                "redirect_count": 2
            }
        )

        self.assertEqual(result["risk_score"], 20)
        self.assertEqual(result["evidence_count"], 1)

    def test_redirect_count_boundaries(self):
        cases = [
            (0, 0),
            (3, 0),
            (4, 10),
            (5, 10),
            (6, 15)
        ]

        for count, expected_score in cases:
            with self.subTest(redirect_count=count):
                result = calculate_risk(
                    self.url_analysis,
                    self.unicode_analysis,
                    self.brand_findings,
                    {"enabled": False},
                    redirect_analysis={
                        "status": "success",
                        "redirect_count": count
                    }
                )

                self.assertEqual(
                    result["risk_score"],
                    expected_score
                )

    def test_failed_redirect_analysis_ignored(self):
        result = calculate_risk(
            self.url_analysis,
            self.unicode_analysis,
            self.brand_findings,
            {"enabled": False},
            redirect_analysis={
                "status": "request_error",
                "redirect_count": 6
            }
        )

        self.assertEqual(result["risk_score"], 0)

    # Missing and skipped analysis tests

    def test_skipped_registration_analysis_ignored(self):
        result = calculate_risk(
            self.url_analysis,
            self.unicode_analysis,
            self.brand_findings,
            {"enabled": False},
            registration_analysis={
                "status": "skipped",
                "domain_age_days": 5
            }
        )

        self.assertEqual(result["risk_score"], 0)

    def test_combined_redirect_and_domain_age(self):
        result = calculate_risk(
            self.url_analysis,
            self.unicode_analysis,
            self.brand_findings,
            {"enabled": False},
            redirect_analysis={
                "status": "redirect_loop"
            },
            registration_analysis={
                "status": "success",
                "domain_age_days": 10
            }
        )

        self.assertEqual(result["risk_score"], 40)
        self.assertEqual(result["severity"], "Medium")
        self.assertEqual(result["evidence_count"], 2)


if __name__ == "__main__":
    unittest.main()
