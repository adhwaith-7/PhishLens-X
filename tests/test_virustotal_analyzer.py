
import unittest
import json
from unittest.mock import patch, MagicMock

import requests

from backend.intelligence.virustotal_analyzer import (
    check_virustotal,
    encode_url_id
)


class TestVirusTotalAnalyzer(unittest.TestCase):

    def setUp(self):
        self.env = patch.dict(
            "os.environ",
            {"VIRUSTOTAL_API_KEY": "test-api-key"}
        )
        self.env.start()
        self.addCleanup(self.env.stop)

    def mock_response(self, status=200, payload=None):
        response = MagicMock()

        response.__enter__.return_value = response
        response.__exit__.return_value = False
        
        response.status_code = status
        response.ok = 200 <= status < 300
        response.headers = {}

        if payload is None:
            payload = {
                "data": {
                    "attributes": {
                        "url": "https://example.com/",
                        "reputation": 10,
                        "last_analysis_date": 1700000000,
                        "last_analysis_stats": {
                            "malicious": 1,
                            "suspicious": 2,
                            "harmless": 60,
                            "undetected": 30,
                            "timeout": 0
                        }
                    }
                }
            }

        response.iter_content.return_value = [
            json.dumps(payload).encode("utf-8")
        ]

        return response

    @patch("backend.intelligence.virustotal_analyzer.requests.get")
    def test_successful_lookup(self, mock_get):

        mock_get.return_value = self.mock_response()

        result = check_virustotal("https://example.com")

        self.assertEqual(result["status"], "found")
        self.assertEqual(result["analysis_stats"]["malicious"], 1)
        self.assertEqual(result["total_engines"], 93)

    def test_missing_api_key(self):

        with patch.dict("os.environ", {}, clear=True):
            result = check_virustotal("https://example.com")

        self.assertEqual(result["status"], "configuration_error")

    def test_invalid_input(self):

        result = check_virustotal("")

        self.assertEqual(result["status"], "invalid_input")

    @patch("backend.intelligence.virustotal_analyzer.requests.get")
    def test_not_found(self, mock_get):

        response = self.mock_response(404)
        mock_get.return_value = response

        result = check_virustotal("https://example.com")

        self.assertEqual(result["status"], "not_found")

    @patch("backend.intelligence.virustotal_analyzer.requests.get")
    def test_rate_limited(self, mock_get):

        mock_get.return_value = self.mock_response(429)

        result = check_virustotal("https://example.com")

        self.assertEqual(result["status"], "rate_limited")
        self.assertEqual(result["http_status"], 429)

    @patch("backend.intelligence.virustotal_analyzer.requests.get")
    def test_authentication_error(self, mock_get):

        mock_get.return_value = self.mock_response(401)

        result = check_virustotal("https://example.com")

        self.assertEqual(result["status"], "authentication_error")

    @patch("backend.intelligence.virustotal_analyzer.requests.get")
    def test_server_error(self, mock_get):

        mock_get.return_value = self.mock_response(503)

        result = check_virustotal("https://example.com")

        self.assertEqual(result["status"], "service_error")

    @patch("backend.intelligence.virustotal_analyzer.requests.get")
    def test_timeout(self, mock_get):

        mock_get.side_effect = requests.exceptions.Timeout()

        result = check_virustotal("https://example.com")

        self.assertEqual(result["status"], "timeout")

    @patch("backend.intelligence.virustotal_analyzer.requests.get")
    def test_connection_error(self, mock_get):

        mock_get.side_effect = requests.exceptions.ConnectionError()

        result = check_virustotal("https://example.com")

        self.assertEqual(result["status"], "connection_error")

    @patch("backend.intelligence.virustotal_analyzer.requests.get")
    def test_invalid_json(self, mock_get):

        response = self.mock_response()
        response.iter_content.return_value = [b"not valid json"]

        mock_get.return_value = response

        result = check_virustotal("https://example.com")

        self.assertEqual(result["status"], "invalid_response")

    @patch("backend.intelligence.virustotal_analyzer.requests.get")
    def test_missing_attributes(self, mock_get):

        response = self.mock_response(
            payload={"data": {}}
        )

        mock_get.return_value = response

        result = check_virustotal("https://example.com")

        self.assertEqual(result["status"], "invalid_response")

    @patch("backend.intelligence.virustotal_analyzer.requests.get")
    def test_invalid_statistics(self, mock_get):

        response = self.mock_response(
            payload={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": "invalid"
                        }
                    }
                }
            }
        )

        mock_get.return_value = response

        result = check_virustotal("https://example.com")

        self.assertEqual(result["status"], "invalid_response")

    @patch("backend.intelligence.virustotal_analyzer.requests.get")
    def test_oversized_response(self, mock_get):

        response = self.mock_response()
        response.iter_content.return_value = [
            b"x" * (2 * 1024 * 1024 + 1)
        ]

        mock_get.return_value = response

        result = check_virustotal("https://example.com")

        self.assertEqual(result["status"], "invalid_response")

    def test_url_encoding(self):

        result = encode_url_id("https://example.com")

        self.assertNotIn("=", result)
        self.assertTrue(isinstance(result, str))


if __name__ == "__main__":
    unittest.main(verbosity=2)
