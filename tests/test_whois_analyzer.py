
import unittest
import json
import socket
import time
from unittest.mock import patch, MagicMock

import requests

from backend.intelligence.whois_analyzer import (
    analyze_domain_registration,
    get_rdap_endpoint,
    extract_event_date,
    extract_registrar,
    safe_get_json,
    RDAPError,
    PinnedHTTPAdapter,
    PinnedHTTPSConnection,
    read_json_response,
    resolve_public_ips,
    rdap_get,
)


class TestWhoisAnalyzer(unittest.TestCase):

    
    def mock_response(self, status=200, payload=None):
        response = MagicMock()

        response.__enter__.return_value = response
        response.__exit__.return_value = False

        response.status_code = status
        response.ok = 200 <= status < 300
        response.headers = {}

        if payload is None:
            payload = {}

        response.json.return_value = payload

        response.iter_content.side_effect = lambda chunk_size: [
            json.dumps(response.json.return_value).encode("utf-8")
        ]

        response.text = "Registry error"
        response.raise_for_status.return_value = None

        return response


    def bootstrap_response(self):
        return self.mock_response(
            payload={
                "services": [
                    [["com", "net"], ["https://rdap.example.com"]],
                    [["org"], ["https://rdap.example.org"]]
                ]
            }
        )

    def registration_response(self):
        return self.mock_response(
            payload={
                "events": [
                    {
                        "eventAction": "registration",
                        "eventDate": "2020-01-01T00:00:00Z"
                    },
                    {
                        "eventAction": "expiration",
                        "eventDate": "2030-01-01T00:00:00Z"
                    },
                    {
                        "eventAction": "last changed",
                        "eventDate": "2024-01-01T00:00:00Z"
                    }
                ],
                "entities": [
                    {
                        "roles": ["registrar"],
                        "vcardArray": [
                            "vcard",
                            [["fn", {}, "text", "Example Registrar"]]
                        ]
                    }
                ],
                "nameservers": [
                    {"ldhName": "ns1.example.com"},
                    {"ldhName": "ns2.example.com"}
                ],
                "status": ["active"]
            }
        )

    def test_extract_event_date(self):
        events = [
            {
                "eventAction": "registration",
                "eventDate": "2020-01-01T00:00:00Z"
            }
        ]

        self.assertEqual(
            extract_event_date(events, "registration"),
            "2020-01-01T00:00:00Z"
        )

    def test_extract_registrar(self):
        entities = [
            {
                "roles": ["registrar"],
                "vcardArray": [
                    "vcard",
                    [["fn", {}, "text", "Example Registrar"]]
                ]
            }
        ]

        self.assertEqual(
            extract_registrar(entities),
            "Example Registrar"
        )

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_bootstrap_endpoint(self, mock_get):
        mock_get.return_value = self.bootstrap_response()

        endpoint = get_rdap_endpoint("com")

        self.assertEqual(
            endpoint,
            "https://rdap.example.com"
        )

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_successful_registration(self, mock_get):
        mock_get.side_effect = [
            self.bootstrap_response(),
            self.registration_response()
        ]

        result = analyze_domain_registration("example.com")

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["domain"], "example.com")
        self.assertEqual(result["registrar"], "Example Registrar")
        self.assertEqual(len(result["nameservers"]), 2)
        self.assertGreater(result["domain_age_days"], 0)

    def test_empty_domain(self):
        result = analyze_domain_registration("")

        self.assertEqual(
            result["status"],
            "invalid_domain"
        )

    def test_ip_address(self):
        result = analyze_domain_registration("127.0.0.1")

        self.assertEqual(
            result["status"],
            "invalid_domain"
        )

    def test_invalid_domain_format(self):
        invalid_domains = [
            "example",
            "-example.com",
            "example-.com",
            "example..com",
            "example.com/",
            "a" * 64 + ".com"
        ]

        for domain in invalid_domains:
            with self.subTest(domain=domain):
                result = analyze_domain_registration(domain)

                self.assertEqual(
                    result["status"],
                    "invalid_domain"
                )

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_unsupported_tld(self, mock_get):
        mock_get.return_value = self.mock_response(
            payload={"services": []}
        )

        result = analyze_domain_registration("example.invalid")

        self.assertEqual(
            result["status"],
            "unsupported_tld"
        )

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_domain_not_found(self, mock_get):
        mock_get.side_effect = [
            self.bootstrap_response(),
            self.mock_response(status=404)
        ]

        result = analyze_domain_registration("example.com")

        self.assertEqual(
            result["status"],
            "domain_not_found"
        )

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_registry_bad_request(self, mock_get):
        mock_get.side_effect = [
            self.bootstrap_response(),
            self.mock_response(status=400)
        ]

        result = analyze_domain_registration("example.com")

        self.assertEqual(
            result["status"],
            "registry_error"
        )
        self.assertEqual(result["http_status"], 400)

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_timeout(self, mock_get):
        mock_get.side_effect = requests.exceptions.Timeout()

        result = analyze_domain_registration("example.com")

        self.assertEqual(
            result["status"],
            "timeout"
        )

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_connection_error(self, mock_get):
        mock_get.side_effect = requests.exceptions.ConnectionError(
            "Connection failed"
        )

        result = analyze_domain_registration("example.com")

        self.assertEqual(
            result["status"],
            "connection_error"
        )

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_invalid_json(self, mock_get):
        response = self.mock_response()
        response.iter_content.side_effect = None
        response.iter_content.return_value = [b"not valid json"]

        mock_get.return_value = response

        result = analyze_domain_registration("example.com")

        self.assertEqual(
            result["status"],
            "invalid_response"
        )

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_malformed_registration_date(self, mock_get):
        registration = self.registration_response()

        registration.json.return_value["events"][0]["eventDate"] = (
            "not-a-date"
        )

        mock_get.side_effect = [
            self.bootstrap_response(),
            registration
        ]

        result = analyze_domain_registration("example.com")

        # Current behavior: malformed dates fail the lookup.
        # Hardening should improve this later.
        self.assertEqual(result["status"], "success")
        self.assertIsNone(result["domain_age_days"])

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_idn_domain(self, mock_get):
        mock_get.side_effect = [
            self.bootstrap_response(),
            self.registration_response()
        ]

        result = analyze_domain_registration("bücher.com")

        self.assertEqual(result["status"], "success")
        self.assertEqual(
            result["domain"],
            "xn--bcher-kva.com"
        )

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_bootstrap_malformed_schema(self, mock_get):
        mock_get.return_value = self.mock_response(
            payload={"unexpected": []}
        )

        result = analyze_domain_registration("example.com")

        self.assertEqual(result["status"], "invalid_response")

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_bootstrap_invalid_json(self, mock_get):
        response = self.mock_response()
        response.iter_content.side_effect = None
        response.iter_content.return_value = [b"not valid json"]
        mock_get.return_value = response

        result = analyze_domain_registration("example.com")

        self.assertEqual(result["status"], "invalid_response")

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_non_https_registry_endpoint(self, mock_get):
        mock_get.return_value = self.mock_response(
            payload={
                "services": [
                    [["com"], ["http://untrusted.example"]]
                ]
            }
        )

        result = analyze_domain_registration("example.com")

        self.assertNotEqual(result["status"], "success")

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_bootstrap_oversized_response(self, mock_get):
        response = self.bootstrap_response()
        response.headers = {"Content-Length": str(10 * 1024 * 1024)}
        mock_get.return_value = response

        result = analyze_domain_registration("example.com")

        self.assertEqual(result["status"], "invalid_response")

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_rdap_oversized_response(self, mock_get):
        bootstrap = self.bootstrap_response()
        rdap = self.registration_response()
        rdap.headers = {"Content-Length": str(10 * 1024 * 1024)}

        mock_get.side_effect = [bootstrap, rdap]

        result = analyze_domain_registration("example.com")

        self.assertEqual(result["status"], "invalid_response")

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_redirect_response_is_not_followed(self, mock_get):
        response = self.mock_response(status=302)
        response.headers = {
            "Location": "http://127.0.0.1/internal"
        }
        mock_get.return_value = response

        result = analyze_domain_registration("example.com")

        self.assertNotEqual(result["status"], "success")

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_malformed_registry_fields(self, mock_get):
        bootstrap = self.bootstrap_response()
        rdap = self.mock_response(
            payload={
                "events": "not-a-list",
                "entities": None,
                "nameservers": "not-a-list",
                "status": "not-a-list"
            }
        )

        mock_get.side_effect = [bootstrap, rdap]

        result = analyze_domain_registration("example.com")

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["nameservers"], [])
        self.assertEqual(result["registration_status"], [])
        self.assertIsNone(result["registrar"])
        self.assertIsNone(result["domain_age_days"])

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_future_registration_date(self, mock_get):
        bootstrap = self.bootstrap_response()
        rdap = self.registration_response()

        rdap.json.return_value["events"][0]["eventDate"] = (
            "2099-01-01T00:00:00Z"
        )

        mock_get.side_effect = [bootstrap, rdap]

        result = analyze_domain_registration("example.com")

        self.assertTrue(
            result.get("domain_age_days") is None
            or result["domain_age_days"] >= 0
        )

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_raw_exception_not_exposed(self, mock_get):
        mock_get.side_effect = requests.exceptions.ConnectionError(
            "Sensitive internal diagnostic information"
        )

        result = analyze_domain_registration("example.com")

        self.assertNotIn(
            "Sensitive internal diagnostic information",
            str(result)
        )


    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_https_redirect_to_loopback_is_rejected(self, mock_get):
        response = self.mock_response(status=302)
        response.headers = {
            "Location": "https://127.0.0.1/internal"
        }

        # Make the mocked response work with: with rdap_get(...) as response
        mock_get.return_value.__enter__.return_value = response
        mock_get.return_value.__exit__.return_value = False

        result = analyze_domain_registration("example.com")
        
        self.assertNotEqual(result["status"], "success")
        mock_get.assert_called_once()

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    def test_https_redirect_to_private_ip_is_rejected(self, mock_get):
        response = self.mock_response(status=302)
        response.headers = {
            "Location": "https://192.168.1.10/internal"
        }

        mock_get.return_value.__enter__.return_value = response
        mock_get.return_value.__exit__.return_value = False

        result = analyze_domain_registration("example.com")

        self.assertNotEqual(result["status"], "success")
        mock_get.assert_called_once()

    def test_private_ip_resolution_is_rejected(self):
        unsafe_ips = [
            "127.0.0.1",
            "192.168.1.10",
            "169.254.169.254",
        ]

        for ip in unsafe_ips:
            with self.subTest(ip=ip):
                dns_result = [
                    (
                        socket.AF_INET,
                        socket.SOCK_STREAM,
                        socket.IPPROTO_TCP,
                        "",
                        (ip, 443),
                    )
                ]

                with patch(
                    "backend.intelligence.whois_analyzer.socket.getaddrinfo",
                    return_value=dns_result,
                ):
                    with self.assertRaises(RDAPError):
                        safe_get_json(
                            "https://rdap.example.com/domain/example.com",
                            time.monotonic() + 10,
                        )

    @patch("backend.intelligence.whois_analyzer.create_connection")
    def test_pinned_connection_uses_validated_ip(self, mock_create_connection):
        mock_socket = MagicMock()
        mock_create_connection.return_value = mock_socket

        connection = PinnedHTTPSConnection(
            "rdap.example.com",
            pinned_ip="203.0.113.10"
        )

        result = connection._new_conn()

        self.assertIs(result, mock_socket)

        called_address = mock_create_connection.call_args.args[0]

        self.assertEqual(called_address, ("203.0.113.10", 443))
        self.assertEqual(connection.host, "rdap.example.com")

    def test_pinned_ip_is_passed_to_https_connection_pool(self):
        adapter = PinnedHTTPAdapter("203.0.113.10")

        try:
            pool = adapter.poolmanager.connection_from_url(
                "https://rdap.example.com"
            )

            self.assertEqual(
                pool.conn_kw.get("pinned_ip"),
                "203.0.113.10"
            )

            self.assertEqual(
                pool.host,
                "rdap.example.com"
            )

            self.assertIs(
                pool.ConnectionCls,
                PinnedHTTPSConnection
            )

        finally:
            adapter.close()

    @patch("backend.intelligence.whois_analyzer.PinnedHTTPSConnection._new_conn")
    @patch("urllib3.connection._ssl_wrap_socket_and_match_hostname")
    def test_tls_uses_original_hostname_for_sni_and_verification(
        self, mock_tls_wrap, mock_new_conn
    ):
        mock_socket = MagicMock()
        mock_new_conn.return_value = mock_socket
        mock_tls_wrap.return_value = (MagicMock(), True)

        connection = PinnedHTTPSConnection(
            "rdap.example.com",
            pinned_ip="203.0.113.10"
        )

        connection.connect()

        tls_kwargs = mock_tls_wrap.call_args.kwargs

        self.assertEqual(
            tls_kwargs["server_hostname"],
            "rdap.example.com"
        )
        self.assertIsNone(tls_kwargs["assert_hostname"])
        self.assertEqual(tls_kwargs["cert_reqs"], 2)

    @patch("backend.intelligence.whois_analyzer.safe_get_json")
    def test_get_rdap_endpoint_uses_supplied_deadline(self, mock_safe_get_json):
        mock_safe_get_json.return_value = {
            "services": [
                [["com"], ["https://rdap.example.com"]]
            ]
        }

        deadline = 12345.0

        endpoint = get_rdap_endpoint("com", deadline=deadline)

        self.assertEqual(endpoint, "https://rdap.example.com")
        mock_safe_get_json.assert_called_once_with(
            "https://data.iana.org/rdap/dns.json",
            deadline
        )
    
    @patch("backend.intelligence.whois_analyzer.safe_get_json")
    @patch("backend.intelligence.whois_analyzer.get_rdap_endpoint")
    @patch("backend.intelligence.whois_analyzer.time.monotonic", return_value=100.0)
    def test_analysis_uses_one_shared_deadline(
        self, mock_monotonic, mock_get_endpoint, mock_safe_get_json
    ):
        mock_get_endpoint.return_value = "https://rdap.example.com"

        mock_safe_get_json.return_value = {
            "events": [],
            "entities": [],
            "nameservers": [],
            "status": []
        }

        analyze_domain_registration("example.com")

        mock_get_endpoint.assert_called_once_with("com", 120.0)

        mock_safe_get_json.assert_called_once_with(
            "https://rdap.example.com/domain/example.com",
            120.0
        )

    @patch("backend.intelligence.whois_analyzer.time.monotonic")
    def test_read_json_response_rejects_expired_deadline(self, mock_monotonic):
        mock_monotonic.side_effect = [100.0, 121.0]

        response = MagicMock()
        response.headers = {}
        response.iter_content.return_value = iter([
            b'{"events": [],',
            b'"entities": []}'
        ])

        with self.assertRaises(RDAPError) as context:
            read_json_response(response, deadline=120.0)

        self.assertEqual(context.exception.status, "timeout")

    @patch("backend.intelligence.whois_analyzer.socket.getaddrinfo")
    def test_resolve_public_ips_rejects_mixed_public_private_ips(
        self, mock_getaddrinfo
    ):
        mock_getaddrinfo.return_value = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("93.184.216.34", 443)
            ),
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("127.0.0.1", 443)
            )
        ]

        with self.assertRaises(RDAPError):
            resolve_public_ips("rdap.example.com")

    @patch("backend.intelligence.whois_analyzer.socket.getaddrinfo")
    def test_resolve_public_ips_handles_dns_failure(self, mock_getaddrinfo):
        mock_getaddrinfo.side_effect = socket.gaierror(
            "Name or service not known"
        )

        with self.assertRaises(RDAPError):
            resolve_public_ips("rdap.example.com")

    @patch("backend.intelligence.whois_analyzer.resolve_public_ips")
    def test_rdap_get_rejects_malformed_port(self, mock_resolve):
        with self.assertRaises(RDAPError) as context:
            with rdap_get("https://rdap.example.com:abc"):
                pass

        self.assertEqual(context.exception.status, "invalid_response")
        mock_resolve.assert_not_called()

    @patch("backend.intelligence.whois_analyzer.resolve_public_ips")
    def test_rdap_get_rejects_out_of_range_port(self, mock_resolve):
        with self.assertRaises(RDAPError) as context:
            with rdap_get("https://rdap.example.com:99999"):
                pass

        self.assertEqual(context.exception.status, "invalid_response")
        mock_resolve.assert_not_called()

    @patch("backend.intelligence.whois_analyzer.resolve_public_ips")
    def test_rdap_get_rejects_http_url(self, mock_resolve):
        with self.assertRaises(RDAPError) as context:
            with rdap_get("http://rdap.example.com"):
                pass

        self.assertEqual(context.exception.status, "invalid_response")
        mock_resolve.assert_not_called()

    def test_read_json_response_rejects_oversized_content_length(self):
        response = MagicMock()
        response.headers = {
            "Content-Length": str(2 * 1024 * 1024 + 1)
        }

        with self.assertRaises(RDAPError) as context:
            read_json_response(response, deadline=time.monotonic() + 10)

        self.assertEqual(context.exception.status, "invalid_response")
        response.iter_content.assert_not_called()

    def test_read_json_response_rejects_invalid_json(self):
        response = MagicMock()
        response.headers = {}
        response.iter_content.return_value = iter([
            b'{"events": invalid}'
        ])

        with self.assertRaises(RDAPError) as context:
            read_json_response(
                response,
                deadline=time.monotonic() + 10
            )

        self.assertEqual(context.exception.status, "invalid_response")

    def test_read_json_response_rejects_non_dict_json(self):
        response = MagicMock()
        response.headers = {}
        response.iter_content.return_value = iter([
            b'["unexpected", "array"]'
        ])

        with self.assertRaises(RDAPError) as context:
            read_json_response(
                response,
                deadline=time.monotonic() + 10
            )

        self.assertEqual(context.exception.status, "invalid_response")

    def test_read_json_response_rejects_invalid_content_length(self):
        response = MagicMock()
        response.headers = {
            "Content-Length": "unknown"
        }

        with self.assertRaises(RDAPError) as context:
            read_json_response(
                response,
                deadline=time.monotonic() + 10
            )

        self.assertEqual(context.exception.status, "invalid_response")
        response.iter_content.assert_not_called()

    def test_read_json_response_handles_interrupted_stream(self):
        response = MagicMock()
        response.headers = {}
        response.iter_content.side_effect = (
            requests.exceptions.ChunkedEncodingError(
                "Connection interrupted"
            )
        )

        with self.assertRaises(requests.exceptions.ChunkedEncodingError):
            read_json_response(
                response,
                deadline=time.monotonic() + 10
            )

    def test_read_json_response_rejects_oversized_actual_body(self):
        response = MagicMock()
        response.headers = {}

        oversized_chunk = b"a" * (2 * 1024 * 1024 + 1)
        response.iter_content.return_value = iter([
            oversized_chunk
        ])

        with self.assertRaises(RDAPError) as context:
            read_json_response(
                response,
                deadline=time.monotonic() + 10
            )

        self.assertEqual(context.exception.status, "invalid_response")

    @patch("backend.intelligence.whois_analyzer.rdap_get")
    @patch(
        "backend.intelligence.whois_analyzer.time.monotonic",
        return_value=200.0
    )
    def test_safe_get_json_rejects_expired_deadline(
        self, mock_monotonic, mock_rdap_get
    ):
        with self.assertRaises(RDAPError) as context:
            safe_get_json(
                "https://rdap.example.com/domain/example.com",
                deadline=199.0
            )

        self.assertEqual(context.exception.status, "timeout")
        mock_rdap_get.assert_not_called()

if __name__ == "__main__":
    unittest.main(verbosity=2)
