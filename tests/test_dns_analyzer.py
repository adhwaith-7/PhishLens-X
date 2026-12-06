
import asyncio
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

import dns.exception
import dns.resolver

from backend.intelligence.dns_analyzer import (
    normalize_hostname,
    get_registrable_domain,
    query_dns_async,
    get_dns_records,
    get_email_security,
    empty_dns_result,
    _get_dns_records_async,
)


class TestDNSValidation(unittest.TestCase):

    def test_valid_hostname(self):
        self.assertEqual(
            normalize_hostname("www.google.com"),
            "www.google.com"
        )

    def test_hostname_normalization(self):
        self.assertEqual(
            normalize_hostname("  WWW.Google.COM. "),
            "www.google.com"
        )

    def test_invalid_hostname(self):
        invalid_domains = [
            None,
            "",
            "localhost",
            "127.0.0.1",
            "https://google.com",
            "google.com/path",
            "invalid domain.com",
            "-invalid.com",
            "invalid-.com",
            "a" * 64 + ".com",
        ]

        for domain in invalid_domains:
            with self.subTest(domain=domain):
                self.assertIsNone(normalize_hostname(domain))

    def test_idn_hostname(self):
        result = normalize_hostname("bücher.de")

        self.assertEqual(result, "xn--bcher-kva.de")

    def test_registrable_domain(self):
        self.assertEqual(
            get_registrable_domain("www.example.com"),
            "example.com"
        )

    def test_empty_result_helper(self):
        result = empty_dns_result("timeout")

        self.assertEqual(
            result,
            {
                "status": "timeout",
                "records": [],
                "count": 0
            }
        )


class TestDNSQueryAsync(unittest.IsolatedAsyncioTestCase):

    async def test_successful_a_record_lookup(self):

        resolver = MagicMock()
        resolver.resolve = AsyncMock()

        answer = MagicMock()
        answer.rrset = [1]
        answer.__iter__.return_value = iter(["142.251.43.142"])

        resolver.resolve.return_value = answer

        result = await query_dns_async(
            resolver,
            "google.com",
            "A"
        )

        self.assertEqual(result["status"], "found")
        self.assertEqual(result["records"], ["142.251.43.142"])
        self.assertEqual(result["count"], 1)

    async def test_no_records(self):

        resolver = MagicMock()
        resolver.resolve = AsyncMock()

        answer = MagicMock()
        answer.rrset = None

        resolver.resolve.return_value = answer

        result = await query_dns_async(
            resolver,
            "google.com",
            "AAAA"
        )

        self.assertEqual(result["status"], "no_records")
        self.assertEqual(result["records"], [])
        self.assertEqual(result["count"], 0)

    async def test_nxdomain(self):

        resolver = MagicMock()
        resolver.resolve = AsyncMock(
            side_effect=dns.resolver.NXDOMAIN()
        )

        result = await query_dns_async(
            resolver,
            "invalid.example",
            "A"
        )

        self.assertEqual(result["status"], "domain_not_found")

    async def test_no_nameservers(self):

        resolver = MagicMock()
        resolver.resolve = AsyncMock(
            side_effect=dns.resolver.NoNameservers()
        )

        result = await query_dns_async(
            resolver,
            "google.com",
            "A"
        )

        self.assertEqual(result["status"], "no_nameservers")

    async def test_timeout(self):

        resolver = MagicMock()
        resolver.resolve = AsyncMock(
            side_effect=dns.resolver.LifetimeTimeout()
        )

        result = await query_dns_async(
            resolver,
            "google.com",
            "A"
        )

        self.assertEqual(result["status"], "timeout")

    async def test_txt_record(self):

        resolver = MagicMock()
        resolver.resolve = AsyncMock()

        answer = MagicMock()
        answer.rrset = [1]

        txt_record = MagicMock()
        txt_record.strings = [
            b"v=spf1 ",
            b"include:google.com ",
            b"~all"
        ]

        answer.__iter__.return_value = iter([txt_record])
        resolver.resolve.return_value = answer

        result = await query_dns_async(
            resolver,
            "google.com",
            "TXT"
        )

        self.assertEqual(result["status"], "found")
        self.assertEqual(
            result["records"],
            ["v=spf1 include:google.com ~all"]
        )

    async def test_generic_dns_error(self):

        resolver = MagicMock()
        resolver.resolve = AsyncMock(
            side_effect=dns.exception.DNSException(
                "Simulated DNS failure"
            )
        )

        result = await query_dns_async(
            resolver,
            "google.com",
            "A"
        )

        self.assertEqual(result["status"], "dns_error")

    async def test_cancellation_propagates(self):

        resolver = MagicMock()
        resolver.resolve = AsyncMock(
            side_effect=asyncio.CancelledError()
        )

        with self.assertRaises(asyncio.CancelledError):
            await query_dns_async(
                resolver,
                "google.com",
                "A"
            )


class TestEmailSecurity(unittest.TestCase):

    def test_spf_and_dmarc_extraction(self):

        domain_records = {
            "TXT": {
                "status": "found",
                "records": [
                    "v=spf1 include:example.com ~all",
                    "other-record"
                ],
                "count": 2
            }
        }

        dmarc_result = {
            "status": "found",
            "records": [
                "v=DMARC1; p=reject"
            ],
            "count": 1
        }

        result = get_email_security(
            domain_records,
            dmarc_result
        )

        self.assertTrue(result["spf"]["found"])
        self.assertTrue(result["dmarc"]["found"])

        self.assertEqual(
            result["spf"]["records"],
            ["v=spf1 include:example.com ~all"]
        )

        self.assertEqual(
            result["dmarc"]["records"],
            ["v=DMARC1; p=reject"]
        )


class TestDNSInvestigationAsync(unittest.IsolatedAsyncioTestCase):

    @patch(
        "backend.intelligence.dns_analyzer.create_async_dns_resolver"
    )
    async def test_full_dns_investigation(self, mock_resolver_factory):

        responses = {
            ("www.example.com", "A"): {
                "status": "found",
                "records": ["1.2.3.4"],
                "count": 1
            },
            ("www.example.com", "AAAA"): {
                "status": "no_records",
                "records": [],
                "count": 0
            },
            ("www.example.com", "CNAME"): {
                "status": "no_records",
                "records": [],
                "count": 0
            },
            ("example.com", "MX"): {
                "status": "found",
                "records": ["10 mail.example.com."],
                "count": 1
            },
            ("example.com", "NS"): {
                "status": "found",
                "records": ["ns1.example.com."],
                "count": 1
            },
            ("example.com", "TXT"): {
                "status": "found",
                "records": [
                    "v=spf1 include:mail.example.com ~all",
                    "other-record"
                ],
                "count": 2
            },
            ("_dmarc.example.com", "TXT"): {
                "status": "found",
                "records": ["v=DMARC1; p=reject"],
                "count": 1
            }
        }

        async def fake_resolve(name, record_type, **kwargs):

            return_value = responses[(name, record_type)]

            answer = MagicMock()

            if return_value["status"] == "no_records":
                answer.rrset = None
                return answer

            answer.rrset = [1]

            if record_type == "TXT":
                records = []

                for record in return_value["records"]:
                    item = MagicMock()
                    item.strings = [record.encode()]
                    records.append(item)

                answer.__iter__.return_value = iter(records)

            else:
                answer.__iter__.return_value = iter(
                    return_value["records"]
                )

            return answer

        resolver = MagicMock()
        resolver.resolve = AsyncMock(side_effect=fake_resolve)

        mock_resolver_factory.return_value = resolver

        result = await _get_dns_records_async(
            "www.example.com",
            "example.com",
            ["192.0.2.1"]
        )

        self.assertEqual(result["hostname"], "www.example.com")
        self.assertEqual(result["registrable_domain"], "example.com")
        self.assertEqual(result["status"], "completed")

        self.assertEqual(
            result["email_security"]["spf"]["records"],
            ["v=spf1 include:mail.example.com ~all"]
        )

        self.assertTrue(result["email_security"]["spf"]["found"])
        self.assertTrue(result["email_security"]["dmarc"]["found"])

        self.assertEqual(resolver.resolve.await_count, 7)

        self.assertIn("hostname_records", result)
        self.assertIn("domain_records", result)
        self.assertIn("email_security", result)

    @patch(
        "backend.intelligence.dns_analyzer.create_async_dns_resolver"
    )
    async def test_total_timeout_cancels_pending_queries(
        self,
        mock_resolver_factory
    ):

        started = asyncio.Event()
        cancelled = asyncio.Event()

        async def slow_resolve(*args, **kwargs):
            started.set()

            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                cancelled.set()
                raise

        resolver = MagicMock()
        resolver.resolve = AsyncMock(side_effect=slow_resolve)

        mock_resolver_factory.return_value = resolver

        with patch(
            "backend.intelligence.dns_analyzer.TOTAL_TIMEOUT",
            0.05
        ):
            result = await _get_dns_records_async(
                "example.com",
                "example.com",
                ["192.0.2.1"]
            )

        self.assertTrue(started.is_set())
        self.assertTrue(cancelled.is_set())
        self.assertEqual(result["status"], "failed")

        for section in (
            result["hostname_records"],
            result["domain_records"]
        ):
            for record in section.values():
                self.assertEqual(record["status"], "timeout")

    async def test_invalid_domain_does_not_run_dns(self):

        result = get_dns_records("localhost")

        self.assertEqual(result["status"], "invalid_domain")
        self.assertIsNone(result["registrable_domain"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
