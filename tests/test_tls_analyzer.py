
from unittest.mock import patch

from backend.intelligence.tls_analyzer import analyze_tls


def run_test(name, condition):
    status = "PASS" if condition else "FAIL"
    print(f"[{status}] {name}")
    return condition


def main():

    tests = []

    # Test 1: HTTP URL
    result = analyze_tls("http://example.com")

    tests.append((
        "HTTP URL marked not applicable",
        result.get("status") == "not_applicable"
    ))

    # Test 2: Missing hostname
    result = analyze_tls("https://")

    tests.append((
        "Missing hostname rejected",
        result.get("status") == "invalid_url"
    ))

    # Test 3: Non-standard port
    result = analyze_tls("https://example.com:8443")

    tests.append((
        "Non-standard HTTPS port rejected",
        result.get("status") == "rejected"
    ))

    # Test 4: Credentials
    result = analyze_tls("https://user:password@example.com")

    tests.append((
        "Credentials rejected",
        result.get("status") == "rejected"
    ))

    # Test 5: Localhost
    with patch(
        "backend.intelligence.tls_analyzer.socket.getaddrinfo",
        return_value=[
            (2, 1, 6, "", ("127.0.0.1", 443))
        ]
    ):
        result = analyze_tls("https://example.com")

    tests.append((
        "Private DNS destination rejected",
        result.get("status") == "rejected"
    ))

    # Test 6: Connection uses validated IP
    with patch(
        "backend.intelligence.tls_analyzer.socket.getaddrinfo",
        return_value=[
            (2, 1, 6, "", ("93.184.216.34", 443))
        ]
    ), patch(
        "backend.intelligence.tls_analyzer.socket.create_connection"
    ) as mock_connect:

        mock_connect.side_effect = OSError("Simulated connection failure")

        result = analyze_tls("https://example.com")

        connection_address = mock_connect.call_args[0][0]

    tests.append((
        "Connection uses pinned IP",
        connection_address == ("93.184.216.34", 443)
    ))

    # Print results
    passed = 0
    failed = 0

    print("\nPHISHLENS X TLS ANALYZER TESTS")
    print("=" * 45)

    for name, condition in tests:

        if run_test(name, condition):
            passed += 1
        else:
            failed += 1

    print("=" * 45)
    print(f"Passed: {passed}")
    print(f"Failed: {failed}")

    return failed == 0


if __name__ == "__main__":

    if not main():
        raise SystemExit(1)
