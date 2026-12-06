
from backend.analyzers.redirect_analyzer import (
    validate_destination,
    normalize_url,
    analyze_redirects
)


def main():

    passed = 0
    failed = 0

    tests = []

    # Test 1: Public IPv4
    destination, error = validate_destination("http://8.8.8.8")
    tests.append(("Public IPv4 accepted", destination is not None and error is None))

    # Test 2: Loopback IPv4
    destination, error = validate_destination("http://127.0.0.1")
    tests.append(("Loopback IPv4 rejected", destination is None))

    # Test 3: Private IPv4
    destination, error = validate_destination("http://192.168.1.1")
    tests.append(("Private IPv4 rejected", destination is None))

    # Test 4: Unsupported scheme
    destination, error = validate_destination("ftp://example.com")
    tests.append(("Unsupported scheme rejected", destination is None))

    # Test 5: Credentials
    destination, error = validate_destination("http://user:password@example.com")
    tests.append(("URL credentials rejected", destination is None))

    # Test 6: Non-standard port
    destination, error = validate_destination("http://example.com:8080")
    tests.append(("Non-standard port rejected", destination is None))

    # Test 7: URL normalization
    normalized = normalize_url("HTTPS://Example.COM")
    tests.append(("URL normalization", normalized == "https://example.com/"))

    # Test 8: Empty URL
    result = analyze_redirects("")
    tests.append(("Empty URL rejected", result.get("status") == "invalid_url"))

    # Test 9: Invalid scheme
    result = analyze_redirects("file:///etc/passwd")
    tests.append((
        "Invalid scheme rejected by analyzer",
        result.get("status") in ("invalid_url", "request_error")
    ))

    # Test 10: Public hostname
    destination, error = validate_destination("https://example.com")
    tests.append((
        "Public hostname resolves successfully",
        destination is not None and error is None
    ))

    # Test 11: IPv6 loopback
    destination, error = validate_destination("http://[::1]")
    tests.append(("IPv6 loopback rejected", destination is None))

    # Test 12: Cloud metadata IP
    destination, error = validate_destination("http://169.254.169.254")
    tests.append(("Cloud metadata IP rejected", destination is None))

    # Test 13: Localhost
    destination, error = validate_destination("http://localhost")
    tests.append(("Localhost rejected", destination is None))

    # Test 14: Invalid port
    destination, error = validate_destination("http://example.com:99999")
    tests.append(("Invalid port rejected", destination is None))

    # Print results
    print("\nPHISHLENS X REDIRECT ANALYZER TESTS")
    print("=" * 45)

    for name, condition in tests:
        result = "PASS" if condition else "FAIL"
        print(f"[{result}] {name}")

        if condition:
            passed += 1
        else:
            failed += 1

    print("=" * 45)
    print(f"Passed: {passed}")
    print(f"Failed: {failed}")

    return failed == 0


if __name__ == "__main__":
    success = main()

    if not success:
        raise SystemExit(1)
