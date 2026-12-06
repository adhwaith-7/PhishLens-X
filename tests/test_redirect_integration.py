
from urllib.parse import urlparse

from backend.analyzers.redirect_analyzer import analyze_redirects


PUBLIC_IP = "93.184.216.34"


def fake_validator(url):

    parsed = urlparse(url)
    hostname = parsed.hostname

    if hostname == "example.com":
        return {
            "hostname": hostname,
            "port": 443,
            "ip": PUBLIC_IP,
            "parsed": parsed,
            "scheme": "https"
        }, None

    return None, "Destination IP is not publicly routable"


def fake_request(url, deadline, validator_func):

    destination, error = validator_func(url)

    if error:
        return None, error

    routes = {
        "https://example.com/": (
            302,
            "http://127.0.0.1/"
        ),
        "https://example.com/metadata": (
            302,
            "http://169.254.169.254/"
        ),
        "https://example.com/private": (
            302,
            "http://192.168.1.1/"
        ),
        "https://example.com/loop": (
            302,
            "/loop"
        )
    }

    response = routes.get(url)

    if response is None:
        return {
            "status_code": 200,
            "location": None,
            "resolved_ip": destination["ip"]
        }, None

    return {
        "status_code": response[0],
        "location": response[1],
        "resolved_ip": destination["ip"]
    }, None


def main():

    tests = []

    scenarios = [
        (
            "Redirect to localhost blocked",
            "https://example.com/"
        ),
        (
            "Redirect to cloud metadata blocked",
            "https://example.com/metadata"
        ),
        (
            "Redirect to private IP blocked",
            "https://example.com/private"
        )
    ]

    for name, url in scenarios:

        result = analyze_redirects(
            url,
            request_func=fake_request,
            validator_func=fake_validator
        )

        tests.append((
            name,
            result["status"] == "request_error"
            and len(result["redirect_chain"]) == 1
        ))

    # Redirect loop
    result = analyze_redirects(
        "https://example.com/loop",
        request_func=fake_request,
        validator_func=fake_validator
    )

    tests.append((
        "Redirect loop detected",
        result["status"] == "redirect_loop"
    ))

    # Normal response
    result = analyze_redirects(
        "https://example.com/normal",
        request_func=fake_request,
        validator_func=fake_validator
    )

    tests.append((
        "Normal response completes successfully",
        result["status"] == "success"
    ))

    passed = 0
    failed = 0

    print("\nPHISHLENS X REDIRECT INTEGRATION TESTS")
    print("=" * 50)

    for name, condition in tests:

        status = "PASS" if condition else "FAIL"
        print(f"[{status}] {name}")

        if condition:
            passed += 1
        else:
            failed += 1

    print("=" * 50)
    print(f"Passed: {passed}")
    print(f"Failed: {failed}")

    return failed == 0


if __name__ == "__main__":

    if not main():
        raise SystemExit(1)
