from backend.analyzers.brand_analyzer import detect_brand_impersonation


test_cases = [
    ("amazon.com", False),
    ("www.amazon.com", False),
    ("amazon-login.com", True),
    ("amaz0n.com", True),
    ("arnazon.com", True),
    ("amzon.com", True),
    ("secure-amaz0n-login.com", True),
    ("google-security.com", True),
    ("paypal.com", False),
    ("github.com", False),
    ("example.com", False),
]


passed = 0
failed = 0

for domain, expected in test_cases:
    findings = detect_brand_impersonation(domain)
    actual = bool(findings)

    if actual == expected:
        print(f"[PASS] {domain}")
        passed += 1
    else:
        print(f"[FAIL] {domain}")
        print(f"Expected: {expected}, Got: {actual}")
        print(f"Findings: {findings}")
        failed += 1

print("\n" + "=" * 40)
print(f"Passed: {passed}")
print(f"Failed: {failed}")
print("=" * 40)

assert failed == 0, "Brand analyzer regression tests failed!"