
from backend.detection.investigation_engine import build_analysis_coverage


analyses = {
    "url_analysis": {"status": "success"},

    "dns_analysis": {"status": "analysis_error"},

    "ip_analysis": [
        {"status": "success"},
        {"status": "analysis_error"}
    ],

    "asn_analysis": [],

    "registration_analysis": {"status": "success"}
}

result = build_analysis_coverage(analyses)

expected = {
    "completed_count": 2,
    "partial_count": 1,
    "failed_count": 1,
    "skipped_count": 1,
    "total_count": 5
}

print("\nREPORT COVERAGE TEST")
print("=" * 40)

for key, expected_value in expected.items():
    actual_value = result[key]

    if actual_value == expected_value:
        print(f"[PASS] {key}: {actual_value}")
    else:
        print(
            f"[FAIL] {key}: "
            f"Expected {expected_value}, got {actual_value}"
        )

assert all(
    result[key] == value
    for key, value in expected.items()
), "Coverage tests failed!"

assert "ip_analysis" in result["details"]["partial"]
assert "dns_analysis" in result["details"]["failed"]
assert "asn_analysis" in result["details"]["skipped"]

print("\nAll coverage tests passed!")
