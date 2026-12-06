
from backend.detection.investigation_engine import get_analysis_status


test_cases = [
    ({"status": "success"}, "completed"),
    ({"status": "completed"}, "completed"),
    ({"status": "found"}, "completed"),
    ({"status": "not_found"}, "completed"),
    ({"status": "no_records"}, "completed"),
    ({"status": "skipped"}, "skipped"),
    ({"status": "analysis_error"}, "failed"),
    ({"status": "timeout"}, "failed"),
    ({"status": "dns_error"}, "failed"),
    (None, "failed"),
]


passed = 0
failed = 0

for result, expected in test_cases:
    actual = get_analysis_status(result)

    if actual == expected:
        print(f"[PASS] {result} -> {actual}")
        passed += 1
    else:
        print(f"[FAIL] {result}")
        print(f"Expected: {expected}, Got: {actual}")
        failed += 1

print("\n" + "=" * 40)
print(f"Passed: {passed}")
print(f"Failed: {failed}")
print("=" * 40)

assert failed == 0, "Report helper tests failed!"
