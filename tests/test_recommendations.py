
from backend.detection.investigation_engine import build_recommendations


print("\nRECOMMENDATIONS TEST")
print("=" * 45)


# Test 1: Critical risk
result = build_recommendations(
    {"risk_score": 85},
    {"failed_count": 0, "partial_count": 0, "skipped_count": 0}
)

assert any("critical risk" in item.lower() for item in result)
print("[PASS] Critical risk recommendation")


# Test 2: High risk
result = build_recommendations(
    {"risk_score": 65},
    {"failed_count": 0, "partial_count": 0, "skipped_count": 0}
)

assert any("high risk" in item.lower() for item in result)
print("[PASS] High risk recommendation")


# Test 3: Medium risk
result = build_recommendations(
    {"risk_score": 45},
    {"failed_count": 0, "partial_count": 0, "skipped_count": 0}
)

assert any("suspicious indicators" in item.lower() for item in result)
print("[PASS] Medium risk recommendation")


# Test 4: Low risk
result = build_recommendations(
    {"risk_score": 25},
    {"failed_count": 0, "partial_count": 0, "skipped_count": 0}
)

assert any("verify the domain" in item.lower() for item in result)
print("[PASS] Low risk recommendation")


# Test 5: Informational risk
result = build_recommendations(
    {"risk_score": 5},
    {"failed_count": 0, "partial_count": 0, "skipped_count": 0}
)

assert any("does not guarantee safety" in item.lower() for item in result)
print("[PASS] Informational risk recommendation")


# Test 6: Failed analysis
result = build_recommendations(
    {"risk_score": 10},
    {"failed_count": 1, "partial_count": 0, "skipped_count": 0}
)

assert any("modules failed" in item.lower() for item in result)
print("[PASS] Failed analysis recommendation")


# Test 7: Partial analysis
result = build_recommendations(
    {"risk_score": 10},
    {"failed_count": 0, "partial_count": 1, "skipped_count": 0}
)

assert any("partially" in item.lower() for item in result)
print("[PASS] Partial analysis recommendation")


# Test 8: Skipped analysis
result = build_recommendations(
    {"risk_score": 10},
    {"failed_count": 0, "partial_count": 0, "skipped_count": 1}
)

assert any("skipped" in item.lower() for item in result)
print("[PASS] Skipped analysis recommendation")


# Test 9: Invalid risk score
result = build_recommendations(
    {"risk_score": "invalid"},
    {"failed_count": 0, "partial_count": 0, "skipped_count": 0}
)

assert len(result) == 1
print("[PASS] Invalid risk score handled")


print("=" * 45)
print("All recommendation tests passed!")
