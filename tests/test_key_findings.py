
from backend.detection.investigation_engine import build_key_findings


print("\nKEY FINDINGS TEST")
print("=" * 45)

# Test 1: Basic suspicious URL
findings = build_key_findings(
    {
        "uses_https": False,
        "is_ip_address": True,
        "suspicious_keywords": ["login", "verify"]
    },
    {},
    [],
    {}
)

assert len(findings) == 4
print("[PASS] HTTP, IP and suspicious keyword findings")


# Test 2: Unicode indicators
findings = build_key_findings(
    {"uses_https": True},
    {
        "mixed_scripts": True,
        "confusable_characters": True
    },
    [],
    {}
)

assert len(findings) == 2
print("[PASS] Unicode findings")


# Test 3: Brand impersonation
findings = build_key_findings(
    {"uses_https": True},
    {},
    [{"brand": "Amazon"}],
    {}
)

assert len(findings) == 1
assert findings[0]["indicator"] == "Possible brand impersonation"
print("[PASS] Brand impersonation finding")


# Test 4: Threat intelligence evidence
findings = build_key_findings(
    {"uses_https": True},
    {},
    [],
    {
        "evidence": [
            {
                "indicator": "URLhaus match",
                "reason": "URL matched a known malicious entry."
            },
            {
                "indicator": "VirusTotal detections",
                "reason": "Multiple security engines flagged the URL."
            }
        ]
    }
)

assert len(findings) == 2
print("[PASS] Threat intelligence findings")


# Test 5: Analyzer failures
findings = build_key_findings(
    {"status": "analysis_error"},
    {"status": "analysis_error"},
    {"status": "analysis_error"},
    {}
)

assert len(findings) == 3
print("[PASS] Analyzer errors are reported")


# Test 6: Unexpected input structures
findings = build_key_findings(
    None,
    None,
    [None, "invalid", {"brand": "Google"}],
    {"evidence": [None, "invalid"]}
)

assert len(findings) == 1
print("[PASS] Unexpected structures handled safely")


print("=" * 45)
print("All key findings tests passed!")
