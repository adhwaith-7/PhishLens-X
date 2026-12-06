
from backend.detection.investigation_engine import validate_public_target


test_cases = [
    ("127.0.0.1", None),
    ("localhost", None),
    ("192.168.1.1", None),
    ("8.8.8.8", None),
    (
        "example.com",
        {
            "hostname_records": {
                "A": {
                    "status": "found",
                    "records": ["93.184.216.34"]
                },
                "AAAA": {
                    "status": "no_records",
                    "records": []
                }
            }
        }
    ),
    (
        "internal.example.com",
        {
            "hostname_records": {
                "A": {
                    "status": "found",
                    "records": ["192.168.1.10"]
                },
                "AAAA": {
                    "status": "no_records",
                    "records": []
                }
            }
        }
    )
]

for hostname, dns_result in test_cases:
    allowed, reason = validate_public_target(
        hostname,
        dns_result
    )

    print("=" * 60)
    print("HOSTNAME:", hostname)
    print("EXTERNAL LOOKUP ALLOWED:", allowed)
    print("REASON:", reason)
