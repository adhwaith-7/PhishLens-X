
from backend.intelligence.threat_intel import check_urlhaus


test_urls = [
    "https://google.com",
    "https://github.com",
    "http://example.com"
]

for url in test_urls:

    print("\n" + "=" * 60)
    print("URLhaus investigation:", url)

    result = check_urlhaus(url)

    for key, value in result.items():
        print(f"{key}: {value}")
