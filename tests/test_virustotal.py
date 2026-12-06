
from backend.intelligence.virustotal_analyzer import (
    check_virustotal
)


test_urls = [
    "https://google.com",
    "https://github.com",
    "http://example.com"
]


for url in test_urls:

    print("\n" + "=" * 60)
    print("VirusTotal investigation:", url)

    result = check_virustotal(url)

    for key, value in result.items():
        print(f"{key}: {value}")
