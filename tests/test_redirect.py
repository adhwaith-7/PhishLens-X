
from backend.analyzers.redirect_analyzer import analyze_redirects


test_urls = [
    "https://google.com",
    "https://github.com",
    "http://example.com",
    "http://127.0.0.1",
    "https://expired.badssl.com"
]

for url in test_urls:

    print("\n" + "=" * 60)
    print("Redirect investigation:", url)

    result = analyze_redirects(url)

    for key, value in result.items():
        print(f"{key}: {value}")
