
from pprint import pprint

from backend.detection.investigation_engine import investigate_url


test_urls = [
    "https://google.com",
    "http://amazon-login.com/login/verify",
    "http://127.0.0.1"
]

for url in test_urls:

    print("\n" + "=" * 70)
    print("INVESTIGATION:", url)
    print("=" * 70)

    try:
        result = investigate_url(
            url,
            include_external_intel=True
        )

        pprint(result, sort_dicts=False)

    except Exception as error:
        print("INVESTIGATION FAILED:", repr(error))
