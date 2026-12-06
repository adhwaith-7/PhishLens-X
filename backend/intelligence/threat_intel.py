
import os
import requests


URLHAUS_API = "https://urlhaus-api.abuse.ch/v1/url/"


def check_urlhaus(url):

    auth_key = os.getenv("URLHAUS_AUTH_KEY")

    if not auth_key:
        return {
            "source": "URLhaus",
            "status": "configuration_error",
            "error": "URLHAUS_AUTH_KEY is missing"
        }

    headers = {
        "Auth-Key": auth_key,
        "User-Agent": "PhishLens-X/0.1"
    }

    try:
        response = requests.post(
            URLHAUS_API,
            headers=headers,
            data={"url": url},
            timeout=15
        )

        response.raise_for_status()

        data = response.json()

        query_status = data.get("query_status")

        if query_status == "no_results":
            return {
                "source": "URLhaus",
                "status": "not_found",
                "matched": False,
                "message": "No matching URL found in URLhaus"
            }

        if query_status != "ok":
            return {
                "source": "URLhaus",
                "status": "lookup_error",
                "query_status": query_status
            }

        return {
            "source": "URLhaus",
            "status": "found",
            "matched": True,
            "url": data.get("url"),
            "url_status": data.get("url_status"),
            "threat": data.get("threat"),
            "tags": data.get("tags", []),
            "date_added": data.get("date_added"),
            "last_online": data.get("last_online"),
            "reporter": data.get("reporter"),
            "reference": data.get("urlhaus_reference")
        }

    except requests.exceptions.Timeout:
        return {
            "source": "URLhaus",
            "status": "timeout",
            "error": "URLhaus lookup timed out"
        }

    except requests.exceptions.HTTPError as error:
        return {
            "source": "URLhaus",
            "status": "api_error",
            "http_status": (
                error.response.status_code
                if error.response is not None
                else None
            ),
            "error": str(error)
        }

    except requests.exceptions.RequestException as error:
        return {
            "source": "URLhaus",
            "status": "connection_error",
            "error": str(error)
        }

    except ValueError:
        return {
            "source": "URLhaus",
            "status": "invalid_response",
            "error": "URLhaus returned invalid JSON"
        }
