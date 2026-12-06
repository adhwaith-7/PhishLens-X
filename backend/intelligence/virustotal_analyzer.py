
import os
import base64
import json

import requests


VIRUSTOTAL_API = "https://www.virustotal.com/api/v3"

CONNECT_TIMEOUT = 5
READ_TIMEOUT = 10
MAX_RESPONSE_SIZE = 2 * 1024 * 1024


def encode_url_id(url):
    """
    Encode a URL into the identifier format
    required by VirusTotal API v3.
    """

    return base64.urlsafe_b64encode(
        url.encode("utf-8")
    ).decode("ascii").rstrip("=")


def error_result(status, message, http_status=None):
    result = {
        "source": "VirusTotal",
        "status": status,
        "error": message
    }

    if http_status is not None:
        result["http_status"] = http_status

    return result


def check_virustotal(url):

    if not isinstance(url, str) or not url.strip():
        return error_result(
            "invalid_input",
            "A valid URL is required"
        )

    api_key = os.getenv("VIRUSTOTAL_API_KEY")

    if not api_key:
        return error_result(
            "configuration_error",
            "VirusTotal API key is not configured"
        )

    headers = {
        "x-apikey": api_key,
        "Accept": "application/json"
    }

    endpoint = (
        f"{VIRUSTOTAL_API}/urls/{encode_url_id(url)}"
    )

    try:
        with requests.get(
            endpoint,
            headers=headers,
            timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
            stream=True,
            allow_redirects=False
        ) as response:

            if response.status_code == 404:
                return {
                    "source": "VirusTotal",
                    "status": "not_found",
                    "message": "URL has no existing VirusTotal analysis"
                }

            if response.status_code == 429:
                return error_result(
                    "rate_limited",
                    "VirusTotal API rate limit reached",
                    429
                )

            if response.status_code in (401, 403):
                return error_result(
                    "authentication_error",
                    "VirusTotal rejected the API credentials",
                    response.status_code
                )

            if response.status_code >= 500:
                return error_result(
                    "service_error",
                    "VirusTotal service is temporarily unavailable",
                    response.status_code
                )

            if not response.ok:
                return error_result(
                    "api_error",
                    "VirusTotal returned an unsuccessful response",
                    response.status_code
                )

            content_length = response.headers.get("Content-Length")

            if content_length:
                try:
                    if int(content_length) > MAX_RESPONSE_SIZE:
                        return error_result(
                            "invalid_response",
                            "VirusTotal response exceeded the size limit"
                        )
                except ValueError:
                    return error_result(
                        "invalid_response",
                        "VirusTotal returned an invalid content length"
                    )

            body = bytearray()

            for chunk in response.iter_content(chunk_size=16384):

                if not chunk:
                    continue

                body.extend(chunk)

                if len(body) > MAX_RESPONSE_SIZE:
                    return error_result(
                        "invalid_response",
                        "VirusTotal response exceeded the size limit"
                    )

        try:
            data = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            return error_result(
                "invalid_response",
                "VirusTotal returned invalid JSON"
            )

        if not isinstance(data, dict):
            return error_result(
                "invalid_response",
                "VirusTotal returned an unexpected response structure"
            )

        resource = data.get("data")

        if not isinstance(resource, dict):
            return error_result(
                "invalid_response",
                "VirusTotal response is missing data"
            )

        attributes = resource.get("attributes")

        if not isinstance(attributes, dict):
            return error_result(
                "invalid_response",
                "VirusTotal response is missing attributes"
            )

        stats = attributes.get("last_analysis_stats")

        if not isinstance(stats, dict):
            return error_result(
                "invalid_response",
                "VirusTotal analysis statistics are unavailable"
            )

        stat_names = (
            "malicious",
            "suspicious",
            "harmless",
            "undetected",
            "timeout"
        )

        normalized_stats = {}

        for name in stat_names:
            value = stats.get(name, 0)

            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value < 0
            ):
                return error_result(
                    "invalid_response",
                    "VirusTotal returned invalid analysis statistics"
                )

            normalized_stats[name] = value

        return {
            "source": "VirusTotal",
            "status": "found",
            "url": attributes.get("url"),
            "reputation": attributes.get("reputation"),
            "analysis_date": attributes.get("last_analysis_date"),
            "analysis_stats": normalized_stats,
            "total_engines": sum(normalized_stats.values())
        }

    except requests.exceptions.Timeout:
        return error_result(
            "timeout",
            "VirusTotal lookup timed out"
        )

    except requests.exceptions.RequestException:
        return error_result(
            "connection_error",
            "Could not connect to VirusTotal"
        )

    except Exception:
        return error_result(
            "error",
            "Unexpected VirusTotal analysis failure"
        )
