
import os
import ipaddress
import requests


IPINFO_API = "https://api.ipinfo.io/lite"


def lookup_asn(address):

    # 1. Validate IP address
    try:
        ip = ipaddress.ip_address(address.strip())

    except ValueError:
        return {
            "ip": address,
            "status": "invalid_ip",
            "error": "Invalid IP address"
        }

    # 2. Only investigate public unicast IP addresses
    if not ip.is_global or ip.is_multicast:
        return {
            "ip": str(ip),
            "status": "skipped",
            "reason": "IP is not a globally routable unicast address"
        }

    # 3. Retrieve API token
    token = os.getenv("IPINFO_TOKEN")

    if not token:
        return {
            "ip": str(ip),
            "status": "configuration_error",
            "error": "IPINFO_TOKEN environment variable is missing"
        }

    # 4. Query IPinfo Lite
    try:
        response = requests.get(
            f"{IPINFO_API}/{ip}",
            params={"token": token},
            timeout=10
        )

        response.raise_for_status()
        data = response.json()

        return {
            "ip": data.get("ip", str(ip)),
            "status": "success",
            "asn": data.get("asn"),
            "organization": data.get("as_name"),
            "organization_domain": data.get("as_domain"),
            "country": data.get("country"),
            "country_code": data.get("country_code"),
            "continent": data.get("continent"),
            "continent_code": data.get("continent_code"),
            "source": "IPinfo Lite"
        }

    except requests.exceptions.Timeout:
        return {
            "ip": str(ip),
            "status": "timeout",
            "error": "IP intelligence lookup timed out"
        }

    except requests.exceptions.HTTPError as error:
        return {
            "ip": str(ip),
            "status": "api_error",
            "error": str(error),
            "http_status": (
                error.response.status_code
                if error.response is not None
                else None
            )
        }

    except requests.exceptions.RequestException as error:
        return {
            "ip": str(ip),
            "status": "connection_error",
            "error": str(error)
        }

    except ValueError:
        return {
            "ip": str(ip),
            "status": "invalid_response",
            "error": "API returned invalid JSON"
        }
