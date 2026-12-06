
import socket
import ssl
import ipaddress

from datetime import datetime, timezone
from urllib.parse import urlparse


REQUEST_TIMEOUT = 8
MAX_URL_LENGTH = 2048


def analyze_tls(url):

    if not isinstance(url, str) or not url.strip():
        return {
            "status": "invalid_url",
            "error": "URL is empty or invalid"
        }

    if len(url) > MAX_URL_LENGTH:
        return {
            "status": "invalid_url",
            "error": "URL exceeds maximum allowed length"
        }

    try:
        parsed = urlparse(url)

        hostname = parsed.hostname

        if not hostname:
            return {
                "status": "invalid_url",
                "error": "Hostname is missing"
            }

        if parsed.scheme.lower() != "https":
            return {
                "status": "not_applicable",
                "hostname": hostname,
                "reason": "TLS analysis requires HTTPS"
            }

        if parsed.username or parsed.password:
            return {
                "status": "rejected",
                "hostname": hostname,
                "reason": "URLs containing credentials are not allowed"
            }

        if "%" in hostname:
            return {
                "status": "rejected",
                "hostname": hostname,
                "reason": "Scoped IP addresses are not allowed"
            }

        if parsed.port not in (None, 443):
            return {
                "status": "rejected",
                "hostname": hostname,
                "reason": "Only standard HTTPS port 443 is supported"
            }

        # Normalize internationalized domain names.
        try:
            ip = ipaddress.ip_address(hostname)
            ascii_hostname = str(ip)
        except ValueError:
            ascii_hostname = hostname.encode("idna").decode("ascii")

        # Resolve hostname.
        addresses = socket.getaddrinfo(
            ascii_hostname,
            443,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM
        )

        resolved_ips = set()

        for result in addresses:

            address = result[4][0]
            ip = ipaddress.ip_address(address)

            if not ip.is_global or ip.is_multicast:
                return {
                    "status": "rejected",
                    "hostname": ascii_hostname,
                    "reason": "Hostname resolves to a non-public IP address"
                }

            resolved_ips.add(str(ip))

        if not resolved_ips:
            return {
                "status": "connection_error",
                "hostname": ascii_hostname,
                "error": "No IP addresses found"
            }

        # Prefer IPv4 for deterministic connection selection.
        pinned_ip = sorted(
            resolved_ips,
            key=lambda value: (
                ipaddress.ip_address(value).version != 4,
                value
            )
        )[0]

        # Preserve normal certificate verification.
        context = ssl.create_default_context()

        # Connect directly to the validated IP.
        with socket.create_connection(
            (pinned_ip, 443),
            timeout=REQUEST_TIMEOUT
        ) as connection:

            # Preserve original hostname for SNI and certificate checks.
            with context.wrap_socket(
                connection,
                server_hostname=ascii_hostname
            ) as tls_socket:

                certificate = tls_socket.getpeercert()

                if not certificate:
                    return {
                        "status": "no_certificate",
                        "hostname": ascii_hostname
                    }

                not_before = datetime.strptime(
                    certificate["notBefore"],
                    "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=timezone.utc)

                not_after = datetime.strptime(
                    certificate["notAfter"],
                    "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=timezone.utc)

                now = datetime.now(timezone.utc)

                days_remaining = (
                    not_after - now
                ).days

                issuer = {
                    key: value
                    for group in certificate.get("issuer", [])
                    for key, value in group
                }

                subject = {
                    key: value
                    for group in certificate.get("subject", [])
                    for key, value in group
                }

                san = [
                    value
                    for name, value in certificate.get(
                        "subjectAltName", []
                    )
                    if name == "DNS"
                ]

                return {
                    "hostname": ascii_hostname,
                    "status": "success",
                    "tls_version": tls_socket.version(),
                    "cipher": tls_socket.cipher()[0],
                    "certificate": {
                        "subject": subject,
                        "issuer": issuer,
                        "valid_from": not_before.isoformat(),
                        "valid_until": not_after.isoformat(),
                        "days_remaining": days_remaining,
                        "is_expired": now > not_after,
                        "subject_alternative_names": san,
                        "san_count": len(san)
                    },
                    "verification": "successful",
                    "resolved_ips": sorted(resolved_ips),
                    "connected_ip": pinned_ip
                }

    except ssl.SSLCertVerificationError:
        return {
            "hostname": hostname,
            "status": "certificate_verification_failed",
            "verification": "failed",
            "error": "TLS certificate verification failed"
        }

    except socket.timeout:
        return {
            "hostname": hostname,
            "status": "timeout",
            "error": "TLS connection timed out"
        }

    except (socket.gaierror, OSError, ssl.SSLError, ValueError):
        return {
            "hostname": hostname,
            "status": "connection_error",
            "error": "TLS connection or destination resolution failed"
        }

    except UnicodeError:
        return {
            "status": "invalid_url",
            "error": "Invalid internationalized hostname"
        }
