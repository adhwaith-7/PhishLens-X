
import certifi
import socket
import ssl
import ipaddress
import http.client
import time

from urllib.parse import urlparse, urljoin, urlunparse


MAX_REDIRECTS = 10
REQUEST_TIMEOUT = 8
TOTAL_TIMEOUT = 30
MAX_URL_LENGTH = 2048

USER_AGENT = "PhishLens-X/0.2"

REDIRECT_CODES = (301, 302, 303, 307, 308)


class PinnedHTTPConnection(http.client.HTTPConnection):

    def __init__(self, hostname, port, pinned_ip, timeout):
        super().__init__(pinned_ip, port, timeout=timeout)
        self.hostname = hostname
        self.pinned_ip = pinned_ip

    def connect(self):
        self.sock = socket.create_connection(
            (self.pinned_ip, self.port),
            timeout=self.timeout
        )


class PinnedHTTPSConnection(http.client.HTTPSConnection):

    def __init__(self, hostname, port, pinned_ip, timeout):
        context = ssl.create_default_context(
            cafile=certifi.where()
        )

        super().__init__(
            pinned_ip,
            port,
            timeout=timeout,
            context=context
        )

        self.hostname = hostname
        self.pinned_ip = pinned_ip

    def connect(self):
        sock = socket.create_connection(
            (self.pinned_ip, self.port),
            timeout=self.timeout
        )

        try:
            self.sock = self._context.wrap_socket(
                sock,
                server_hostname=self.hostname
            )
        except Exception:
            sock.close()
            raise


def validate_destination(url):

    try:
        if not isinstance(url, str) or not url:
            return None, "Invalid URL"

        if len(url) > MAX_URL_LENGTH:
            return None, "URL exceeds maximum allowed length"

        if any(ord(char) < 32 or ord(char) == 127 for char in url):
            return None, "URL contains invalid control characters"

        if "\\" in url:
            return None, "Backslashes are not allowed in URLs"

        parsed = urlparse(url)

        scheme = parsed.scheme.lower()

        if scheme not in ("http", "https"):
            return None, "Unsupported URL scheme"

        if not parsed.hostname:
            return None, "Hostname is missing"

        if parsed.username or parsed.password:
            return None, "URLs containing credentials are not allowed"

        hostname = parsed.hostname

        if "%" in hostname:
            return None, "Scoped IP addresses are not allowed"

        port = parsed.port

        if port is None:
            port = 443 if scheme == "https" else 80

        expected_port = 443 if scheme == "https" else 80

        if port != expected_port:
            return None, "Only standard HTTP and HTTPS ports are allowed"

        # Handle IP addresses directly.
        try:
            ip = ipaddress.ip_address(hostname)

            if not ip.is_global or ip.is_multicast:
                return None, "Destination IP is not publicly routable"

            return {
                "hostname": hostname,
                "port": port,
                "ip": str(ip),
                "parsed": parsed,
                "scheme": scheme
            }, None

        except ValueError:
            pass

        # Convert internationalized hostnames to ASCII.
        try:
            ascii_hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError:
            return None, "Invalid internationalized hostname"

        if len(ascii_hostname) > 253:
            return None, "Hostname exceeds maximum allowed length"

        # Resolve DNS and validate every returned address.
        addresses = socket.getaddrinfo(
            ascii_hostname,
            port,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM
        )

        resolved_ips = set()

        for result in addresses:
            address = result[4][0]

            ip = ipaddress.ip_address(address)

            if not ip.is_global or ip.is_multicast:
                return None, (
                    "Hostname resolves to a non-public IP address"
                )

            resolved_ips.add(str(ip))

        if not resolved_ips:
            return None, "No IP addresses found"

        # Deterministic selection, preferring IPv4.
        pinned_ip = sorted(
            resolved_ips,
            key=lambda value: (
                ipaddress.ip_address(value).version != 4,
                value
            )
        )[0]

        return {
            "hostname": ascii_hostname,
            "port": port,
            "ip": pinned_ip,
            "parsed": parsed,
            "scheme": scheme
        }, None

    except (ValueError, socket.gaierror, OSError):
        return None, "Destination validation or DNS resolution failed"


def normalize_url(url):

    try:
        parsed = urlparse(url)

        scheme = parsed.scheme.lower()
        hostname = parsed.hostname

        if not hostname:
            return None

        # Normalize hostname for consistent loop detection.
        try:
            ip = ipaddress.ip_address(hostname)
            normalized_host = str(ip)

            if ip.version == 6:
                normalized_host = f"[{normalized_host}]"

        except ValueError:
            normalized_host = hostname.encode(
                "idna"
            ).decode("ascii").lower()

        port = parsed.port

        default_port = 443 if scheme == "https" else 80

        if port is not None and port != default_port:
            normalized_host = f"{normalized_host}:{port}"

        return urlunparse((
            scheme,
            normalized_host,
            parsed.path or "/",
            parsed.params,
            parsed.query,
            ""
        ))

    except (ValueError, UnicodeError):
        return None


def build_host_header(hostname, port, scheme):

    try:
        ip = ipaddress.ip_address(hostname)

        if ip.version == 6:
            host = f"[{ip.compressed}]"
        else:
            host = ip.compressed

    except ValueError:
        host = hostname.encode("idna").decode("ascii")

    default_port = 443 if scheme == "https" else 80

    if port != default_port:
        host = f"{host}:{port}"

    return host


def request_url(url, deadline, validator_func=None):

    validator = validator_func or validate_destination
    destination, error = validator(url)

    if error:
        return None, error

    hostname = destination["hostname"]
    port = destination["port"]
    pinned_ip = destination["ip"]
    parsed = destination["parsed"]
    scheme = destination["scheme"]

    remaining = deadline - time.monotonic()

    if remaining <= 0:
        return None, "Total investigation timeout exceeded"

    timeout = min(REQUEST_TIMEOUT, remaining)

    path = parsed.path or "/"

    if parsed.params:
        path += ";" + parsed.params

    if parsed.query:
        path += "?" + parsed.query

    if scheme == "https":
        connection = PinnedHTTPSConnection(
            hostname,
            port,
            pinned_ip,
            timeout
        )
    else:
        connection = PinnedHTTPConnection(
            hostname,
            port,
            pinned_ip,
            timeout
        )

    response = None

    try:
        host_header = build_host_header(
            hostname,
            port,
            scheme
        )

        connection.putrequest(
            "GET",
            path,
            skip_host=True,
            skip_accept_encoding=True
        )

        connection.putheader("Host", host_header)
        connection.putheader("User-Agent", USER_AGENT)
        connection.putheader("Accept", "*/*")
        connection.putheader("Connection", "close")
        connection.putheader("Range", "bytes=0-0")

        connection.endheaders()

        remaining = deadline - time.monotonic()

        if remaining <= 0:
            return None, "Total investigation timeout exceeded"

        connection.sock.settimeout(
            min(REQUEST_TIMEOUT, remaining)
        )

        response = connection.getresponse()

        return {
            "status_code": response.status,
            "location": response.getheader("Location"),
            "resolved_ip": pinned_ip
        }, None

    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        print(f"REDIRECT DEBUG: {type(exc).__name__}: {exc!r}")
        return None, "HTTP request failed"

    except Exception as exc:
        print(f"REDIRECT DEBUG: {type(exc).__name__}: {exc!r}")
        return None, "Unexpected redirect analysis error"

    finally:
        if response is not None:
            response.close()

        connection.close()



def analyze_redirects(
    original_url,
    request_func=None,
    validator_func=None
):
    """
    Analyze a URL's redirect chain.

    request_func is injectable for isolated testing.
    Production uses the original request_url implementation.
    """

    current_url = original_url.strip() if isinstance(
        original_url, str
    ) else ""

    if not current_url:
        return {
            "original_url": original_url,
            "status": "invalid_url",
            "error": "URL cannot be empty"
        }

    # Use the real network requester unless a test requester is supplied.
    requester = request_func or request_url
    validator = validator_func or validate_destination

    deadline = time.monotonic() + TOTAL_TIMEOUT

    redirect_chain = []
    visited_urls = set()

    for step in range(MAX_REDIRECTS + 1):

        if time.monotonic() >= deadline:
            return {
                "original_url": original_url,
                "status": "timeout",
                "error": "Total investigation timeout exceeded",
                "redirect_count": max(0, len(redirect_chain) - 1),
                "redirect_chain": redirect_chain,
                "final_url": current_url
            }

        normalized = normalize_url(current_url)

        if normalized is None:
            return {
                "original_url": original_url,
                "status": "invalid_url",
                "error": "Invalid redirect destination",
                "redirect_count": max(0, len(redirect_chain) - 1),
                "redirect_chain": redirect_chain,
                "final_url": current_url
            }

        if normalized in visited_urls:
            return {
                "original_url": original_url,
                "status": "redirect_loop",
                "redirect_count": max(0, len(redirect_chain) - 1),
                "redirect_chain": redirect_chain,
                "final_url": current_url
            }

        visited_urls.add(normalized)

        if request_func is None:
             result, error = requester(
        current_url,
        deadline,
        validator
            )
        else:
            result, error = requester(
                current_url,
                deadline,
                validator
            )

        if error:
            blocked_errors = (
                "URLs containing credentials are not allowed",
                "Destination IP is not publicly routable",
                "Hostname resolves to a non-public IP address",
                "Scoped IP addresses are not allowed",
                "Only standard HTTP and HTTPS ports are allowed",
                "Unsupported URL scheme"
            )

            if "timeout" in error.lower():
                status = "timeout"
            elif error in blocked_errors:
                status = "blocked"
            else:
                status = "request_error"

            return {
                "original_url": original_url,
                "status": status,
                "error": error,
                "redirect_count": max(0, len(redirect_chain) - 1),
                "redirect_chain": redirect_chain,
                "final_url": current_url
            }

        status_code = result["status_code"]
        location = result["location"]

        redirect_chain.append({
            "url": current_url,
            "status_code": status_code,
            "resolved_ip": result["resolved_ip"]
        })

        if status_code not in REDIRECT_CODES:
            return {
                "original_url": original_url,
                "status": "success",
                "redirect_count": len(redirect_chain) - 1,
                "redirect_chain": redirect_chain,
                "final_url": current_url
            }

        if not location:
            return {
                "original_url": original_url,
                "status": "redirect_without_location",
                "redirect_count": len(redirect_chain) - 1,
                "redirect_chain": redirect_chain,
                "final_url": current_url
            }

        if step == MAX_REDIRECTS:
            return {
                "original_url": original_url,
                "status": "max_redirects_exceeded",
                "redirect_count": len(redirect_chain) - 1,
                "redirect_chain": redirect_chain,
                "final_url": current_url
            }

        next_url = urljoin(current_url, location)

        if len(next_url) > MAX_URL_LENGTH:
            return {
                "original_url": original_url,
                "status": "invalid_url",
                "error": "Redirect URL exceeds maximum allowed length",
                "redirect_count": len(redirect_chain) - 1,
                "redirect_chain": redirect_chain,
                "final_url": current_url
            }

        current_url = next_url

    return {
        "original_url": original_url,
        "status": "max_redirects_exceeded",
        "redirect_count": len(redirect_chain),
        "redirect_chain": redirect_chain,
        "final_url": current_url
    }
