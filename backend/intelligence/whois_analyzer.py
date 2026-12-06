
import ipaddress
import json
import re
import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit
import requests
import socket
from contextlib import contextmanager

from urllib3.connection import HTTPSConnection
from urllib3.connectionpool import HTTPSConnectionPool
from urllib3.poolmanager import PoolManager, PoolKey, _default_key_normalizer
from urllib3.util.connection import create_connection
from requests.adapters import HTTPAdapter


BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"

HEADERS = {
    "Accept": "application/rdap+json, application/json",
    "User-Agent": "PhishLens-X/0.1"
}

CONNECT_TIMEOUT = 5
READ_TIMEOUT = 7
TOTAL_TIMEOUT = 20

MAX_RESPONSE_SIZE = 2 * 1024 * 1024
MAX_REDIRECTS = 3
MAX_DOMAIN_LENGTH = 253

ALLOWED_REDIRECT_CODES = {301, 302, 303, 307, 308}

def resolve_public_ips(hostname, port=443):
    """
    Resolve a hostname and reject it if any answer is not globally routable.
    Returns validated IP addresses for pinned connections.
    """
    try:
        results = socket.getaddrinfo(
            hostname,
            port,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror as exc:
        raise RDAPError(
            "connection_error",
            "RDAP hostname resolution failed",
        ) from exc

    addresses = set()

    for result in results:
        address = result[4][0].split("%")[0]

        try:
            ip = ipaddress.ip_address(address)
        except ValueError as exc:
            raise RDAPError(
                "invalid_response",
                "RDAP returned an invalid network address",
            ) from exc

        if not ip.is_global:
            raise RDAPError(
                "invalid_response",
                "RDAP hostname resolved to a non-public IP address",
            )

        addresses.add(str(ip))

    if not addresses:
        raise RDAPError(
            "connection_error",
            "RDAP hostname did not resolve to an IP address",
        )

    return sorted(addresses)

class PinnedHTTPSConnection(HTTPSConnection):
    """
    HTTPS connection that connects to a validated IP address
    while retaining the original hostname for TLS verification.
    """

    def __init__(self, *args, pinned_ip=None, **kwargs):
        self.pinned_ip = pinned_ip
        super().__init__(*args, **kwargs)

    def _new_conn(self):
        if not self.pinned_ip:
            raise OSError("No validated IP address was provided")

        return create_connection(
            (self.pinned_ip, self.port),
            self.timeout,
            source_address=self.source_address,
            socket_options=self.socket_options,
        )


class PinnedHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = PinnedHTTPSConnection


def pinned_https_key_normalizer(request_context):
    """
    Build the normal urllib3 pool key without pinned_ip.
    The pinned IP is a connection parameter, not a PoolKey field.
    Each adapter owns its own pool manager, so omitting it from the
    pool key cannot mix connections across different pinned IPs.
    """
    context = request_context.copy()
    context.pop("pinned_ip", None)
    return _default_key_normalizer(PoolKey, context)


class PinnedPoolManager(PoolManager):
    """
    Pool manager that uses the pinned HTTPS connection pool.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.pool_classes_by_scheme = self.pool_classes_by_scheme.copy()
        self.pool_classes_by_scheme["https"] = PinnedHTTPSConnectionPool

        self.key_fn_by_scheme = self.key_fn_by_scheme.copy()
        self.key_fn_by_scheme["https"] = pinned_https_key_normalizer


class PinnedHTTPAdapter(HTTPAdapter):
    def __init__(self, pinned_ip, *args, **kwargs):
        self.pinned_ip = pinned_ip
        super().__init__(*args, **kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs["pinned_ip"] = self.pinned_ip

        self.poolmanager = PinnedPoolManager(
            num_pools=connections,
            maxsize=maxsize,
            block=block,
            **pool_kwargs,
        )
@contextmanager
def rdap_get(url, **kwargs):

    """
    Make an HTTPS request using a DNS-validated, IP-pinned connection.
    TLS verification remains enabled against the original hostname.
    """
    try:
        parsed = urlsplit(url)
        port = parsed.port

    except (TypeError, ValueError):
        raise RDAPError(
            "invalid_response",
            "Unsafe RDAP destination",
        )

    if parsed.scheme != "https" or not parsed.hostname:
        raise RDAPError(
            "invalid_response",
            "Unsafe RDAP destination",
        )

    if port not in (None, 443):
        raise RDAPError(
            "invalid_response",
            "Unsafe RDAP destination port",
        )

    hostname = parsed.hostname

    # Resolve once and reject the hostname if any answer is unsafe.
    validated_ips = resolve_public_ips(hostname, 443)

    # Use one of the validated addresses for the pinned connection.
    pinned_ip = validated_ips[0]

    with requests.Session() as session:
        # Prevent environment proxies from bypassing IP pinning.
        session.trust_env = False

        adapter = PinnedHTTPAdapter(pinned_ip)
        session.mount("https://", adapter)

        # Never disable TLS certificate verification.
        kwargs["verify"] = True
        kwargs["allow_redirects"] = False

        with session.get(url, **kwargs) as response:
            yield response

class RDAPError(Exception):
    def __init__(self, status, message, http_status=None):
        super().__init__(message)
        self.status = status
        self.http_status = http_status


def error_result(domain, status, message, http_status=None):
    result = {
        "domain": domain,
        "status": status,
        "error": message
    }

    if http_status is not None:
        result["http_status"] = http_status

    return result


def validate_https_url(url):
    if not isinstance(url, str) or not url:
        return False

    try:
        parsed = urlsplit(url)

        return (
            parsed.scheme.lower() == "https"
            and bool(parsed.hostname)
            and parsed.username is None
            and parsed.password is None
            and not parsed.fragment
        )

    except ValueError:
        return False


def validate_registry_endpoint(endpoint):
    if not validate_https_url(endpoint):
        return False

    try:
        parsed = urlsplit(endpoint)

        # Registry endpoints must use standard HTTPS.
        if parsed.port not in (None, 443):
            return False

        host = parsed.hostname.lower().rstrip(".")

        if host == "localhost" or host.endswith(".localhost"):
            return False

        try:
            address = ipaddress.ip_address(host)

            if not address.is_global:
                return False

            # Registry endpoints should be hostnames, not IP literals.
            return False

        except ValueError:
            pass

        if not re.fullmatch(
            r"[a-z0-9.-]+",
            host
        ):
            return False

        if (
            len(host) > 253
            or ".." in host
            or host.startswith(".")
            or host.endswith(".")
        ):
            return False

        return True

    except ValueError:
        return False


def normalize_domain(domain):
    if not isinstance(domain, str):
        raise ValueError("Invalid domain")

    domain = domain.strip().rstrip(".")

    if not domain or len(domain) > MAX_DOMAIN_LENGTH:
        raise ValueError("Invalid domain length")

    try:
        ipaddress.ip_address(domain)
        raise ValueError("IP address supplied instead of domain")
    except ValueError as error:
        if str(error) == "IP address supplied instead of domain":
            raise

    try:
        ascii_domain = domain.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError("Invalid internationalized domain")

    if len(ascii_domain) > MAX_DOMAIN_LENGTH:
        raise ValueError("Invalid domain length")

    labels = ascii_domain.split(".")

    if len(labels) < 2:
        raise ValueError("A fully qualified domain is required")

    for label in labels:
        if (
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not re.fullmatch(r"[a-z0-9-]+", label)
        ):
            raise ValueError("Invalid domain format")

    return ascii_domain


def read_json_response(response, deadline):
    content_length = response.headers.get("Content-Length")

    if content_length is not None:
        try:
            if int(content_length) < 0:
                raise RDAPError(
                    "invalid_response",
                    "Invalid response content length"
                )

            if int(content_length) > MAX_RESPONSE_SIZE:
                raise RDAPError(
                    "invalid_response",
                    "RDAP response exceeded the size limit"
                )

        except ValueError:
            raise RDAPError(
                "invalid_response",
                "Invalid response content length"
            )

    body = bytearray()

    try:
        for chunk in response.iter_content(chunk_size=16384):
            if time.monotonic() >= deadline:
                raise RDAPError(
                    "timeout",
                    "RDAP request timed out"
                )

            if not chunk:
                continue

            body.extend(chunk)

            if len(body) > MAX_RESPONSE_SIZE:
                raise RDAPError(
                    "invalid_response",
                    "RDAP response exceeded the size limit"
                )
        if time.monotonic() >= deadline:
            raise RDAPError(
                "timeout",
                "RDAP request timed out"
            )

        data = json.loads(body)

    except RDAPError:
        raise

    except (ValueError, UnicodeError):
        raise RDAPError(
            "invalid_response",
            "RDAP returned invalid JSON"
        )

    except requests.exceptions.RequestException:
        raise

    if not isinstance(data, dict):
        raise RDAPError(
            "invalid_response",
            "RDAP returned an invalid response structure"
        )

    return data



def safe_get_json(url, deadline):
    current_url = url
    visited = set()

    for _ in range(MAX_REDIRECTS + 1):
        if time.monotonic() >= deadline:
            raise RDAPError(
                "timeout",
                "RDAP lookup timed out"
            )

        # Validate every destination before making a request.
        if not validate_registry_endpoint(current_url):
            raise RDAPError(
                "invalid_response",
                "RDAP supplied an invalid registry destination"
            )

        # Prevent redirect loops.
        if current_url in visited:
            raise RDAPError(
                "invalid_response",
                "RDAP redirect loop detected"
            )

        visited.add(current_url)

        remaining = deadline - time.monotonic()

        if remaining <= 0:
            raise RDAPError(
                "timeout",
                "RDAP lookup timed out"
            )

        timeout = (
            min(CONNECT_TIMEOUT, remaining),
            min(READ_TIMEOUT, remaining)
        )

        with rdap_get(
            current_url,
            headers=HEADERS,
            timeout=timeout,
            stream=True,
            allow_redirects=False
        ) as response:

            # Handle redirects manually.
            if response.status_code in ALLOWED_REDIRECT_CODES:
                location = response.headers.get("Location")

                if not location:
                    raise RDAPError(
                        "http_error",
                        "RDAP returned an invalid redirect",
                        response.status_code
                    )

                if len(visited) > MAX_REDIRECTS:
                    raise RDAPError(
                        "invalid_response",
                        "RDAP redirect limit exceeded"
                    )

                next_url = urljoin(current_url, location)

                # Reject unsafe destinations before another request.
                if not validate_registry_endpoint(next_url):
                    raise RDAPError(
                        "invalid_response",
                        "RDAP redirect destination rejected"
                    )

                current_url = next_url
                continue

            # Domain does not exist.
            if response.status_code == 404:
                raise RDAPError(
                    "domain_not_found",
                    "No RDAP registration record found",
                    404
                )

            # Rate limiting.
            if response.status_code == 429:
                raise RDAPError(
                    "rate_limited",
                    "RDAP rate limit reached",
                    429
                )

            # Authentication or authorization failure.
            if response.status_code in (401, 403):
                raise RDAPError(
                    "registry_error",
                    "RDAP registry rejected the request",
                    response.status_code
                )

            # Registry server errors.
            if response.status_code >= 500:
                raise RDAPError(
                    "service_error",
                    "RDAP registry is temporarily unavailable",
                    response.status_code
                )

            if response.status_code == 400:
                raise RDAPError(
                    "registry_error",
                    "RDAP registry rejected the request",
                    400
                )

            if not response.ok:
                raise RDAPError(
                    "http_error",
                    "RDAP returned an unsuccessful response",
                    response.status_code
                )

            return read_json_response(response, deadline)

    raise RDAPError(
        "invalid_response",
        "RDAP redirect limit exceeded"
    )



def get_rdap_endpoint(tld, deadline=None):
    if not isinstance(tld, str) or not tld:
        raise RDAPError(
            "invalid_response",
            "Invalid top-level domain"
        )

    if deadline is None:
        deadline = time.monotonic() + TOTAL_TIMEOUT

    data = safe_get_json(BOOTSTRAP_URL, deadline)

    services = data.get("services")

    if not isinstance(services, list):
        raise RDAPError(
            "invalid_response",
            "Invalid IANA bootstrap structure"
        )

    for service in services:
        if not isinstance(service, list) or len(service) != 2:
            raise RDAPError(
                "invalid_response",
                "Malformed IANA bootstrap service"
            )

        tlds, urls = service

        if not isinstance(tlds, list) or not isinstance(urls, list):
            raise RDAPError(
                "invalid_response",
                "Malformed IANA bootstrap service"
            )

        if not all(isinstance(item, str) for item in tlds):
            raise RDAPError(
                "invalid_response",
                "Malformed IANA TLD entry"
            )

        if not all(isinstance(item, str) for item in urls):
            raise RDAPError(
                "invalid_response",
                "Malformed IANA registry URL"
            )

        if tld.lower() in [item.lower() for item in tlds]:
            for endpoint in urls:
                if validate_registry_endpoint(endpoint):
                    return endpoint.rstrip("/")

            raise RDAPError(
                "invalid_response",
                "No acceptable HTTPS registry endpoint"
            )

    return None


def extract_event_date(events, action):
    if not isinstance(events, list):
        return None

    for event in events:
        if not isinstance(event, dict):
            continue

        if event.get("eventAction") == action:
            date = event.get("eventDate")

            return date if isinstance(date, str) else None

    return None


def extract_registrar(entities):
    if not isinstance(entities, list):
        return None

    for entity in entities:
        if not isinstance(entity, dict):
            continue

        roles = entity.get("roles", [])

        if not isinstance(roles, list):
            continue

        if "registrar" not in roles:
            continue

        vcard = entity.get("vcardArray", [])

        if isinstance(vcard, list) and len(vcard) > 1:
            fields = vcard[1]

            if isinstance(fields, list):
                for field in fields:
                    if (
                        isinstance(field, list)
                        and len(field) >= 4
                        and field[0] == "fn"
                        and isinstance(field[3], str)
                    ):
                        return field[3]

        handle = entity.get("handle")

        return handle if isinstance(handle, str) else None

    return None


def parse_registration_date(value):
    if not isinstance(value, str):
        return None

    try:
        parsed = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        parsed = parsed.astimezone(timezone.utc)

        if parsed > datetime.now(timezone.utc):
            return None

        return parsed

    except (ValueError, OverflowError):
        return None


def calculate_domain_age(creation_date):
    created = parse_registration_date(creation_date)

    if created is None:
        return None

    age = datetime.now(timezone.utc) - created

    return max(0, age.days)


def analyze_domain_registration(domain):

    if not isinstance(domain, str) or not domain.strip():
        return error_result(
            domain if isinstance(domain, str) else None,
            "invalid_domain",
            "A valid domain is required"
        )

    try:
        ascii_domain = normalize_domain(domain)

    except ValueError:
        return error_result(
            domain.strip() if isinstance(domain, str) else None,
            "invalid_domain",
            "Invalid domain format"
        )

    deadline = time.monotonic() + TOTAL_TIMEOUT

    try:
        tld = ascii_domain.rsplit(".", 1)[-1]

        endpoint = get_rdap_endpoint(tld, deadline)

        if not endpoint:
            return error_result(
                ascii_domain,
                "unsupported_tld",
                "No RDAP registry endpoint found"
            )

        if not validate_registry_endpoint(endpoint):
            return error_result(
                ascii_domain,
                "invalid_response",
                "RDAP registry endpoint rejected"
            )

        lookup_url = f"{endpoint}/domain/{ascii_domain}"

        data = safe_get_json(lookup_url, deadline)

        events = data.get("events", [])
        entities = data.get("entities", [])
        nameservers = data.get("nameservers", [])
        statuses = data.get("status", [])

        if not isinstance(events, list):
            events = []

        if not isinstance(entities, list):
            entities = []

        if not isinstance(nameservers, list):
            nameservers = []

        if not isinstance(statuses, list):
            statuses = []

        creation_date = extract_event_date(
            events, "registration"
        )

        expiration_date = extract_event_date(
            events, "expiration"
        )

        updated_date = extract_event_date(
            events, "last changed"
        )

        domain_age_days = calculate_domain_age(creation_date)

        valid_nameservers = [
            item["ldhName"]
            for item in nameservers
            if (
                isinstance(item, dict)
                and isinstance(item.get("ldhName"), str)
            )
        ]

        valid_statuses = [
            item for item in statuses
            if isinstance(item, str)
        ]

        return {
            "domain": ascii_domain,
            "status": "success",
            "registrar": extract_registrar(entities),
            "creation_date": creation_date,
            "expiration_date": expiration_date,
            "updated_date": updated_date,
            "domain_age_days": domain_age_days,
            "nameservers": valid_nameservers,
            "registration_status": valid_statuses,
            "source": "RDAP"
        }

    except RDAPError as error:
        return error_result(
            ascii_domain,
            error.status,
            str(error),
            error.http_status
        )

    except requests.exceptions.Timeout:
        return error_result(
            ascii_domain,
            "timeout",
            "RDAP lookup timed out"
        )

    except requests.exceptions.RequestException:
        return error_result(
            ascii_domain,
            "connection_error",
            "Could not connect to RDAP service"
        )

    except Exception:
        return error_result(
            ascii_domain,
            "error",
            "Unexpected RDAP analysis failure"
        )
