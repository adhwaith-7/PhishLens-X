
import asyncio
import ipaddress
import json
import platform
import re
import subprocess

import dns.asyncresolver
import dns.exception
import dns.resolver
import tldextract


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

TOTAL_TIMEOUT = 20
QUERY_TIMEOUT = 3
QUERY_LIFETIME = 5
MAX_HOSTNAME_LENGTH = 253

EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None
)


# --------------------------------------------------
# SYSTEM DNS DISCOVERY
# --------------------------------------------------


def get_system_dns_servers():
    """
    Discover DNS servers configured on the active Windows network.
    """

    if platform.system() != "Windows":
        return dns.asyncresolver.Resolver().nameservers

    try:
        result = subprocess.run(
            ["ipconfig", "/all"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=True
        )

        servers = []
        active_adapter = False
        collecting_dns = False

        for line in result.stdout.splitlines():

            # Detect adapter sections.
            if line and not line[0].isspace():
                active_adapter = (
                    "Wi-Fi adapter" in line
                    or "Wireless LAN adapter Wi-Fi" in line
                )
                collecting_dns = False
                continue

            if not active_adapter:
                continue

            stripped = line.strip()

            if "DNS Servers" in stripped:
                collecting_dns = True

                if ":" in stripped:
                    value = stripped.split(":", 1)[1].strip()

                    if value:
                        servers.append(value)

                continue

            if collecting_dns:
                if not stripped:
                    collecting_dns = False
                    continue

                if re.fullmatch(r"[0-9a-fA-F:.]+", stripped):
                    servers.append(stripped)
                else:
                    collecting_dns = False

        valid_servers = []

        for server in servers:
            try:
                ipaddress.ip_address(server)
                valid_servers.append(server)
            except ValueError:
                continue

        valid_servers = list(dict.fromkeys(valid_servers))

        if not valid_servers:
            raise RuntimeError("No active Wi-Fi DNS servers found.")

        return valid_servers

    except Exception as exc:
        raise RuntimeError(
            "Could not discover active Windows DNS servers."
        ) from exc



# --------------------------------------------------
# INPUT VALIDATION
# --------------------------------------------------

def normalize_hostname(domain):

    if not isinstance(domain, str):
        return None

    hostname = domain.strip().rstrip(".").lower()

    if not hostname or len(hostname) > MAX_HOSTNAME_LENGTH:
        return None

    if any(char.isspace() for char in hostname):
        return None

    if "://" in hostname or "/" in hostname:
        return None

    try:
        ipaddress.ip_address(hostname)
        return None
    except ValueError:
        pass

    try:
        hostname = hostname.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return None

    labels = hostname.split(".")

    if len(labels) < 2:
        return None

    label_pattern = re.compile(
        r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
    )

    for label in labels:
        if not label or len(label) > 63:
            return None

        if not label_pattern.fullmatch(label):
            return None

    return hostname


def get_registrable_domain(hostname):

    if not isinstance(hostname, str):
        return None

    extracted = EXTRACTOR(hostname)

    return extracted.top_domain_under_public_suffix or None


# --------------------------------------------------
# ASYNC DNS QUERY ENGINE
# --------------------------------------------------

def create_async_dns_resolver(nameservers):

    resolver = dns.asyncresolver.Resolver(configure=False)

    resolver.nameservers = nameservers
    resolver.timeout = QUERY_TIMEOUT
    resolver.lifetime = QUERY_LIFETIME

    return resolver


def empty_dns_result(status):

    return {
        "status": status,
        "records": [],
        "count": 0
    }


async def query_dns_async(resolver, name, record_type):

    try:
        answers = await resolver.resolve(
            name,
            record_type,
            raise_on_no_answer=False
        )

        if answers.rrset is None:
            return empty_dns_result("no_records")

        records = []

        for answer in answers:

            if record_type == "TXT":
                record = b"".join(answer.strings).decode(
                    "utf-8",
                    errors="replace"
                )
            else:
                record = str(answer)

            records.append(record)

        return {
            "status": "found",
            "records": records,
            "count": len(records)
        }

    except dns.resolver.NXDOMAIN:
        return empty_dns_result("domain_not_found")

    except dns.resolver.NoNameservers:
        return empty_dns_result("no_nameservers")

    except (
        dns.resolver.LifetimeTimeout,
        dns.exception.Timeout
    ):
        return empty_dns_result("timeout")

    except dns.exception.DNSException:
        return empty_dns_result("dns_error")

    except asyncio.CancelledError:
        raise

    except Exception:
        return empty_dns_result("error")


# --------------------------------------------------
# EMAIL SECURITY
# --------------------------------------------------

def get_email_security(domain_records, dmarc_result):

    txt_records = domain_records["TXT"]["records"]

    spf_records = [
        record for record in txt_records
        if record.lower().startswith("v=spf1")
    ]

    dmarc_records = dmarc_result["records"]

    dmarc_policies = [
        record for record in dmarc_records
        if record.lower().startswith("v=dmarc1")
    ]

    return {
        "spf": {
            "found": bool(spf_records),
            "records": spf_records,
            "lookup_status": domain_records["TXT"]["status"]
        },
        "dmarc": {
            "found": bool(dmarc_policies),
            "records": dmarc_policies,
            "lookup_status": dmarc_result["status"]
        }
    }


# --------------------------------------------------
# ASYNC INVESTIGATION
# --------------------------------------------------

async def _get_dns_records_async(
    hostname,
    registrable_domain,
    nameservers
):

    queries = {
        "A": (hostname, "A"),
        "AAAA": (hostname, "AAAA"),
        "CNAME": (hostname, "CNAME"),
        "MX": (registrable_domain, "MX"),
        "NS": (registrable_domain, "NS"),
        "TXT": (registrable_domain, "TXT"),
        "DMARC": (f"_dmarc.{registrable_domain}", "TXT")
    }

    tasks = {}

    for key, (name, record_type) in queries.items():

        resolver = create_async_dns_resolver(nameservers)

        tasks[key] = asyncio.create_task(
            query_dns_async(resolver, name, record_type)
        )

    try:
        gathered = await asyncio.wait_for(
            asyncio.gather(
                *tasks.values(),
                return_exceptions=True
            ),
            timeout=TOTAL_TIMEOUT
        )

        results = {}

        for key, result in zip(tasks.keys(), gathered):

            if isinstance(result, BaseException):
                results[key] = empty_dns_result("error")
            else:
                results[key] = result

    except asyncio.TimeoutError:

        for task in tasks.values():
            if not task.done():
                task.cancel()

        await asyncio.gather(
            *tasks.values(),
            return_exceptions=True
        )

        results = {
            key: (
                empty_dns_result("timeout")
                if not task.done() or task.cancelled()
                else empty_dns_result("error")
            )
            for key, task in tasks.items()
        }

    hostname_records = {
        "A": results["A"],
        "AAAA": results["AAAA"],
        "CNAME": results["CNAME"]
    }

    domain_records = {
        "MX": results["MX"],
        "NS": results["NS"],
        "TXT": results["TXT"]
    }

    email_security = get_email_security(
        domain_records,
        results["DMARC"]
    )

    statuses = [
        result["status"]
        for result in results.values()
    ]

    if all(
        status in ("found", "no_records")
        for status in statuses
    ):
        overall_status = "completed"

    elif any(
        status in ("found", "no_records")
        for status in statuses
    ):
        overall_status = "partial"

    else:
        overall_status = "failed"

    return {
        "hostname": hostname,
        "registrable_domain": registrable_domain,
        "status": overall_status,
        "hostname_records": hostname_records,
        "domain_records": domain_records,
        "email_security": email_security
    }


# --------------------------------------------------
# PUBLIC SYNCHRONOUS INTERFACE
# --------------------------------------------------

def get_dns_records(domain):

    hostname = normalize_hostname(domain)

    if not hostname:
        return {
            "hostname": domain if isinstance(domain, str) else None,
            "registrable_domain": None,
            "status": "invalid_domain",
            "message": "Invalid or unsupported hostname."
        }

    registrable_domain = get_registrable_domain(hostname)

    if not registrable_domain:
        return {
            "hostname": hostname,
            "registrable_domain": None,
            "status": "invalid_domain",
            "message": "Could not determine registrable domain."
        }

    try:
        nameservers = get_system_dns_servers()

    except RuntimeError:
        return {
            "hostname": hostname,
            "registrable_domain": registrable_domain,
            "status": "failed",
            "hostname_records": {
                "A": empty_dns_result("error"),
                "AAAA": empty_dns_result("error"),
                "CNAME": empty_dns_result("error")
            },
            "domain_records": {
                "MX": empty_dns_result("error"),
                "NS": empty_dns_result("error"),
                "TXT": empty_dns_result("error")
            },
            "email_security": {
                "spf": {
                    "found": False,
                    "records": [],
                    "lookup_status": "error"
                },
                "dmarc": {
                    "found": False,
                    "records": [],
                    "lookup_status": "error"
                }
            }
        }

    try:
        asyncio.get_running_loop()

    except RuntimeError:
        return asyncio.run(
            _get_dns_records_async(
                hostname,
                registrable_domain,
                nameservers
            )
        )

    raise RuntimeError(
        "get_dns_records() cannot run inside an active event loop. "
        "Use an asynchronous integration instead."
    )
