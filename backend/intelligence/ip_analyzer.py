
import ipaddress


def analyze_ip(address):
    try:
        ip = ipaddress.ip_address(address.strip())

    except ValueError:
        return {
            "input": address,
            "valid": False,
            "error": "Invalid IP address"
        }


    if ip.is_unspecified:
        classification = "unspecified"

    elif ip.is_loopback:
        classification = "loopback"

    elif ip.is_link_local:
        classification = "link_local"

    elif ip.is_multicast:
        classification = "multicast"

    elif ip.is_reserved:
        classification = "reserved"

    elif ip.is_global:
        classification = "public"

    elif ip.version == 4 and ip in ipaddress.ip_network("10.0.0.0/8"):
        classification = "private"

    elif ip.version == 4 and ip in ipaddress.ip_network("172.16.0.0/12"):
        classification = "private"

    elif ip.version == 4 and ip in ipaddress.ip_network("192.168.0.0/16"):
        classification = "private"

    else:
        classification = "special_use"


    return {
        "input": address,
        "valid": True,
        "ip_address": str(ip),
        "version": f"IPv{ip.version}",
        "classification": classification,
        "is_global": ip.is_global,
        "is_private": ip.is_private,
        "is_loopback": ip.is_loopback,
        "is_link_local": ip.is_link_local,
        "is_multicast": ip.is_multicast,
        "is_reserved": ip.is_reserved,
        "is_unspecified": ip.is_unspecified,
        "reverse_dns_name": ip.reverse_pointer
    }
