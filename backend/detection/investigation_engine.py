
from urllib.parse import urlparse
import ipaddress
import socket
import tldextract

from backend.analyzers.url_analyzer import analyze_url
from backend.analyzers.unicode_analyzer import analyze_unicode_domain
from backend.analyzers.brand_analyzer import detect_brand_impersonation
from backend.analyzers.redirect_analyzer import analyze_redirects

from backend.intelligence.dns_analyzer import get_dns_records
from backend.intelligence.ip_analyzer import analyze_ip
from backend.intelligence.asn_analyzer import lookup_asn
from backend.intelligence.whois_analyzer import analyze_domain_registration

from backend.intelligence.threat_intel import check_urlhaus
from backend.intelligence.virustotal_analyzer import check_virustotal

from backend.detection.risk_engine import calculate_risk

from datetime import datetime, timezone
from uuid import uuid4

MAX_IP_LOOKUPS = 5



def get_analysis_status(result):

    if isinstance(result, list):

        if not result:
            return "skipped"

        statuses = [
            get_analysis_status(item)
            for item in result
        ]

        if all(status == "completed" for status in statuses):
            return "completed"

        if all(status == "skipped" for status in statuses):
            return "skipped"

        if all(status == "blocked" for status in statuses):
            return "blocked"

        if all(status == "failed" for status in statuses):
            return "failed"

        return "partial"

    if not isinstance(result, dict):
        return "failed"

    status = result.get("status")

    if status == "blocked":
        return "blocked"

    if status in (
        "analysis_error",
        "failed",
        "error",
        "request_error",
        "timeout"
    ):
        return "failed"

    if status == "skipped":
        return "skipped"

    if status in ("success", "completed", "found", "not_found"):
        return "completed"

    if status in (
        "no_records",
        "domain_not_found",
        "no_nameservers"
    ):
        return "completed"

    if status == "dns_error":
        return "failed"

    return "completed"



def build_analysis_coverage(analyses):
    """Summarize completed, partial, failed and skipped analyses."""

    coverage = {
        "completed": [],
        "partial": [],
        "blocked": [],
        "failed": [],
        "skipped": []
    }

    for name, result in analyses.items():

        if isinstance(result, list):
            statuses = [
                get_analysis_status(item)
                for item in result
            ]

            if not statuses:
                status = "skipped"

            elif all(item == "completed" for item in statuses):
                status = "completed"

            elif all(item == "skipped" for item in statuses):
                status = "skipped"

            elif all(item == "blocked" for item in statuses):
                status = "blocked"

            elif all(item == "failed" for item in statuses):
                status = "failed"

            else:
                status = "partial"

        else:
            status = get_analysis_status(result)

        if status not in coverage:
            status = "failed"

        coverage[status].append(name)

    return {
        "completed_count": len(coverage["completed"]),
        "partial_count": len(coverage["partial"]),
        "blocked_count": len(coverage["blocked"]),
        "failed_count": len(coverage["failed"]),
        "skipped_count": len(coverage["skipped"]),
        "total_count": len(analyses),
        "details": coverage
    }




def build_key_findings(
    url_analysis,
    unicode_analysis,
    brand_findings,
    risk_assessment
):
    """Create concise, defensive findings for the investigation summary."""

    findings = []

    # URL analysis
    if isinstance(url_analysis, dict):

        if url_analysis.get("status") == "analysis_error":
            findings.append({
                "type": "warning",
                "indicator": "URL analysis incomplete",
                "description": "The URL analysis module encountered an error."
            })

        else:
            if not url_analysis.get("uses_https", False):
                findings.append({
                    "type": "warning",
                    "indicator": "Insecure HTTP",
                    "description": "The URL uses HTTP instead of HTTPS."
                })

            if url_analysis.get("is_ip_address"):
                findings.append({
                    "type": "warning",
                    "indicator": "IP-based URL",
                    "description": "The URL uses an IP address instead of a domain name."
                })

            if url_analysis.get("has_at_symbol"):
                findings.append({
                    "type": "warning",
                    "indicator": "URL contains @ symbol",
                    "description": (
                        "The URL contains an @ symbol, which can obscure "
                        "the actual destination hostname."
                    )
                })

            keywords = url_analysis.get("suspicious_keywords", [])

            if isinstance(keywords, list):
                keywords = list(dict.fromkeys(
                    keyword.strip()
                    for keyword in keywords
                    if isinstance(keyword, str) and keyword.strip()
                ))

                if keywords:
                    findings.append({
                        "type": "warning",
                        "indicator": "Suspicious keywords",
                        "description": (
                            "The URL contains suspicious keywords: "
                            + ", ".join(keywords)
                            + "."
                        )
                    })

    # Unicode analysis
    if isinstance(unicode_analysis, dict):

        if unicode_analysis.get("status") == "analysis_error":
            findings.append({
                "type": "warning",
                "indicator": "Unicode analysis incomplete",
                "description": "The Unicode analysis module encountered an error."
            })

        else:
            if unicode_analysis.get("mixed_scripts"):
                findings.append({
                    "type": "critical",
                    "indicator": "Mixed Unicode scripts",
                    "description": "The domain contains characters from multiple writing systems."
                })

            if unicode_analysis.get("confusable_characters"):
                findings.append({
                    "type": "critical",
                    "indicator": "Unicode confusables",
                    "description": "The domain contains characters that may resemble other characters."
                })

    # Brand impersonation analysis
    if isinstance(brand_findings, dict):

        if brand_findings.get("status") == "analysis_error":
            findings.append({
                "type": "warning",
                "indicator": "Brand analysis incomplete",
                "description": "The brand impersonation analysis module encountered an error."
            })

    elif isinstance(brand_findings, list):

        for brand in brand_findings:

            if not isinstance(brand, dict):
                continue

            findings.append({
                "type": "critical",
                "indicator": "Possible brand impersonation",
                "description": (
                    f"The domain may impersonate "
                    f"{brand.get('brand', 'a protected brand')}."
                )
            })

    # External threat intelligence evidence
    if isinstance(risk_assessment, dict):

        evidence_items = risk_assessment.get("evidence", [])

        if isinstance(evidence_items, list):

            for evidence in evidence_items:

                if not isinstance(evidence, dict):
                    continue

                indicator = evidence.get("indicator")

                if indicator in (
                    "URLhaus match",
                    "VirusTotal detections"
                ):
                    findings.append({
                        "type": "critical",
                        "indicator": indicator,
                        "description": evidence.get("reason", "")
                    })

    return findings




def build_recommendations(risk_assessment, coverage):
    """Generate recommendations based on risk and analysis coverage."""

    recommendations = []

    score = (
        risk_assessment.get("risk_score", 0)
        if isinstance(risk_assessment, dict)
        else 0
    )

    if not isinstance(score, (int, float)):
        score = 0

    if score >= 80:
        recommendations.append(
            "Treat this URL as critical risk. Do not visit it or submit sensitive information."
        )

    elif score >= 60:
        recommendations.append(
            "Treat this URL as high risk and avoid interacting with it."
        )

    elif score >= 40:
        recommendations.append(
            "Investigate the suspicious indicators before interacting with this URL."
        )

    elif score >= 20:
        recommendations.append(
            "Review the detected indicators and verify the domain independently."
        )

    else:
        recommendations.append(
            "No configured high-risk indicators were detected. This does not guarantee safety."
        )

    if isinstance(coverage, dict):

        if coverage.get("failed_count", 0) > 0:
            recommendations.append(
                "Some analysis modules failed. Review incomplete results before drawing conclusions."
            )

        if coverage.get("partial_count", 0) > 0:
            recommendations.append(
                "Some analysis modules completed only partially. Interpret the findings with caution."
            )

        if coverage.get("skipped_count", 0) > 0:
            recommendations.append(
                "Some analysis modules were skipped. Consider running additional checks where appropriate."
            )

    return recommendations



def run_safely(function, *args):
    try:
        return function(*args)

    except Exception as error:
        return {
            "status": "analysis_error",
            "error": str(error)
        }


def get_registrable_domain(hostname):
    try:
        extracted = tldextract.extract(hostname)
        return extracted.top_domain_under_public_suffix or None

    except Exception:
        return None


def get_domain_ips(dns_result):

    if not isinstance(dns_result, dict):
        return []

    hostname_records = dns_result.get("hostname_records", {})

    ips = []

    for record_type in ["A", "AAAA"]:
        record_data = hostname_records.get(record_type, {})

        if record_data.get("status") != "found":
            continue

        for ip in record_data.get("records", []):
            try:
                normalized_ip = str(ipaddress.ip_address(ip))
            except ValueError:
                continue

            if normalized_ip not in ips:
                ips.append(normalized_ip)

    return ips[:MAX_IP_LOOKUPS]


def validate_public_target(hostname, dns_result=None):
    """
    Confirm that an IP literal or all resolved domain addresses
    are globally routable before sending a URL to external services.

    Fail closed if DNS cannot establish the target addresses.
    """

    try:
        target_ip = ipaddress.ip_address(hostname)

        if target_ip.is_global:
            return True, "Public IP address"

        return False, "Target IP is not globally routable"

    except ValueError:
        pass

    hostname = hostname.rstrip(".").lower()

    if (
        hostname == "localhost"
        or hostname.endswith(".localhost")
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
    ):
        return False, "Local or internal hostname"

    addresses = get_domain_ips(dns_result)

    # If DNS analysis did not establish addresses, resolve again.
    if not addresses:
        try:
            resolved = socket.getaddrinfo(
                hostname,
                None,
                type=socket.SOCK_STREAM
            )

            addresses = list({
                str(ipaddress.ip_address(item[4][0]))
                for item in resolved
            })

        except (OSError, ValueError):
            return False, "Could not resolve hostname safely"

    if not addresses:
        return False, "No IP addresses found"

    # Reject the entire target if even one address is non-public.
    for address in addresses:
        try:
            parsed_ip = ipaddress.ip_address(address)

            if not parsed_ip.is_global:
                return False, (
                    f"Hostname resolves to non-public IP: {address}"
                )

        except ValueError:
            return False, "Invalid IP address in DNS results"

    return True, "All resolved IP addresses are globally routable"


def investigate_url(url, include_external_intel=False):

    # 1. Basic URL analysis
    url_analysis = run_safely(analyze_url, url)

    if url_analysis.get("status") == "analysis_error":
        return {
            "status": "failed",
            "error": "URL analysis failed",
            "details": url_analysis
        }

    hostname = url_analysis.get("hostname")

    if not hostname:
        return {
            "status": "failed",
            "error": "Could not extract hostname"
        }

    # 2. Unicode analysis
    unicode_analysis = run_safely(
        analyze_unicode_domain,
        hostname
    )

    # 3. Brand impersonation analysis
    brand_analysis_result = run_safely(
    detect_brand_impersonation,
    hostname
)
    # 4. Redirect chain analysis
    redirect_analysis = run_safely(
        analyze_redirects,
        url
    )
    brand_findings = (
    brand_analysis_result
    if isinstance(brand_analysis_result, list)
    else []
)

    # 4. Determine whether hostname is an IP address
    try:
        ipaddress.ip_address(hostname)
        hostname_is_ip = True

    except ValueError:
        hostname_is_ip = False

    dns_analysis = {
        "status": "skipped",
        "reason": "Hostname is an IP address"
    }

    ip_analysis = []
    asn_analysis = []

    registration_analysis = {
        "status": "skipped",
        "reason": "Registration lookup is not applicable"
    }

    # 5. IP or domain investigation
    if hostname_is_ip:

        ip_result = run_safely(analyze_ip, hostname)
        ip_analysis.append(ip_result)

        if ip_result.get("classification") == "public":
            asn_analysis.append(
                run_safely(lookup_asn, hostname)
            )

    else:

        try:
            ascii_hostname = hostname.encode(
                "idna"
            ).decode("ascii")

        except UnicodeError:
            ascii_hostname = None

        if ascii_hostname:

            # 6. DNS investigation
            dns_analysis = run_safely(
                get_dns_records,
                ascii_hostname
            )

            # 7. IP and ASN investigation
            if dns_analysis.get("status") != "analysis_error":

                domain_ips = get_domain_ips(dns_analysis)

                for address in domain_ips:

                    ip_result = run_safely(
                        analyze_ip,
                        address
                    )

                    ip_analysis.append(ip_result)

                    if ip_result.get("classification") == "public":

                        asn_analysis.append(
                            run_safely(lookup_asn, address)
                        )

            # 8. Domain registration
            registrable_domain = get_registrable_domain(
                ascii_hostname
            )

            if registrable_domain:

                registration_analysis = run_safely(
                    analyze_domain_registration,
                    registrable_domain
                )

            else:
                registration_analysis = {
                    "status": "skipped",
                    "reason": "Could not determine registrable domain"
                }

        else:
            dns_analysis = {
                "status": "skipped",
                "reason": "Hostname could not be converted to ASCII"
            }

    # 9. External threat intelligence
    external_intelligence = {
        "enabled": include_external_intel,
        "urlhaus": {
            "status": "skipped",
            "reason": "External intelligence lookup not enabled"
        },
        "virustotal": {
            "status": "skipped",
            "reason": "External intelligence lookup not enabled"
        }
    }

    if include_external_intel:

        is_public, validation_reason = validate_public_target(
            hostname,
            dns_analysis
        )

        if is_public:

            external_intelligence["urlhaus"] = run_safely(
                check_urlhaus,
                url
            )

            external_intelligence["virustotal"] = run_safely(
                check_virustotal,
                url
            )

        else:
            external_intelligence["urlhaus"] = {
                "status": "skipped",
                "reason": validation_reason
            }

            external_intelligence["virustotal"] = {
                "status": "skipped",
                "reason": validation_reason
            }

    # 10. Risk assessment
    risk_assessment = run_safely(
    calculate_risk,
    url_analysis,
    unicode_analysis,
    brand_findings,
    external_intelligence,
    redirect_analysis,
    registration_analysis
)


    # 11. Build standardized investigation report

    analysis_results = {
        "url_analysis": url_analysis,
        "redirect_analysis": redirect_analysis,
        "unicode_analysis": unicode_analysis,
        "brand_analysis": (
            {"status": "failed"}
            if (
                isinstance(brand_analysis_result, dict)
                and brand_analysis_result.get("status") == "analysis_error"
            )
            else {"status": "success"}
        ),
        "dns_analysis": dns_analysis,
        "ip_analysis": ip_analysis,
        "asn_analysis": asn_analysis,
        "domain_registration": registration_analysis,
        "urlhaus_analysis": external_intelligence["urlhaus"],
        "virustotal_analysis": external_intelligence["virustotal"],
        "risk_assessment": risk_assessment
    }

    analysis_coverage = build_analysis_coverage(analysis_results)

    key_findings = build_key_findings(
        url_analysis,
        unicode_analysis,
        brand_analysis_result,
        risk_assessment
    )

    recommendations = build_recommendations(
        risk_assessment,
        analysis_coverage
    )

    # 12. Return complete investigation
    return {
        "project": "PhishLens X",
        "status": "completed",
        "analyzed_url": url,
        "hostname": hostname,

        "url_analysis": url_analysis,
        "redirect_analysis": redirect_analysis,
        "unicode_analysis": unicode_analysis,

        "brand_impersonation": {
            "findings": brand_findings,
            "detection_count": len(brand_findings)
        },

        "dns_analysis": dns_analysis,
        "ip_analysis": ip_analysis,
        "asn_analysis": asn_analysis,
        "domain_registration": registration_analysis,

        "external_intelligence": external_intelligence,
        "risk_assessment": risk_assessment,

        "analysis_coverage": analysis_coverage,
        "key_findings": key_findings,
        "recommendations": recommendations
    }
