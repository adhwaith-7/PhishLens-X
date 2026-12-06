
def calculate_risk(
    url_analysis,
    unicode_analysis,
    brand_findings,
    external_intelligence=None,
    redirect_analysis=None,
    registration_analysis=None
):
    score = 0
    evidence = []

    def add_evidence(name, points, reason):
        nonlocal score

        score += points

        evidence.append({
            "indicator": name,
            "points": points,
            "reason": reason
        })

    # 1. Insecure HTTP
    if url_analysis.get("scheme", "").lower() == "http":
        add_evidence(
            "Insecure HTTP",
            10,
            "The URL uses HTTP instead of HTTPS. "
            "This does not independently establish maliciousness."
        )

    # 2. Suspicious keywords
    keyword_count = url_analysis.get(
        "suspicious_keyword_count", 0
    )

    if keyword_count > 0:
        points = min(keyword_count * 5, 15)

        add_evidence(
            "Suspicious keywords",
            points,
            f"The URL contains {keyword_count} suspicious keyword(s)."
        )

    # 3. IP-based URL
    if url_analysis.get("is_ip_address"):
        add_evidence(
            "IP-based URL",
            15,
            "The URL uses an IP address instead of a domain name."
        )

    # 4. @ symbol
    if url_analysis.get("has_at_symbol"):
        add_evidence(
            "URL contains @ symbol",
            15,
            "The URL contains an @ symbol, which can obscure "
            "the actual hostname."
        )

    # 5. Unicode indicators
    if unicode_analysis.get("contains_unicode"):

        confusables = unicode_analysis.get(
            "confusable_characters", []
        )

        mixed_scripts = unicode_analysis.get(
            "mixed_scripts", False
        )

        if confusables or mixed_scripts:
            add_evidence(
                "Unicode homograph indicators",
                25,
                "The domain contains Unicode characters with "
                "potentially deceptive script or confusable "
                "character characteristics."
            )

        else:
            add_evidence(
                "Unicode domain",
                10,
                "The domain contains non-ASCII Unicode characters. "
                "Unicode alone does not indicate maliciousness."
            )

    # 6. Brand impersonation
    if brand_findings:
        brands = sorted({
            item["brand"]
            for item in brand_findings
            if isinstance(item, dict) and item.get("brand")
        })

        if brands:
            add_evidence(
                "Possible brand impersonation",
                30,
                "The domain resembles protected brand(s): "
                f"{', '.join(brands)}."
            )

    # 7. External threat intelligence
    external_intelligence = external_intelligence or {}

    if external_intelligence.get("enabled"):

        urlhaus = external_intelligence.get(
            "urlhaus", {}
        )

        virustotal = external_intelligence.get(
            "virustotal", {}
        )

        # 7A. URLhaus exact URL match
        if (
            urlhaus.get("status") == "found"
            and urlhaus.get("matched") is True
        ):
            add_evidence(
                "URLhaus malicious URL match",
                45,
                "The submitted URL has an exact matching record "
                "in URLhaus."
            )

        # 7B. VirusTotal engine detections
        if virustotal.get("status") == "found":

            stats = virustotal.get(
                "analysis_stats", {}
            )

            malicious_count = stats.get("malicious", 0)
            suspicious_count = stats.get("suspicious", 0)
            total_engines = virustotal.get(
                "total_engines", 0
            )

            # Only evaluate a meaningful engine sample.
            if total_engines >= 20:

                if malicious_count >= 5:
                    add_evidence(
                        "VirusTotal multiple malicious detections",
                        25,
                        f"{malicious_count} out of {total_engines} "
                        "engines classified the URL as malicious."
                    )

                elif malicious_count >= 3:
                    add_evidence(
                        "VirusTotal malicious detections",
                        15,
                        f"{malicious_count} out of {total_engines} "
                        "engines classified the URL as malicious."
                    )

                # One or two detections are retained as context,
                # but do not independently increase the score.

                if suspicious_count >= 3 and malicious_count < 3:
                    add_evidence(
                        "VirusTotal suspicious detections",
                        5,
                        f"{suspicious_count} out of {total_engines} "
                        "engines classified the URL as suspicious."
                    )


    # 8. Redirect analysis
    redirect_analysis = redirect_analysis or {}

    if redirect_analysis.get("status") == "redirect_loop":
        add_evidence(
            "Redirect loop detected",
            20,
            "The URL repeatedly redirects to an already visited URL."
        )

    elif redirect_analysis.get("status") == "success":
        redirect_count = redirect_analysis.get("redirect_count", 0)

        if isinstance(redirect_count, int) and not isinstance(redirect_count, bool):
            if redirect_count > 5:
                add_evidence(
                    "Excessive redirects",
                    15,
                    f"The URL passed through {redirect_count} redirects."
                )

            elif redirect_count > 3:
                add_evidence(
                    "Multiple redirects",
                    10,
                    f"The URL passed through {redirect_count} redirects."
                )

    # 9. Domain registration age
    registration_analysis = registration_analysis or {}

    if registration_analysis.get("status") == "success":
        domain_age = registration_analysis.get("domain_age_days")

        if (
            isinstance(domain_age, int)
            and not isinstance(domain_age, bool)
            and domain_age >= 0
        ):
            if domain_age <= 30:
                add_evidence(
                    "Very newly registered domain",
                    20,
                    f"The domain was registered only {domain_age} days ago."
                )

            elif domain_age <= 90:
                add_evidence(
                    "Recently registered domain",
                    15,
                    f"The domain was registered {domain_age} days ago."
                )

            elif domain_age <= 180:
                add_evidence(
                    "Relatively new domain",
                    10,
                    f"The domain was registered {domain_age} days ago."
                )

            elif domain_age <= 365:
                add_evidence(
                    "Domain registered within one year",
                    5,
                    f"The domain was registered {domain_age} days ago."
                )


    # 8. Cap the risk score
    score = min(score, 100)

    # 9. Severity classification
    if score >= 80:
        severity = "Critical"

    elif score >= 60:
        severity = "High"

    elif score >= 40:
        severity = "Medium"

    elif score >= 20:
        severity = "Low"

    else:
        severity = "Informational"

    # 10. Assessment
    if score >= 60:
        assessment = (
            "Multiple significant suspicious indicators detected. "
            "Further investigation and verification are recommended."
        )

    elif score >= 40:
        assessment = (
            "Several suspicious indicators detected. "
            "Further investigation is recommended."
        )

    else:
        assessment = (
            "Limited suspicious indicators detected. "
            "This does not guarantee that the URL is safe."
        )

    return {
        "risk_score": score,
        "severity": severity,
        "evidence_count": len(evidence),
        "evidence": evidence,
        "assessment": assessment
    }
