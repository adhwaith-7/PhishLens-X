import tldextract
import re
from rapidfuzz.distance import Levenshtein
from backend.intelligence.brands import PROTECTED_BRANDS


def contains_non_ascii(domain):
    return any(ord(char) > 127 for char in domain)


def normalize_label(label):
    return label.lower().replace("-", "").replace("_", "")


def find_best_brand_match(brand, label):
    normalized_brand = normalize_label(brand)
    normalized_label = normalize_label(label)

    if not normalized_brand or not normalized_label:
        return 999, 0, ""

    candidates = [normalized_label]

    # Compare meaningful hyphen-separated components.
    candidates.extend(
        normalize_label(part)
        for part in label.split("-")
        if part
    )

    best_distance = 999
    best_similarity = 0
    best_component = ""

    for candidate in candidates:
        distance = Levenshtein.distance(
            normalized_brand, candidate
        )

        similarity = (
            1 - distance / max(len(normalized_brand), len(candidate))
        ) * 100

        if similarity > best_similarity or (
            similarity == best_similarity and distance < best_distance
        ):
            best_distance = distance
            best_similarity = similarity
            best_component = candidate

    return best_distance, round(best_similarity, 2), best_component




def find_embedded_brand_match(brand, label):
    normalized_brand = normalize_label(brand)
    normalized_label = normalize_label(label)

    if not normalized_brand or not normalized_label:
        return None

    # Exact embedded brand.
    if normalized_brand in normalized_label:
        return {
            "distance": 0,
            "similarity": 100.0,
            "matched_component": normalized_brand,
            "match_type": "exact_embedded"
        }

    brand_length = len(normalized_brand)

    for start in range(len(normalized_label) - brand_length + 1):
        end = start + brand_length
        window = normalized_label[start:end]

        differences = sum(
            original != candidate
            for original, candidate in zip(normalized_brand, window)
        )

        if differences != 1:
            continue

        distance = Levenshtein.distance(normalized_brand, window)

        if distance != 1:
            continue

        left_context = normalized_label[:start]
        right_context = normalized_label[end:]

        context_length = sum(
            char.isalnum()
            for char in left_context + right_context
        )

        if context_length < 3:
            continue

        return {
            "distance": 1,
            "similarity": round(
                (1 - 1 / brand_length) * 100, 2
            ),
            "matched_component": window,
            "match_type": "embedded_substitution"
        }

    return None


def detect_brand_impersonation(domain):
    domain = domain.lower().strip(".")
    findings = []

    if contains_non_ascii(domain):
        return findings

    extracted = tldextract.extract(domain)

    if not extracted.domain:
        return findings

    main_label = extracted.domain
    registrable_domain = extracted.top_domain_under_public_suffix

    if not registrable_domain:
        return findings

    subdomain_labels = (
        extracted.subdomain.split(".")
        if extracted.subdomain
        else []
    )

    for brand, legitimate_domains in PROTECTED_BRANDS.items():
        brand = brand.lower()
        normalized_brand = normalize_label(brand)

        # Do not flag subdomains of the brand's legitimate domains.
        if registrable_domain in legitimate_domains:
            continue

        # First, check the registrable domain label.
        distance, similarity, matched_component = (
            find_best_brand_match(brand, main_label)
        )

        normalized_label = normalize_label(main_label)
        brand_present = normalized_brand in normalized_label

        if brand_present:
            detection_method = "brand_name_present"

        elif distance <= 2 and similarity >= 70:
            detection_method = "typosquatting"

        else:
            detection_method = None

        if detection_method:
            findings.append({
                "brand": brand,
                "submitted_domain": domain,
                "registrable_domain": registrable_domain,
                "matched_label": main_label,
                "matched_component": matched_component,
                "similarity_score": similarity,
                "edit_distance": distance,
                "brand_name_present": brand_present,
                "possible_impersonation": True,
                "detection_method": detection_method
            })

            continue

        # Second, inspect individual subdomain labels.
        for subdomain_label in subdomain_labels:
            normalized_subdomain = normalize_label(subdomain_label)

            if not normalized_subdomain:
                continue

            # Exact brand token, including hyphen-separated labels.
            tokens = [
                normalize_label(token)
                for token in re.split(r"[-_]", subdomain_label)
                if token
            ]

            if normalized_brand in tokens:
                subdomain_distance = 0
                subdomain_similarity = 100.0
                matched_component = normalized_brand

            else:
                subdomain_distance, subdomain_similarity, matched_component = (
                    find_best_brand_match(brand, subdomain_label)
                )

                if not (
                    subdomain_distance <= 2
                    and subdomain_similarity >= 70
                ):
                    continue

            findings.append({
                "brand": brand,
                "submitted_domain": domain,
                "registrable_domain": registrable_domain,
                "matched_label": subdomain_label,
                "matched_component": matched_component,
                "similarity_score": subdomain_similarity,
                "edit_distance": subdomain_distance,
                "brand_name_present": subdomain_similarity == 100,
                "possible_impersonation": True,
                "detection_method": "brand_in_subdomain"
            })

            break

    return findings