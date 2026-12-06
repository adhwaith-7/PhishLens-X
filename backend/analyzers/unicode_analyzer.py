
import idna
import unicodedata

from confusable_homoglyphs import confusables


def get_script(character):
    """Identify the Unicode script category."""

    name = unicodedata.name(character, "UNKNOWN")

    if "LATIN" in name:
        return "LATIN"
    elif "CYRILLIC" in name:
        return "CYRILLIC"
    elif "GREEK" in name:
        return "GREEK"
    elif character.isdigit():
        return "DIGIT"
    elif character in "-.":
        return "COMMON"
    else:
        return "OTHER"


def analyze_unicode_domain(domain):
    if not domain:
        return {
            "error": "No domain supplied"
        }

    try:
        ascii_domain = idna.encode(domain).decode("ascii")
        unicode_domain = idna.decode(ascii_domain)
    except (idna.IDNAError, UnicodeError):
        return {
            "error": "Invalid IDN domain",
            "original_domain": domain
        }

    character_analysis = []
    scripts = set()
    unicode_characters = []
    confusable_characters = []

    for character in unicode_domain:

        script = get_script(character)

        if script not in ("COMMON", "DIGIT", "OTHER"):
            scripts.add(script)

        if ord(character) > 127:
            unicode_characters.append(character)

        character_analysis.append({
            "character": character,
            "unicode": f"U+{ord(character):04X}",
            "name": unicodedata.name(character, "UNKNOWN"),
            "script": script
        })

        if ord(character) > 127:
            matches = confusables.is_confusable(character)

            if matches:
                confusable_characters.append({
                    "character": character,
                    "unicode": f"U+{ord(character):04X}",
                    "name": unicodedata.name(character, "UNKNOWN")
                })

    mixed_scripts = len(scripts) > 1

    return {
        "original_domain": domain,
        "unicode_domain": unicode_domain,
        "ascii_punycode": ascii_domain,
        "contains_unicode": bool(unicode_characters),
        "unicode_characters": unicode_characters,
        "scripts_detected": sorted(scripts),
        "mixed_scripts": mixed_scripts,
        "confusable_characters": confusable_characters,
        "character_analysis": character_analysis
    }
