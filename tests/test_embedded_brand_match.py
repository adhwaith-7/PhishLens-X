
import unittest

from backend.analyzers.brand_analyzer import (
    find_embedded_brand_match
)


class TestEmbeddedBrandMatch(unittest.TestCase):

    def test_embedded_brand_matches(self):
        test_cases = [
            ("amazon", "secureamaz0nlogin", True),
            ("amazon", "amaz0nsecurelogin", True),
            ("amazon", "example", False),
            ("apple", "example", False),
            ("amazon", "secureamazonlogin", True),
            ("amazon", "randomwebsite", False),
            ("google", "securego0glelogin", True),
            ("paypal", "securepaypa1login", True),
        ]

        for brand, label, expected in test_cases:
            with self.subTest(brand=brand, label=label):
                result = find_embedded_brand_match(brand, label)
                actual = result is not None
                self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()
