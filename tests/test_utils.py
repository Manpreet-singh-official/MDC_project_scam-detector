import unittest
from utils import analyze_urgency, analyze_url, clean_text

class UtilityTests(unittest.TestCase):
    def test_clean_text(self):
        self.assertEqual(clean_text("  hello\n  world  "), "hello world")

    def test_urgency_detection(self):
        result = analyze_urgency("URGENT: verify now")
        self.assertEqual(result["score"], 40)
        self.assertEqual(result["matched_phrases"], ["urgent", "verify now"])
        self.assertEqual(result["reasons"], result["matched_phrases"])

    def test_url_without_https_is_flagged(self):
        result = analyze_url("http://example.com/login")
        self.assertGreaterEqual(result["score"], 20)
        self.assertTrue(result["reasons"])

    def test_invalid_scheme_rejected(self):
        result = analyze_url("javascript://example.com")
        self.assertIn("error", result)

    def test_simple_https_url(self):
        result = analyze_url("https://example.com")
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["level"], "Low")

if __name__ == "__main__":
    unittest.main()
