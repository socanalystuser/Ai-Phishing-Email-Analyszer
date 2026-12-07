import unittest
from analyzer import analyze_email, extract_urls


class AnalyzerTests(unittest.TestCase):
    def test_extracts_url_without_visiting_it(self):
        self.assertEqual(
            extract_urls("Please review https://example.org/path."),
            ["https://example.org/path"],
        )

    def test_high_risk_sample(self):
        result = analyze_email(
            "security@example-mail.test",
            "URGENT: Verify your account",
            "Your account will be suspended. Verify your password now at http://198.51.100.23/verify",
        )
        self.assertEqual(result["risk_level"], "High")
        self.assertGreaterEqual(result["risk_score"], 60)

    def test_neutral_email_is_low(self):
        result = analyze_email(
            "team@example.org",
            "Meeting agenda",
            "Please review the agenda and bring questions to the meeting.",
        )
        self.assertEqual(result["risk_level"], "Low")


if __name__ == "__main__":
    unittest.main()
