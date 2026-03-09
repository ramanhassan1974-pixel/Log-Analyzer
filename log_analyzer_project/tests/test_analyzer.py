import unittest

from log_analyzer.analyzer import analyze_lines


class TestAnalyzer(unittest.TestCase):
    def test_detects_failed_password_and_bruteforce(self):
        lines = [
            "Mar 09 10:11:12 server sshd[123]: Failed password for invalid user admin from 203.0.113.10 port 22 ssh2",
            "Mar 09 10:11:13 server sshd[123]: Failed password for invalid user admin from 203.0.113.10 port 22 ssh2",
            "Mar 09 10:11:14 server sshd[123]: Failed password for invalid user admin from 203.0.113.10 port 22 ssh2",
        ]
        result = analyze_lines(lines, failed_login_threshold=3)
        categories = result["summary"]["categories"]

        self.assertEqual(categories["authentication_failed"], 3)
        self.assertEqual(categories["brute_force_suspected"], 1)

    def test_detects_web_attack_keywords(self):
        lines = [
            '192.168.1.8 - - [09/Mar/2026:10:11:12 +0000] "GET /index.php?id=1 UNION SELECT password FROM users HTTP/1.1" 200 1200',
            '192.168.1.8 - - [09/Mar/2026:10:11:12 +0000] "GET /../../etc/passwd HTTP/1.1" 404 12',
        ]
        result = analyze_lines(lines)
        categories = result["summary"]["categories"]

        self.assertEqual(categories["web_attack"], 2)


if __name__ == "__main__":
    unittest.main()
