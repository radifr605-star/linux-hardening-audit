import unittest

from hardening_audit.audit import (audit_open_ports, audit_world_writable,
                                   parse_open_ports, parse_sshd_config,
                                   run_audit, to_markdown)

BAD_SSHD = "Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\n"
GOOD_SSHD = ("Port 2222\nPermitRootLogin no\n"
             "PasswordAuthentication no\nMaxAuthTries 3\n")


class TestSshdParsing(unittest.TestCase):
    def test_comments_ignored_and_first_value_kept(self):
        config = parse_sshd_config("#Port 22\nPort 2222\nPort 22\n")
        self.assertEqual(config["port"], "2222")


class TestAudit(unittest.TestCase):
    def test_bad_config_scores_low(self):
        report = run_audit(BAD_SSHD, ["/var/www/x.php"], ["0.0.0.0:3306"])
        self.assertLess(report["score"], 50)
        statuses = {f["check"]: f["status"] for f in report["findings"]}
        self.assertEqual(statuses["SSH PermitRootLogin"], "CRITICAL")
        self.assertEqual(statuses["Fichiers world-writable"], "CRITICAL")

    def test_good_config_scores_100(self):
        report = run_audit(GOOD_SSHD, [], ["0.0.0.0:443"])
        self.assertEqual(report["score"], 100)

    def test_world_writable_empty_is_ok(self):
        self.assertEqual(audit_world_writable([])[0]["status"], "OK")

    def test_parse_open_ports_formats(self):
        ports = parse_open_ports(["tcp LISTEN 0 128 0.0.0.0:22", "443/tcp https"])
        self.assertEqual(ports, [22, 443])

    def test_risky_port_flagged(self):
        findings = audit_open_ports([23])
        self.assertEqual(findings[0]["status"], "WARNING")
        self.assertIn("Telnet", findings[0]["check"])

    def test_markdown_report(self):
        markdown = to_markdown(run_audit(GOOD_SSHD))
        self.assertIn("Score : 100/100", markdown)
        self.assertIn("PermitRootLogin", markdown)


if __name__ == "__main__":
    unittest.main()
