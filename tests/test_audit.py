import json
import os
import tempfile
import unittest

from astrael.audit import audit_permissions, audit_ssh_config, create_baseline, verify_baseline


class SSHConfigAuditTests(unittest.TestCase):
    def test_weak_ssh_config(self):
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as handle:
            handle.write(
                "PermitRootLogin yes\n"
                "PasswordAuthentication yes\n"
                "PermitEmptyPasswords yes\n"
                "MaxAuthTries 12\n"
                "X11Forwarding yes\n"
                "AllowAgentForwarding yes\n"
                "Ciphers aes128-cbc,3des-cbc\n"
                "MACs hmac-md5,hmac-sha1\n"
                "KexAlgorithms diffie-hellman-group14-sha1\n"
                "HostKeyAlgorithms ssh-rsa\n"
            )
            path = handle.name
        try:
            findings = audit_ssh_config([path])
            titles = {finding.title for finding in findings}
            self.assertIn("PermitRootLogin enables direct root login", titles)
            self.assertIn("SSH password authentication is enabled", titles)
            self.assertIn("SSH empty passwords are permitted", titles)
            self.assertIn("SSH MaxAuthTries is too permissive", titles)
            self.assertIn("Weak SSH cipher algorithm configured", titles)
            self.assertIn("Weak SSH MAC algorithm configured", titles)
            self.assertIn("Weak SSH key exchange algorithm configured", titles)
            self.assertIn("Weak SSH host key algorithm configured", titles)
        finally:
            os.unlink(path)

    def test_missing_ssh_config(self):
        findings = audit_ssh_config(["/definitely/not/here/sshd_config"])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "info")


class PermissionAuditTests(unittest.TestCase):
    def test_world_writable_and_private_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            world_file = os.path.join(tmp, "world.file")
            with open(world_file, "w", encoding="utf-8") as handle:
                handle.write("x")
            os.chmod(world_file, 0o666)

            shared = os.path.join(tmp, "shared")
            os.makedirs(shared)
            os.chmod(shared, 0o777)

            key = os.path.join(tmp, "id_rsa")
            with open(key, "w", encoding="utf-8") as handle:
                handle.write("synthetic")
            os.chmod(key, 0o644)

            findings = audit_permissions([tmp])
            titles = {finding.title for finding in findings}
            self.assertIn("World-writable file", titles)
            self.assertIn("World-writable directory without sticky bit", titles)
            self.assertIn("Private key accessible to group/other", titles)


class IntegrityTests(unittest.TestCase):
    def test_modified_file_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "important.txt")
            with open(target, "w", encoding="utf-8") as handle:
                handle.write("original")
            baseline = create_baseline([tmp])
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
                json.dump(baseline, handle)
                baseline_path = handle.name
            try:
                with open(target, "w", encoding="utf-8") as handle:
                    handle.write("tampered")

                findings, summary = verify_baseline(baseline_path)
                self.assertEqual(summary["modified"], 1)
                self.assertEqual(summary["checked"], 1)
                self.assertTrue(any("content changed" in finding.title.lower() for finding in findings))
            finally:
                os.unlink(baseline_path)

    def test_added_and_missing_files_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "data.txt")
            with open(target, "w", encoding="utf-8") as handle:
                handle.write("one")
            baseline = create_baseline([tmp])
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
                json.dump(baseline, handle)
                baseline_path = handle.name
            try:
                with open(os.path.join(tmp, "added.txt"), "w", encoding="utf-8") as handle:
                    handle.write("new")
                os.unlink(target)

                findings, summary = verify_baseline(baseline_path)
                self.assertEqual(summary["added"], 1)
                self.assertEqual(summary["missing"], 1)
                titles = {finding.title for finding in findings}
                self.assertIn("Untracked file appeared under baseline root", titles)
                self.assertIn("Baseline file is missing", titles)
            finally:
                os.unlink(baseline_path)


if __name__ == "__main__":
    unittest.main()