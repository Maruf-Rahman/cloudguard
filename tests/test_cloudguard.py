import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
import cloudguard

ROOT = Path(__file__).resolve().parents[1]

class CloudGuardTests(unittest.TestCase):
    def assess(self, provider):
        return cloudguard.check_snapshot(cloudguard.load_snapshot(ROOT / "examples" / f"{provider}.json"))

    def test_aws(self):
        self.assertEqual(self.assess("aws")["summary"], {"pass": 1, "fail": 1, "unknown": 1})

    def test_azure(self):
        self.assertEqual(self.assess("azure")["summary"], {"pass": 2, "fail": 1, "unknown": 0})

    def test_cloudflare(self):
        self.assertEqual(self.assess("cloudflare")["summary"], {"pass": 1, "fail": 1, "unknown": 1})

    def test_missing_is_unknown(self):
        report = cloudguard.check_snapshot({"schema_version":1,"provider":"aws","configuration":{}})
        self.assertEqual(report["summary"]["unknown"], 3)

    def test_reject_wrong_type(self):
        with self.assertRaises(cloudguard.InputError):
            cloudguard.check_snapshot({"schema_version":1,"provider":"aws","configuration":{"root_mfa_enabled": 1}})

    def test_reject_unknown_config(self):
        with self.assertRaises(cloudguard.InputError):
            cloudguard.check_snapshot({"schema_version":1,"provider":"aws","configuration":{"token":"synthetic"}})

    def test_reject_non_normalized_tls_without_echoing_value(self):
        with self.assertRaisesRegex(cloudguard.InputError, "normalized TLS version"):
            cloudguard.check_snapshot({"schema_version":1,"provider":"azure","configuration":{"storage_minimum_tls_version":"unrecognized"}})

    def test_duplicate_key(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"x.json"
            path.write_text('{"provider":"aws","provider":"azure"}')
            with self.assertRaises(cloudguard.InputError):
                cloudguard.load_snapshot(path)

    def test_cli_gate_and_json(self):
        result = subprocess.run([sys.executable,str(ROOT/"cloudguard.py"),str(ROOT/"examples/aws.json"),"--fail-on","fail"],capture_output=True,text=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["provider"], "aws")

if __name__ == "__main__":
    unittest.main()
