from __future__ import annotations

import datetime as _dt
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from promptmask_kr import _ed25519
from promptmask_kr.license import LicenseError, parse_license, sign_license_token

REPO_ROOT = Path(__file__).resolve().parent.parent
ISSUE_SCRIPT = REPO_ROOT / "tools" / "issue_license.py"


class LicenseAndCLITests(unittest.TestCase):
    def setUp(self) -> None:
        self.seed = bytes.fromhex("11" * 32)
        self.pub_hex = _ed25519.public_key(self.seed).hex()

    def _mint(self, *, plan: str = "solo_annual", expires: str = "2099-12-31", entitlement: dict | None = None) -> str:
        payload = {
            "product": "promptmask-kr",
            "order_id": "ord_test_1",
            "customer": "Acme KR",
            "email": "buyer@example.com",
            "plan": plan,
            "expires": expires,
            "entitlement": entitlement if entitlement is not None else {"seats": 1, "batch_vault": True, "audit_report": plan == "team_annual"},
        }
        return sign_license_token(payload, secret_seed=self.seed)

    def _run_cli(self, *args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT / "src")
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [sys.executable, "-m", "promptmask_kr.cli", *args],
            capture_output=True,
            text=True,
            env=env,
        )

    def test_valid_license_and_cli_ignores_env_pubkey_override(self) -> None:
        tok = self._mint(plan="team_annual")
        lic = parse_license(tok, public_key_hex=self.pub_hex, today=_dt.date(2026, 12, 20))
        self.assertTrue(lic.is_pro)
        self.assertTrue(lic.can_audit_report)

        with tempfile.TemporaryDirectory() as tmp:
            lic_path = Path(tmp) / "lic.txt"
            lic_path.write_text(tok, encoding="utf-8")
            # Production CLI must ignore NEWBIZ_LICENSE_PUBLIC_KEY_HEX and enforce the bundled trust anchor.
            proc = self._run_cli("license", "--license", str(lic_path), "--json", env_extra={"NEWBIZ_LICENSE_PUBLIC_KEY_HEX": self.pub_hex})
            self.assertEqual(proc.returncode, 3)
            data = json.loads(proc.stdout)
            self.assertFalse(data["valid"])

    def test_tampered_and_expired_and_unlicensed_rejected(self) -> None:
        tok = self._mint(plan="solo_annual")
        prefix, body, sig = tok.split(".")
        bad_sig = sig[:-1] + ("0" if sig[-1] != "0" else "1")
        with self.assertRaises(LicenseError):
            parse_license(f"{prefix}.{body}.{bad_sig}", public_key_hex=self.pub_hex)
        # Mutate payload char
        mut_body = ("A" if body[0] != "A" else "B") + body[1:]
        with self.assertRaises(LicenseError):
            parse_license(f"{prefix}.{mut_body}.{sig}", public_key_hex=self.pub_hex)
        # Expired
        old_tok = self._mint(plan="solo_annual", expires="2020-01-01")
        with self.assertRaises(LicenseError):
            parse_license(old_tok, public_key_hex=self.pub_hex, today=_dt.date(2026, 12, 20))

        # CLI without license exits 3
        proc = self._run_cli("license", "--json")
        self.assertEqual(proc.returncode, 3)
        self.assertFalse(json.loads(proc.stdout)["valid"])

    def test_issue_script_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "seed.hex"
            key_file.write_text(self.seed.hex() + "\n", encoding="ascii")
            os.chmod(key_file, 0o600)
            order = {
                "order_id": "ord_123",
                "customer": "Test Buyer",
                "email": "test@example.com",
                "plan": "solo_annual",
                "entitlement": {"seats": 1, "batch_vault": True, "audit_report": False},
                "expires": "2020-01-01",  # must still issue so verify-sale can test expiry refusal
                "product": "promptmask-kr",
            }
            env = dict(os.environ)
            env["NEWBIZ_LICENSE_KEY_FILE"] = str(key_file)
            env["NEWBIZ_LICENSE_PUBLIC_KEY_HEX"] = self.pub_hex
            proc = subprocess.run(
                [sys.executable, str(ISSUE_SCRIPT)],
                input=json.dumps(order),
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            tok = proc.stdout.strip()
            self.assertTrue(tok.startswith("PMKR1."))
            # Expired token must be refused by parse_license default
            with self.assertRaises(LicenseError):
                parse_license(tok, public_key_hex=self.pub_hex)
            # Signature itself must be valid
            lic = parse_license(tok, public_key_hex=self.pub_hex, allow_expired=True)
            self.assertEqual(lic.plan, "solo_annual")

    def test_free_cli_mask_restore_inspect_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            map_path = Path(tmp) / "map.json"
            p_mask = self._run_cli("mask", "--text", "담당자: 김민준 팀장님 (220-81-62517)", "--map-out", str(map_path))
            self.assertEqual(p_mask.returncode, 0, p_mask.stderr)
            self.assertIn("[인명_1]", p_mask.stdout)
            self.assertIn("[사업자번호_1]", p_mask.stdout)
            self.assertNotIn("김민준", p_mask.stdout)

            p_rest = self._run_cli("restore", "--text", "[인명 1] 팀장님 ([사업자번호_1])", "--map", str(map_path))
            self.assertEqual(p_rest.returncode, 0, p_rest.stderr)
            self.assertEqual(p_rest.stdout.strip(), "김민준 팀장님 (220-81-62517)")

            p_insp = self._run_cli("inspect", "--text", "담당자: 김민준 팀장님 (220-81-62517)", "--json")
            self.assertEqual(p_insp.returncode, 0, p_insp.stderr)
            self.assertNotIn("김민준", p_insp.stdout)
            self.assertEqual(json.loads(p_insp.stdout)["total_detected"], 2)


if __name__ == "__main__":
    unittest.main()
