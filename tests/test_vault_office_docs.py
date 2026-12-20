from __future__ import annotations

import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from promptmask_kr.license import License, LicenseError
from promptmask_kr.vault import batch_mask, batch_restore, generate_audit_report


def _make_docx(path: Path, text: str, *, split_runs: tuple[str, ...] | None = None) -> None:
    if split_runs:
        runs = "".join(f"<w:r><w:t>{part}</w:t></w:r>" for part in split_runs)
    else:
        runs = f"<w:r><w:t>{text}</w:t></w:r>"
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body><w:p>{runs}</w:p></w:body></w:document>"
    )
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("word/document.xml", doc_xml.encode("utf-8"))


def _read_docx_text(path: Path) -> str:
    with zipfile.ZipFile(path, "r") as z:
        root = ET.fromstring(z.read("word/document.xml"))
    return "".join(el.text or "" for el in root.iter() if el.tag.endswith("}t"))


def _make_xlsx(path: Path, shared_text: str, formula: str = "SUM(A1:A2)") -> None:
    sst_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="1" uniqueCount="1">'
        f"<si><t>{shared_text}</t></si></sst>"
    )
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"<sheetData><row r='1'><c r='A1' t='s'><v>0</v></c><c r='B1'><f>{formula}</f><v>10</v></c></row></sheetData></worksheet>"
    )
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("xl/sharedStrings.xml", sst_xml.encode("utf-8"))
        z.writestr("xl/worksheets/sheet1.xml", sheet_xml.encode("utf-8"))


def _read_xlsx_shared_and_formula(path: Path) -> tuple[str, str]:
    with zipfile.ZipFile(path, "r") as z:
        sst = ET.fromstring(z.read("xl/sharedStrings.xml"))
        sheet = ET.fromstring(z.read("xl/worksheets/sheet1.xml"))
    txt = "".join(el.text or "" for el in sst.iter() if el.tag.endswith("}t"))
    frm = "".join(el.text or "" for el in sheet.iter() if el.tag.endswith("}f"))
    return txt, frm


class VaultOfficeDocsTests(unittest.TestCase):
    def _solo_lic(self) -> License:
        return License("Solo User", "solo@example.com", "solo_annual", "2099-12-31", entitlement={"seats": 1, "batch_vault": True, "audit_report": False})

    def _team_lic(self) -> License:
        return License("Team User", "team@example.com", "team_annual", "2099-12-31", entitlement={"seats": 10, "batch_vault": True, "audit_report": True})

    def test_batch_mask_restore_csv_jsonl_docx_xlsx_and_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            in_dir = t / "in"
            masked_dir = t / "masked"
            restored_dir = t / "restored"
            vault_path = t / "vault.json"
            in_dir.mkdir()

            (in_dir / "leads.csv").write_text("담당자,연락처,사업자\n성명: 김민준,010-1234-5678,220-81-62517\n", encoding="utf-8")
            (in_dir / "chat.jsonl").write_text(json.dumps({"note": "박서연 대표 email: park@example.com"}, ensure_ascii=False) + "\n", encoding="utf-8")
            _make_docx(in_dir / "김민준_010-1234-5678.docx", "", split_runs=("계약 담당자: 김민준 ", "팀장님 (010-", "1234-5678)"))
            _make_xlsx(in_dir / "payroll.xlsx", "직원 김민준 계좌 국민은행 123-456-789012")

            # Same input/output directory must be rejected to avoid truncating source files
            with self.assertRaises(ValueError):
                batch_mask(
                    license_obj=self._solo_lic(),
                    input_dir=in_dir,
                    output_dir=in_dir,
                    vault_path=vault_path,
                )

            summary = batch_mask(
                license_obj=self._solo_lic(),
                input_dir=in_dir,
                output_dir=masked_dir,
                vault_path=vault_path,
                passphrase="test-strong-passphrase",
            )
            self.assertEqual(summary["files_processed"], 4)
            self.assertTrue(summary["sealed"])
            self.assertNotIn("김민준", vault_path.read_text(encoding="utf-8"))

            self.assertNotIn("김민준", (masked_dir / "leads.csv").read_text(encoding="utf-8"))
            self.assertNotIn("park@example.com", (masked_dir / "chat.jsonl").read_text(encoding="utf-8"))
            self.assertNotIn("김민준", _read_docx_text(masked_dir / "김민준_010-1234-5678.docx"))
            self.assertNotIn("010-1234-5678", _read_docx_text(masked_dir / "김민준_010-1234-5678.docx"))
            x_txt, x_frm = _read_xlsx_shared_and_formula(masked_dir / "payroll.xlsx")
            self.assertNotIn("김민준", x_txt)
            self.assertEqual(x_frm, "SUM(A1:A2)")

            # Wrong passphrase rejected
            with self.assertRaises(ValueError):
                batch_restore(
                    license_obj=self._solo_lic(),
                    input_dir=masked_dir,
                    output_dir=restored_dir,
                    vault_path=vault_path,
                    passphrase="wrong",
                )

            # Proper restore recovers all files verbatim
            batch_restore(
                license_obj=self._solo_lic(),
                input_dir=masked_dir,
                output_dir=restored_dir,
                vault_path=vault_path,
                passphrase="test-strong-passphrase",
            )
            self.assertEqual((restored_dir / "leads.csv").read_text(encoding="utf-8"), (in_dir / "leads.csv").read_text(encoding="utf-8"))
            self.assertIn("park@example.com", (restored_dir / "chat.jsonl").read_text(encoding="utf-8"))
            self.assertEqual(_read_docx_text(restored_dir / "김민준_010-1234-5678.docx"), "계약 담당자: 김민준 팀장님 (010-1234-5678)")
            rx_txt, rx_frm = _read_xlsx_shared_and_formula(restored_dir / "payroll.xlsx")
            self.assertEqual(rx_txt, "직원 김민준 계좌 국민은행 123-456-789012")
            self.assertEqual(rx_frm, "SUM(A1:A2)")

            # solo_annual cannot generate team audit report
            with self.assertRaises(LicenseError):
                generate_audit_report(license_obj=self._solo_lic(), vault_path=vault_path, passphrase="test-strong-passphrase")

            # team_annual generates zero-PII audit report (opaque file IDs, no raw filenames!)
            rep_json = generate_audit_report(license_obj=self._team_lic(), vault_path=vault_path, passphrase="test-strong-passphrase", fmt="json")
            self.assertNotIn("김민준", rep_json)
            self.assertNotIn("010-1234-5678", rep_json)
            self.assertNotIn("220-81-62517", rep_json)
            rep_data = json.loads(rep_json)
            self.assertTrue(rep_data["zero_pii_guarantee"])
            self.assertEqual(rep_data["files_processed"], 4)
            self.assertEqual(rep_data["files"][0]["file_id"], "doc_0001")

            rep_md = generate_audit_report(license_obj=self._team_lic(), vault_path=vault_path, passphrase="test-strong-passphrase", fmt="markdown")
            self.assertIn("Zero-PII", rep_md)
            self.assertNotIn("김민준", rep_md)
            self.assertNotIn("010-1234-5678", rep_md)


if __name__ == "__main__":
    unittest.main()
