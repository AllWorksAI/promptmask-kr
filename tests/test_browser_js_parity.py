from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

from promptmask_kr.masker import mask_text, restore_text

JS_BUNDLE = Path(__file__).resolve().parent.parent / "web" / "promptmask-kr.js"


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class BrowserJsParityTests(unittest.TestCase):
    def test_js_matches_python_on_korean_contract_sample(self) -> None:
        sample = (
            "계약 당사자: (주)가상테크 (사업자등록번호: 220-81-62517)\n"
            "담당자: 김민준 팀장님 (010-1234-5678, minjun.kim@example.com)\n"
            "수신인: 박서연 대표 (주민번호: 900101-1234561)\n"
            "입금계좌: 국민은행 123-456-789012\n"
            "주소: 서울특별시 강남구 테헤란로 152, 강남파이낸스센터 12층\n"
            "요청: 김민준과 박서연 대표가 합의한 위약금 조항 검토."
        )
        py_res = mask_text(sample)
        script = (
            "const pm = require(process.argv[1]);"
            "const txt = process.argv[2];"
            "const r = pm.maskText(txt, { tokenLang: 'ko' });"
            "const rr = pm.restoreText('[인명 1] 팀장님과 【인명_2】 대표 (' + Object.keys(r.mapping).find(k => k.includes('사업자번호')) + ')', r.mapping);"
            "console.log(JSON.stringify({ masked: r.masked_text, mapping: r.mapping, restored: rr.restored_text }));"
        )
        proc = subprocess.run(["node", "-e", script, str(JS_BUNDLE), sample], capture_output=True, text=True, check=True)
        js_out = json.loads(proc.stdout)
        self.assertEqual(js_out["masked"], py_res.masked_text)
        self.assertEqual(js_out["mapping"], py_res.mapping)
        self.assertEqual(js_out["restored"], "김민준 팀장님과 박서연 대표 (220-81-62517)")

        py_rest = restore_text("[인명 1] 팀장님과 【인명_2】 대표 ([사업자번호_1])", py_res.mapping)
        self.assertEqual(py_rest.restored_text, js_out["restored"])


if __name__ == "__main__":
    unittest.main()
