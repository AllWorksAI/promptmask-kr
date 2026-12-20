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

    def test_parse_mapping_json_round_trip_envelopes_and_bom(self) -> None:
        import tempfile
        import sys
        sample = (
            "담당자: 김민준 팀장님 (010-1234-5678, 220-81-62517)\n"
            "수신인: 박서연 대표 (minjun.kim@example.com)"
        )
        py_res = mask_text(sample)
        with tempfile.TemporaryDirectory() as td:
            map_path = Path(td) / "map.json"
            subprocess.run(
                [sys.executable, "-m", "promptmask_kr.cli", "mask", "--text", sample, "--map-out", str(map_path)],
                check=True,
                capture_output=True,
                text=True,
            )
            cli_envelope = map_path.read_text(encoding="utf-8")
        browser_envelope = json.dumps(
            {"schema": "promptmask-kr-map/v1", "mapping": py_res.mapping},
            ensure_ascii=False,
        )
        flat_with_bom = "\ufeff" + json.dumps(py_res.mapping, ensure_ascii=False)
        brn_tok = next(k for k in py_res.mapping if "사업자번호" in k)
        ai_reply = f"[인명 1] 팀장님과 【인명_2】 대표 ({brn_tok})"
        py_rest = restore_text(ai_reply, py_res.mapping)

        script = (
            "const pm = require(process.argv[1]);"
            "const cases = JSON.parse(process.argv[2]);"
            "const reply = process.argv[3];"
            "const out = cases.map(txt => {"
            "  const p = pm.parseMappingJson(txt);"
            "  const r = pm.restoreText(reply, p.mapping);"
            "  return { mapping: p.mapping, total: p.total_entries, counts: p.counts, restored: r.restored_text, isNullProto: Object.getPrototypeOf(p.mapping) === null };"
            "});"
            "console.log(JSON.stringify(out));"
        )
        proc = subprocess.run(
            ["node", "-e", script, str(JS_BUNDLE), json.dumps([cli_envelope, browser_envelope, flat_with_bom]), ai_reply],
            capture_output=True,
            text=True,
            check=True,
        )
        results = json.loads(proc.stdout)
        self.assertEqual(len(results), 3)
        for item in results:
            self.assertEqual(item["mapping"], py_res.mapping)
            self.assertEqual(item["total"], len(py_res.mapping))
            self.assertEqual(sum(item["counts"].values()), item["total"])
            self.assertEqual(item["counts"], py_res.counts)
            self.assertTrue(item["isNullProto"])
            self.assertEqual(item["restored"], py_rest.restored_text)
            self.assertEqual(item["restored"], "김민준 팀장님과 박서연 대표 (220-81-62517)")

    def test_parse_mapping_json_rejects_invalid_and_dangerous_inputs(self) -> None:
        bad_inputs = [
            "",
            "   ",
            "{not-json",
            "[]",
            "null",
            "{}",
            '{"schema":"promptmask-kr-map/v1"}',
            '{"schema":"promptmask-kr-map/v1","mapping":{}}',
            '{"schema":"promptmask-kr-map/v99","mapping":{"[인명_1]":"김민준"}}',
            '{"mapping":"not-a-mapping"}',
            '{"mapping":[]}',
            '{"mapping":null}',
            '{"[인명_1]":123}',
            '{"__proto__":"x"}',
            '{"[인명_1]":"김민준","__proto__":"x"}',
            '{"[인명_1]":"김민준"," __proto__ ":"x"}',
            '{"constructor":"x"}',
            '{"[인명_1]":"김민준","constructor":"x"}',
            '{"prototype":"x"}',
            '{"[인명_1]":"김민준"," [인명_1] ":"박서연"}',
            '{"schema":"promptmask-kr-map/v1","mapping":{"[인명_1]":"김민준","__proto__":"x"}}',
        ]
        script = (
            "const pm = require(process.argv[1]);"
            "const bad = JSON.parse(process.argv[2]);"
            "const results = bad.map(txt => {"
            "  try { pm.parseMappingJson(txt); return 'accepted'; } catch (e) { return 'rejected:' + e.message; }"
            "});"
            # Multibyte UTF-8 overflow: UTF-16 length ~700K < 2 MiB, UTF-8 bytes > 2 MiB
            "const bigVal = '가'.repeat(700000);"
            "const bigJson = JSON.stringify({'[인명_1]': bigVal});"
            "let bigOutcome = 'accepted';"
            "try { pm.parseMappingJson(bigJson); } catch (e) { bigOutcome = 'rejected:' + e.message; }"
            "console.log(JSON.stringify({ results, bigLenUtf16: bigJson.length, bigBytesUtf8: Buffer.byteLength(bigJson, 'utf8'), bigOutcome }));"
        )
        proc = subprocess.run(
            ["node", "-e", script, str(JS_BUNDLE), json.dumps(bad_inputs)],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        for raw, outcome in zip(bad_inputs, data["results"]):
            self.assertTrue(outcome.startswith("rejected:"), f"Expected rejection for {raw!r}, got {outcome!r}")
        self.assertLess(data["bigLenUtf16"], 2 * 1024 * 1024)
        self.assertGreater(data["bigBytesUtf8"], 2 * 1024 * 1024)
        self.assertTrue(data["bigOutcome"].startswith("rejected:"), f"Expected multibyte overflow rejection, got {data['bigOutcome']!r}")


if __name__ == "__main__":
    unittest.main()
