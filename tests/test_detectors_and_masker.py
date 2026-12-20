from __future__ import annotations

import unittest

from promptmask_kr.detectors import (
    detect_entities,
    is_valid_brn_checksum,
    is_valid_crn_checksum,
    is_valid_luhn,
    is_valid_rrn_checksum,
)
from promptmask_kr.masker import MaskSession, mask_text, restore_text


class DetectorAndMaskerTests(unittest.TestCase):
    def test_brn_checksum_accepts_valid_and_rejects_invalid(self) -> None:
        self.assertTrue(is_valid_brn_checksum("2208162517"))
        self.assertFalse(is_valid_brn_checksum("2208162518"))
        res = mask_text("사업자번호 220-81-62517 / 오탐테스트 220-81-62518")
        self.assertIn("[사업자번호_1]", res.masked_text)
        self.assertIn("220-81-62518", res.masked_text)
        self.assertEqual(res.mapping["[사업자번호_1]"], "220-81-62517")

    def test_rrn_and_frn_validation(self) -> None:
        # Compute synthetic valid pre-2020 RRN checksum
        base = "900101123456"
        weights = (2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5)
        chk = (11 - (sum(int(d) * w for d, w in zip(base, weights)) % 11)) % 10
        valid_rrn_compact = base + str(chk)
        valid_rrn_hyph = f"900101-123456{chk}"
        self.assertTrue(is_valid_rrn_checksum(valid_rrn_compact))

        # Foreigner registration number checksum
        frn_base = "910203512345"
        fchk = (13 - (sum(int(d) * w for d, w in zip(frn_base, weights)) % 11)) % 10
        valid_frn_hyph = f"910203-512345{fchk}"
        self.assertTrue(is_valid_rrn_checksum(frn_base + str(fchk)))

        # Post-2020 hyphenated random serial with valid calendar date should be caught
        post2020 = "010515-3999999"
        # Invalid calendar date must NOT be flagged
        invalid_date = "991332-1234567"
        # Invalid unhyphenated 13 digits must NOT be flagged
        bad_compact = "900101123456" + str((chk + 1) % 10)

        text = f"A:{valid_rrn_hyph} B:{valid_rrn_compact} C:{valid_frn_hyph} D:{post2020} E:{invalid_date} F:{bad_compact}"
        res = mask_text(text)
        self.assertEqual(res.counts.get("RRN"), 3)
        self.assertEqual(res.counts.get("FRN"), 1)
        # Same RRN with and without hyphen maps to the same token index
        self.assertEqual(res.masked_text.count("[주민번호_1]"), 2)
        self.assertIn(invalid_date, res.masked_text)
        self.assertIn(bad_compact, res.masked_text)

    def test_crn_luhn_phone_account_address_email(self) -> None:
        crn_base = "110111000624"
        crn_chk = (10 - (sum(int(d) * w for d, w in zip(crn_base, (1, 2) * 6)) % 10)) % 10
        crn = f"110111-000624{crn_chk}"
        self.assertTrue(is_valid_crn_checksum(crn_base + str(crn_chk)))

        card = "4532-0151-1283-0366"  # Standard Luhn-valid test card
        self.assertTrue(is_valid_luhn(card.replace("-", "")))
        bad_card = "4532-0151-1283-0367"
        self.assertFalse(is_valid_luhn(bad_card.replace("-", "")))

        text = (
            f"법인등록번호: {crn}\n"
            f"카드: {card} / 무시: {bad_card}\n"
            "이메일: Minjun.Kim@Example.com, minjun.kim@example.com\n"
            "계좌: 국민은행 123-456-789012\n"
            "연락처: 010-1234-5678 / 02-555-1234\n"
            "주소: 서울특별시 강남구 테헤란로 152, 강남파이낸스센터 12층"
        )
        res = mask_text(text)
        self.assertIn("[법인번호_1]", res.masked_text)
        self.assertIn("[카드번호_1]", res.masked_text)
        self.assertIn(bad_card, res.masked_text)
        # Case-insensitive email co-reference
        self.assertEqual(res.masked_text.count("[이메일_1]"), 2)
        self.assertIn("[계좌번호_1]", res.masked_text)
        self.assertIn("[전화번호_1]", res.masked_text)
        self.assertIn("[전화번호_2]", res.masked_text)
        self.assertIn("[주소_1]", res.masked_text)

    def test_korean_names_coreference_and_restore_variants(self) -> None:
        text = (
            "담당자: 김민준 팀장님이 계약서 초안을 보냈습니다. "
            "박서연 대표에게 김민준과 함께 검토 요청했습니다. "
            "계약자: 우리회사 / 해당 팀장 확인."
        )
        res = mask_text(text)
        self.assertEqual(res.masked_text.count("[인명_1]"), 2)
        self.assertIn("[인명_1] 팀장님", res.masked_text)
        self.assertIn("[인명_2] 대표", res.masked_text)
        self.assertIn("해당 팀장", res.masked_text)
        self.assertNotIn("김민준", res.masked_text)
        self.assertNotIn("박서연", res.masked_text)

        # Simulate LLM punctuation/spacing drift
        ai_reply = "[인명 1] 팀장님과 【인명_2】 대표님이 합의했고, 【인명 1】이 최종 서명합니다. [인명_99]"
        restored = restore_text(ai_reply, res.mapping)
        self.assertEqual(
            restored.restored_text,
            "김민준 팀장님과 박서연 대표님이 합의했고, 김민준이 최종 서명합니다. [인명_99]",
        )
        self.assertEqual(restored.restored_count, 3)
        self.assertEqual(restored.unresolved_tokens, ["[인명_99]"])

    def test_glossary_allowlist_and_english_tokens(self) -> None:
        text = "프로젝트 알파 계약 담당자: 김민준 팀장님, 고객사 베타엔터."
        res = mask_text(
            text,
            token_lang="en",
            glossary=("프로젝트 알파", "베타엔터"),
            allowlist=("베타엔터",),
        )
        self.assertIn("[CUSTOM_1]", res.masked_text)
        self.assertIn("[PERSON_1]", res.masked_text)
        self.assertIn("베타엔터", res.masked_text)

    def test_session_preserves_tokens_across_calls(self) -> None:
        sess = MaskSession()
        r1 = sess.mask("담당자: 김민준 팀장님")
        r2 = sess.mask("후속 메일 발신: 김민준 / 수신: 박서연 대표")
        self.assertIn("[인명_1]", r1.masked_text)
        self.assertIn("[인명_1]", r2.masked_text)
        self.assertIn("[인명_2]", r2.masked_text)

    def test_detect_entities_sorted_and_non_overlapping(self) -> None:
        dets = detect_entities("담당자: 김민준 팀장 (010-2222-3333, 220-81-62517, test@example.com)")
        for a, b in zip(dets, dets[1:]):
            self.assertLessEqual(a.end, b.start)

    def test_review_regressions_compact_card_account_email_glossary(self) -> None:
        text = (
            "주민등록번호: 0105153999999\n"
            "카드: 4532015112830366 / 계좌번호: 123456789012\n"
            "메일: alice@example.com. / 오탐차단: bob@example.com123\n"
            "연락처: 010-1234-5678"
        )
        res = mask_text(text, glossary=("010",))
        self.assertIn("[주민번호_1]", res.masked_text)
        self.assertIn("[카드번호_1]", res.masked_text)
        self.assertIn("[계좌번호_1]", res.masked_text)
        self.assertIn("[이메일_1].", res.masked_text)
        self.assertIn("bob@example.com123", res.masked_text)
        self.assertIn("[전화번호_1]", res.masked_text)
        self.assertNotIn("-1234-5678", res.masked_text)


if __name__ == "__main__":
    unittest.main()
