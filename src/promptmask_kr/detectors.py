"""Checksum-verified Korean and global PII entity detectors (zero dependencies)."""

from __future__ import annotations

import datetime as _dt
import re
from dataclasses import dataclass
from typing import Iterable, Sequence

# Priority order: higher number wins on overlapping spans of equal or shorter length;
# longer spans take precedence when priority ties or is strictly nested inside an address/custom match.
CATEGORY_PRIORITY: dict[str, int] = {
    "CUSTOM": 100,
    "RRN": 95,
    "FRN": 95,
    "CRN": 90,
    "BRN": 88,
    "CARD": 85,
    "EMAIL": 82,
    "ACCOUNT": 80,
    "PHONE": 78,
    "ADDRESS": 70,
    "NAME": 60,
}

# Common Korean family names (single-syllable + two-syllable surnames).
SINGLE_SURNAMES = (
    "김이박최정강조윤장임한오서신권황안송전홍유고문양손배백허남심노하곽성차주우구민류나진지엄채원천방공현함변염여추도소석선설마길연위표명기반왕금옥육인맹제모탁국어은편용예경봉사부황"
)
DOUBLE_SURNAMES = (
    "남궁", "선우", "제갈", "황보", "사공", "서문", "독고", "동방", "어금", "망절", "소봉", "장곡",
)

# Common Hangul nouns that can appear right before a title/label and must never be flagged as person names.
NAME_STOPWORDS = frozenset({
    "계약자", "담당자", "대표자", "신청인", "수신인", "발신인", "작성자", "연락처",
    "사업자", "법인명", "회사명", "고객명", "예금주", "상호명", "개인정보", "주민번호",
    "전화번호", "계좌번호", "카드번호", "사업장", "이메일", "선생님", "본부장", "부사장",
    "대표이사", "매니저", "책임자", "관리자", "사용자", "이용자", "당사자", "제3자",
    "갑을병", "우리회사", "귀사", "당사", "본인", "대리인", "소유자", "임직원", "직원들",
    "경영진", "위원장", "부서장", "팀원들", "해당자", "대상자", "응답자", "발주처",
    "수주처", "거래처", "협력사", "고객사", "관계자", "보호자", "법정대리", "가입자",
    "해지자", "납세자", "청구인", "피고인", "원고인", "증인", "참고인", "보증인",
    "임대인", "임차인", "매도인", "매수인", "발주자", "수급자", "공급자", "소비자",
    "민원인", "제보자", "신고자", "문의자", "방문자", "결제자", "주문자", "수령인",
    "보내는", "받는", "관련", "전체", "신규", "기존", "내부", "외부", "기타", "상세",
    "일반", "특별", "최종", "초기", "예상", "실제", "주요", "공동", "단독", "직접",
    "간접", "온라인", "오프라인", "시스템", "서비스", "데이터", "프로젝트", "문서명",
    "한국", "서울", "부산", "대구", "인천", "광주", "대전", "울산", "세종", "경기",
    "강원", "충북", "충남", "전북", "전남", "경북", "경남", "제주",
})

_RRN_HYPHEN_RE = re.compile(r"(?<!\d)(\d{6})\s*-\s*([1-8]\d{6})(?!\d)")
_RRN_COMPACT_RE = re.compile(r"(?<!\d)(\d{6})([1-8]\d{6})(?!\d)")
_RRN_CONTEXT_RE = re.compile(r"(?:주민(?:등록)?번호|외국인(?:등록)?번호|RRN|FRN)\s*[:：#]?\s*$", re.IGNORECASE)
_CRN_RE = re.compile(r"(?<!\d)(\d{6})\s*-\s*(\d{7})(?!\d)")
_CRN_CONTEXT_RE = re.compile(r"(?:법인(?:등록)?번호|CRN|법인)\s*[:：#]?\s*$", re.IGNORECASE)
_BRN_RE = re.compile(r"(?<!\d)(\d{3})-(\d{2})-(\d{5})(?!\d)")
_CARD_RE = re.compile(
    r"(?<!\d)(?:"
    r"\d{4}([ -])\d{4}\1\d{4}\1\d{3,4}"
    r"|\d{4}([ -])\d{6}\2\d{5}"
    r"|\d{15,16}"
    r")(?!\d)"
)
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![A-Za-z0-9-]|\.[A-Za-z0-9-])")

_BANK_NAMES = (
    r"(?:KB)?국민(?:은행)?|신한(?:은행)?|우리(?:은행)?|하나(?:은행)?|NH농협(?:은행)?|농협(?:은행)?|"
    r"IBK기업(?:은행)?|기업(?:은행)?|KDB산업(?:은행)?|산업(?:은행)?|카카오뱅크|카뱅|토스뱅크|토스|"
    r"케이뱅크|새마을(?:금고)?|수협(?:은행)?|신협|우체국|SC제일(?:은행)?|씨티(?:은행)?|"
    r"대구(?:은행)?|iM뱅크|부산(?:은행)?|경남(?:은행)?|광주(?:은행)?|전북(?:은행)?|제주(?:은행)?"
)
_ACCOUNT_BANK_RE = re.compile(
    rf"(?:{_BANK_NAMES})\s*(?:계좌(?:번호)?\s*[:：]?\s*)?([0-9][0-9-]{{8,16}}[0-9])(?!\d)"
)
_ACCOUNT_LABEL_RE = re.compile(
    r"(?:계좌(?:번호)?|입금계좌|환불계좌|지급계좌)\s*[:：]?\s*(?:[가-힣A-Za-z]{2,10}\s+)?([0-9][0-9-]{8,16}[0-9])(?!\d)"
)

_PHONE_RE = re.compile(
    r"(?<!\d)("
    r"01[016789]-\d{3,4}-\d{4}"
    r"|01[016789]\d{7,8}"
    r"|02-\d{3,4}-\d{4}"
    r"|0(?:3[1-3]|4[1-4]|5[1-5]|6[1-4]|70|50\d)-\d{3,4}-\d{4}"
    r"|1[568]\d{2}-\d{4}"
    r")(?!\d)"
)

_PROVINCE = (
    r"(?:서울(?:특별시)?|부산(?:광역시)?|대구(?:광역시)?|인천(?:광역시)?|"
    r"광주(?:광역시)?|대전(?:광역시)?|울산(?:광역시)?|세종(?:특별자치시)?|"
    r"경기(?:도)?|강원(?:특별자치도|도)?|충청[남북]도|충[남북]|"
    r"전북특별자치도|전라[남북]도|전[남북]|경상[남북]도|경[남북]|제주(?:특별자치도|도)?)"
)
_ADDRESS_RE = re.compile(
    rf"{_PROVINCE}\s+[가-힣0-9]{{1,10}}(?:시|군|구)"
    r"(?:\s+[가-힣0-9]{1,10}(?:구|읍|면|동|가))*"
    r"\s+[가-힣0-9]+(?:대로|로|길|동|읍|면|리|가)"
    r"(?:\s*[0-9]+(?:길|번길|가))?"
    r"(?:\s+(?:산\s*)?[0-9]+(?:-[0-9]+)?(?:번지)?)?"
    r"(?:,\s*[가-힣A-Za-z0-9\s\-]{1,28}(?:층|호|동|빌딩|타워|아파트|오피스텔|센터))?"
    r"(?:\s+(?:지하\s*)?[0-9]{1,4}(?:층|호|동)(?:\s*[0-9]{1,5}호)?)?"
)

_TITLE_SUFFIX = (
    r"(?:대표이사|부사장|본부장|선생님|고객님|변호사|세무사|회계사|노무사|매니저|"
    r"팀장|실장|부장|차장|과장|대리|주임|사원|이사|상무|전무|사장|대표|원장|교수|박사|"
    r"책임|수석|위원|님|씨)"
)
_NAME_BODY = (
    rf"(?:(?:{'|'.join(DOUBLE_SURNAMES)})[가-힣]{{1,2}}"
    rf"|[{SINGLE_SURNAMES}][가-힣]{{1,2}})"
)
# Only treat a title suffix as bounding a name when followed by whitespace, punctuation, end-of-line, or Korean particles.
_NAME_WITH_TITLE_RE = re.compile(
    rf"(?<![가-힣])(?P<name>{_NAME_BODY})(?=\s*{_TITLE_SUFFIX}(?:님)?(?:$|[\s,.;:!?)\]'\"은는이가을를에의로과와도만부터까지께]))"
)
_NAME_WITH_LABEL_RE = re.compile(
    rf"(?:성명|이름|담당자|작성자|신청인|계약자|수신인|발신인|대표자|고객명|예금주)\s*[:：]\s*(?P<name>{_NAME_BODY})(?=$|[\s,.;:!?)\]'\"(\n])"
)

_RRN_WEIGHTS = (2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5)
_BRN_WEIGHTS = (1, 3, 7, 1, 3, 7, 1, 3, 5)
_CRN_WEIGHTS = (1, 2, 1, 2, 1, 2, 1, 2, 1, 2, 1, 2)


@dataclass(frozen=True)
class Detection:
    category: str
    start: int
    end: int
    value: str
    checksum_valid: bool | None = None


def _valid_yymmdd(yymmdd: str, century_digit: str) -> bool:
    if len(yymmdd) != 6 or not yymmdd.isdigit():
        return False
    if century_digit in "1256":
        year = 1900 + int(yymmdd[:2])
    elif century_digit in "3478":
        year = 2000 + int(yymmdd[:2])
    else:
        return False
    month = int(yymmdd[2:4])
    day = int(yymmdd[4:6])
    try:
        _dt.date(year, month, day)
        return True
    except ValueError:
        return False


def is_valid_rrn_checksum(digits13: str) -> bool:
    if len(digits13) != 13 or not digits13.isdigit():
        return False
    s = sum(int(d) * w for d, w in zip(digits13[:12], _RRN_WEIGHTS))
    digit7 = digits13[6]
    if digit7 in "1234":
        check = (11 - (s % 11)) % 10
    elif digit7 in "5678":
        check = (13 - (s % 11)) % 10
    else:
        return False
    return check == int(digits13[12])


def is_valid_brn_checksum(digits10: str) -> bool:
    if len(digits10) != 10 or not digits10.isdigit():
        return False
    total = sum(int(d) * w for d, w in zip(digits10[:9], _BRN_WEIGHTS))
    total += (int(digits10[8]) * 5) // 10
    check = (10 - (total % 10)) % 10
    return check == int(digits10[9])


def is_valid_crn_checksum(digits13: str) -> bool:
    if len(digits13) != 13 or not digits13.isdigit():
        return False
    total = sum(int(d) * w for d, w in zip(digits13[:12], _CRN_WEIGHTS))
    check = (10 - (total % 10)) % 10
    return check == int(digits13[12])


def is_valid_luhn(digits: str) -> bool:
    if not digits.isdigit() or len(digits) < 13 or len(digits) > 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _is_plausible_name(candidate: str, *, allow_two_char: bool = False) -> bool:
    if candidate in NAME_STOPWORDS:
        return False
    if len(candidate) < 2 or len(candidate) > 4:
        return False
    if len(candidate) == 2 and not allow_two_char:
        # 2-char strings with title suffixes are frequently nouns (e.g., "우리 대표", "해당 팀장").
        # Accept them only when explicitly labeled (성명: ...) or not in common two-char modifiers.
        if candidate in {"우리", "해당", "신규", "기존", "이전", "다음", "담당", "개발", "기획", "영업", "인사", "재무", "법무", "보안", "총무", "마케", "본사", "지사", "고객", "팀원", "부서", "사내", "외부", "모든", "어떤", "다른"}:
            return False
    return True


def _resolve_overlaps(candidates: Sequence[Detection]) -> list[Detection]:
    """Select a non-overlapping deterministic set of detections.

    Enclosing longer spans win over strictly nested shorter matches (so a custom glossary
    substring like "010" never leaves "-1234-5678" exposed); otherwise priority breaks ties.
    """
    ordered = sorted(
        candidates,
        key=lambda d: (
            -(d.end - d.start),
            -CATEGORY_PRIORITY.get(d.category, 0),
            d.start,
        ),
    )
    accepted: list[Detection] = []
    for cand in ordered:
        if any(not (cand.end <= a.start or cand.start >= a.end) for a in accepted):
            continue
        accepted.append(cand)
    accepted.sort(key=lambda d: (d.start, d.end))
    return accepted


def detect_entities(
    text: str,
    *,
    glossary: Iterable[str] = (),
    allowlist: Iterable[str] = (),
    detect_names: bool = True,
) -> list[Detection]:
    """Return non-overlapping entity detections ordered by start offset."""
    if not text:
        return []
    allow_set = {a.strip() for a in allowlist if a and a.strip()}
    allow_lower = {a.lower() for a in allow_set}
    candidates: list[Detection] = []

    # 1. Custom glossary (longest terms first)
    cleaned_glossary = sorted(
        {g.strip() for g in glossary if g and g.strip()},
        key=lambda s: (-len(s), s),
    )
    for term in cleaned_glossary:
        if term in allow_set or term.lower() in allow_lower:
            continue
        for m in re.finditer(re.escape(term), text):
            candidates.append(Detection("CUSTOM", m.start(), m.end(), m.group(0), None))

    # 2. Hyphenated RRN / FRN (post-2020 random serials allowed when YYMMDD is a valid calendar date)
    rrn_spans: set[tuple[int, int]] = set()
    for m in _RRN_HYPHEN_RE.finditer(text):
        prefix, suffix = m.group(1), m.group(2)
        digits = prefix + suffix
        before = text[max(0, m.start() - 24):m.start()]
        if _CRN_CONTEXT_RE.search(before):
            continue
        if _valid_yymmdd(prefix, suffix[0]):
            cat = "RRN" if suffix[0] in "1234" else "FRN"
            candidates.append(Detection(cat, m.start(), m.end(), m.group(0), is_valid_rrn_checksum(digits)))
            rrn_spans.add((m.start(), m.end()))

    # 3. Unhyphenated 13-digit RRN / FRN (valid date + checksum, OR valid date under explicit RRN/FRN context)
    for m in _RRN_COMPACT_RE.finditer(text):
        prefix, suffix = m.group(1), m.group(2)
        digits = prefix + suffix
        before = text[max(0, m.start() - 24):m.start()]
        valid_chk = is_valid_rrn_checksum(digits)
        if _valid_yymmdd(prefix, suffix[0]) and (valid_chk or _RRN_CONTEXT_RE.search(before)):
            cat = "RRN" if suffix[0] in "1234" else "FRN"
            candidates.append(Detection(cat, m.start(), m.end(), m.group(0), valid_chk))

    # 4. Korean Corporate Registration Number (CRN)
    for m in _CRN_RE.finditer(text):
        if (m.start(), m.end()) in rrn_spans:
            continue
        digits = m.group(1) + m.group(2)
        before = text[max(0, m.start() - 24):m.start()]
        has_ctx = bool(_CRN_CONTEXT_RE.search(before))
        valid_chk = is_valid_crn_checksum(digits)
        if has_ctx or valid_chk:
            candidates.append(Detection("CRN", m.start(), m.end(), m.group(0), valid_chk))

    # 5. Korean Business Registration Number (BRN) — strict NTS checksum
    for m in _BRN_RE.finditer(text):
        digits = m.group(1) + m.group(2) + m.group(3)
        if is_valid_brn_checksum(digits):
            candidates.append(Detection("BRN", m.start(), m.end(), m.group(0), True))

    # 6. Payment Card Numbers (Luhn verified; supports 4-4-4-3/4, 4-6-5, and compact 15-16 digits)
    for m in _CARD_RE.finditer(text):
        digits = re.sub(r"\D+", "", m.group(0))
        if is_valid_luhn(digits):
            candidates.append(Detection("CARD", m.start(), m.end(), m.group(0), True))

    # 7. Email addresses
    for m in _EMAIL_RE.finditer(text):
        candidates.append(Detection("EMAIL", m.group(1) and m.start(1), m.end(1), m.group(1), None))

    # 8. Korean Bank Accounts (bank name or label context)
    for rx in (_ACCOUNT_BANK_RE, _ACCOUNT_LABEL_RE):
        for m in rx.finditer(text):
            val = m.group(1)
            digit_count = sum(1 for ch in val if ch.isdigit())
            if 10 <= digit_count <= 16:
                candidates.append(Detection("ACCOUNT", m.start(1), m.end(1), val, None))

    # 9. Korean Phone Numbers
    for m in _PHONE_RE.finditer(text):
        candidates.append(Detection("PHONE", m.start(1), m.end(1), m.group(1), None))

    # 10. Korean Road / Lot Addresses
    for m in _ADDRESS_RE.finditer(text):
        addr = m.group(0).rstrip(" .,;:")
        if len(addr) >= 10:
            candidates.append(Detection("ADDRESS", m.start(), m.start() + len(addr), addr, None))

    # 11. Korean Names (context-gated with honorific/title or label)
    if detect_names:
        for m in _NAME_WITH_LABEL_RE.finditer(text):
            name = m.group("name")
            if _is_plausible_name(name, allow_two_char=True):
                candidates.append(Detection("NAME", m.start("name"), m.end("name"), name, None))
        for m in _NAME_WITH_TITLE_RE.finditer(text):
            name = m.group("name")
            if _is_plausible_name(name, allow_two_char=False):
                candidates.append(Detection("NAME", m.start("name"), m.end("name"), name, None))

    # Filter allowlist
    filtered = [
        d for d in candidates
        if d.value.strip() not in allow_set and d.value.strip().lower() not in allow_lower
    ]
    return _resolve_overlaps(filtered)
