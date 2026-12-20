"""Co-reference reversible pseudonymization session and resilient AI response restoration."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable, Mapping

from .detectors import detect_entities

TOKEN_LABELS: dict[str, dict[str, str]] = {
    "ko": {
        "RRN": "주민번호",
        "FRN": "외국인번호",
        "CRN": "법인번호",
        "BRN": "사업자번호",
        "CARD": "카드번호",
        "EMAIL": "이메일",
        "ACCOUNT": "계좌번호",
        "PHONE": "전화번호",
        "ADDRESS": "주소",
        "NAME": "인명",
        "CUSTOM": "사내용어",
    },
    "en": {
        "RRN": "KR_RRN",
        "FRN": "KR_FRN",
        "CRN": "KR_CRN",
        "BRN": "KR_BRN",
        "CARD": "CARD",
        "EMAIL": "EMAIL",
        "ACCOUNT": "ACCOUNT",
        "PHONE": "PHONE",
        "ADDRESS": "ADDRESS",
        "NAME": "PERSON",
        "CUSTOM": "CUSTOM",
    },
}

_LABEL_TO_CATEGORY: dict[str, str] = {}
for _lang_map in TOKEN_LABELS.values():
    for _cat, _lbl in _lang_map.items():
        _LABEL_TO_CATEGORY[_lbl] = _cat

_ALL_LABELS_PATTERN = "|".join(sorted((re.escape(lbl) for lbl in _LABEL_TO_CATEGORY), key=len, reverse=True))
_VARIANT_TOKEN_RE = re.compile(rf"[\[【]\s*({_ALL_LABELS_PATTERN})[\s_]+(\d+)\s*[\]】]")


def _normalize_key(category: str, value: str) -> str:
    stripped = value.strip()
    if category in {"RRN", "FRN", "CRN", "BRN", "CARD", "PHONE", "ACCOUNT"}:
        digits = re.sub(r"\D+", "", stripped)
        if digits:
            return f"{category}:{digits}"
    if category == "EMAIL":
        return f"{category}:{stripped.lower()}"
    normalized = re.sub(r"\s+", " ", stripped)
    return f"{category}:{normalized}"


@dataclass
class MaskResult:
    masked_text: str
    mapping: dict[str, str]
    counts: dict[str, int]
    total_replacements: int

    def to_dict(self) -> dict[str, object]:
        return {
            "masked_text": self.masked_text,
            "mapping": dict(self.mapping),
            "counts": dict(self.counts),
            "total_replacements": self.total_replacements,
        }


@dataclass
class RestoreResult:
    restored_text: str
    restored_count: int
    unresolved_tokens: list[str]

    def to_dict(self) -> dict[str, object]:
        return {
            "restored_text": self.restored_text,
            "restored_count": self.restored_count,
            "unresolved_tokens": list(self.unresolved_tokens),
        }


@dataclass
class MaskSession:
    """Stateful session preserving consistent tokens across multiple texts and files."""

    token_lang: str = "ko"
    glossary: tuple[str, ...] = ()
    allowlist: tuple[str, ...] = ()
    detect_names: bool = True
    mapping: dict[str, str] = field(default_factory=dict)
    _norm_to_token: dict[str, str] = field(default_factory=dict, repr=False)
    _counters: Counter[str] = field(default_factory=Counter, repr=False)
    _total_counts: Counter[str] = field(default_factory=Counter, repr=False)

    def __post_init__(self) -> None:
        if self.token_lang not in TOKEN_LABELS:
            raise ValueError(f"token_lang must be one of {tuple(TOKEN_LABELS)}")
        for tok, val in self.mapping.items():
            m = _VARIANT_TOKEN_RE.fullmatch(tok)
            if m:
                cat = _LABEL_TO_CATEGORY[m.group(1)]
                idx = int(m.group(2))
                if idx > self._counters[cat]:
                    self._counters[cat] = idx
                self._norm_to_token[_normalize_key(cat, val)] = tok

    def _token_for(self, category: str, value: str) -> str:
        norm = _normalize_key(category, value)
        existing = self._norm_to_token.get(norm)
        if existing:
            return existing
        self._counters[category] += 1
        label = TOKEN_LABELS[self.token_lang][category]
        token = f"[{label}_{self._counters[category]}]"
        self._norm_to_token[norm] = token
        self.mapping[token] = value
        return token

    def mask(self, text: str) -> MaskResult:
        detections = detect_entities(
            text,
            glossary=self.glossary,
            allowlist=self.allowlist,
            detect_names=self.detect_names,
        )
        if not detections:
            return MaskResult(text, dict(self.mapping), {}, 0)

        pieces: list[str] = []
        cursor = 0
        counts: Counter[str] = Counter()
        for det in detections:
            pieces.append(text[cursor:det.start])
            token = self._token_for(det.category, det.value)
            pieces.append(token)
            counts[det.category] += 1
            self._total_counts[det.category] += 1
            cursor = det.end
        pieces.append(text[cursor:])
        masked = "".join(pieces)

        # Ensure known entity values appearing verbatim later without a title (e.g., bare "김민준")
        # also reuse the same token when safe (Korean names >= 2 chars).
        if self.detect_names:
            known_names = [
                (val, tok)
                for tok, val in self.mapping.items()
                if _VARIANT_TOKEN_RE.fullmatch(tok)
                and _LABEL_TO_CATEGORY[_VARIANT_TOKEN_RE.fullmatch(tok).group(1)] == "NAME"  # type: ignore[union-attr]
                and len(val) >= 3
            ]
            known_names.sort(key=lambda pair: -len(pair[0]))
            for val, tok in known_names:
                pattern = re.compile(
                    rf"(?<![가-힣]){re.escape(val)}(?=$|[^가-힣]|(?:께서|에게|부터|까지|이랑|은|는|이|가|을|를|의|에|로|과|와|도|만|께|랑)(?=$|[^가-힣]))"
                )
                # Replace only outside existing tokens.
                new_text, n = pattern.subn(tok, masked)
                if n:
                    masked = new_text
                    counts["NAME"] += n
                    self._total_counts["NAME"] += n

        return MaskResult(masked, dict(self.mapping), dict(counts), sum(counts.values()))

    @property
    def cumulative_counts(self) -> dict[str, int]:
        return dict(self._total_counts)

    def to_mapping_payload(self) -> dict[str, object]:
        return {
            "schema": "promptmask-kr-map/v1",
            "token_lang": self.token_lang,
            "mapping": dict(self.mapping),
            "counts": dict(self._total_counts),
        }


def mask_text(
    text: str,
    *,
    token_lang: str = "ko",
    glossary: Iterable[str] = (),
    allowlist: Iterable[str] = (),
    detect_names: bool = True,
) -> MaskResult:
    session = MaskSession(
        token_lang=token_lang,
        glossary=tuple(glossary),
        allowlist=tuple(allowlist),
        detect_names=detect_names,
    )
    return session.mask(text)


def restore_text(text: str, mapping: Mapping[str, str]) -> RestoreResult:
    """Restore exact and LLM-reformatted tokens (e.g. [인명 1], 【인명_1】) back to original text."""
    if not text:
        return RestoreResult("", 0, [])

    # Build canonical lookup by (category, index) so minor bracket/space edits by LLMs still restore cleanly.
    canonical: dict[tuple[str, int], str] = {}
    for tok, original in mapping.items():
        m = _VARIANT_TOKEN_RE.fullmatch(tok.strip())
        if m:
            canonical[(_LABEL_TO_CATEGORY[m.group(1)], int(m.group(2)))] = str(original)

    restored_count = 0
    unresolved: list[str] = []

    def _replace(match: re.Match[str]) -> str:
        nonlocal restored_count
        raw = match.group(0)
        if raw in mapping:
            restored_count += 1
            return str(mapping[raw])
        key = (_LABEL_TO_CATEGORY[match.group(1)], int(match.group(2)))
        if key in canonical:
            restored_count += 1
            return canonical[key]
        if raw not in unresolved:
            unresolved.append(raw)
        return raw

    out = _VARIANT_TOKEN_RE.sub(_replace, text)
    return RestoreResult(out, restored_count, unresolved)
