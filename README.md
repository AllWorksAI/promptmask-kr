# PromptMask KR

**Zero-network reversible Korean & global PII pseudonymizer and restorer for ChatGPT and Claude prompts.**

ChatGPT·Claude에 계약서·상담록·인사/정산 문서를 입력하기 전, 주민등록번호·외국인등록번호·사업자등록번호·법인등록번호·카드번호·이메일·계좌번호·전화번호·주소·성명(+직함)을 **외부 서버 전송 0바이트**로 가역 토큰(`[인명_1]`, `[사업자번호_1]`)으로 치환하고, AI 응답을 받은 뒤 **원본 문서로 즉시 복원**합니다.

- **무설치 브라우저 체험 (0-byte network)**: https://allworksai.com/products/promptmask-kr/
- **실무 운영 가이드 (PIPA §24-2 / §28-2)**: https://allworksai.com/products/promptmask-kr/guide
- **MIT Core (평생 무료)**: 브라우저 도구 + Python 단일 텍스트/파일 CLI (`mask`, `restore`, `inspect`)
- **Pro Solo (연 $39, 1인)**: [Polar 즉시 결제](https://allworksai.com/products/promptmask-kr/) 후 Ed25519 서명 오프라인 라이선스가 자동 발급됩니다. 14일 환불을 보장합니다.
- **오프라인 일괄 처리**: Pro Solo는 XLSX·CSV·DOCX·JSONL 일괄 가역 볼트(`batch-mask`, `batch-restore`)와 PBKDF2-HMAC-SHA256 볼트 봉인을 지원합니다.
- **Team (연 $129, 최대 10인, 현재 미판매)**: 공유 용어집과 개인정보가 포함되지 않는 PIPA 감사 요약 보고서(`audit-report`)를 제공할 예정입니다. [Team 도입 문의](mailto:content@allworksai.com)
- **외부 런타임 의존성 0개**: Python 3.10+ 표준 라이브러리만 사용, 텔레메트리 없음

## What It Detects (Checksum-Verified)

| Category | Korean Token | English Token (`--token-lang en`) | Verification Method |
| --- | --- | --- | --- |
| 주민등록번호 (RRN) | `[주민번호_1]` | `[KR_RRN_1]` | Hyphenated valid calendar date (supports pre-2020 checksum & post-2020 random serials); unhyphenated requires valid date + modulo-11 checksum |
| 외국인등록번호 (FRN) | `[외국인번호_1]` | `[KR_FRN_1]` | Same as RRN for century digits `5–8` |
| 법인등록번호 (CRN) | `[법인번호_1]` | `[KR_CRN_1]` | Modulo-10 checksum or `법인번호` label context |
| 사업자등록번호 (BRN) | `[사업자번호_1]` | `[KR_BRN_1]` | Official Korean NTS 10-digit checksum |
| 카드번호 | `[카드번호_1]` | `[CARD_1]` | Luhn checksum |
| 이메일 | `[이메일_1]` | `[EMAIL_1]` | RFC-like email pattern (case-insensitive co-reference) |
| 계좌번호 | `[계좌번호_1]` | `[ACCOUNT_1]` | Korean bank name or `계좌번호` label context (10–16 digits) |
| 전화번호 | `[전화번호_1]` | `[PHONE_1]` | Mobile `010`, `02`, regional `031–064`, `070`, `050x`, `15xx/16xx/18xx` |
| 주소 | `[주소_1]` | `[ADDRESS_1]` | Province/metro + city/district + road/lot address + optional building/unit |
| 성명 | `[인명_1]` | `[PERSON_1]` | Korean surname + honorific/title (`김민준 팀장님` -> `[인명_1] 팀장님`) or label (`성명: 박서연` -> `성명: [인명_2]`) + co-reference reuse |
| 사내용어 | `[사내용어_1]` | `[CUSTOM_1]` | Custom glossary terms (`--glossary`) |

## Install (MIT CLI, Zero Dependencies)

```bash
pip install https://github.com/AllWorksAI/promptmask-kr/releases/download/v0.1.0/promptmask_kr-0.1.0-py3-none-any.whl
```

## Quick Start

### 1. Mask a prompt locally (`mask`)

```bash
promptmask-kr mask --text "담당자: 김민준 팀장님 (010-1234-5678, 220-81-62517)" --map-out map.json
```

Output:

```text
담당자: [인명_1] 팀장님 ([전화번호_1], [사업자번호_1])
```

Same entity values always map to the same token index so ChatGPT/Claude preserves multi-party context.

### 2. Restore the AI response (`restore`)

Even if an LLM reformats `[인명_1]` as `[인명 1]` or `【인명_1】`, `restore` recovers the original value cleanly:

```bash
promptmask-kr restore --text "[인명 1] 팀장님께 회신합니다 ([사업자번호_1])." --map map.json
```

### 3. Dry-run PII count without displaying raw values (`inspect`)

```bash
promptmask-kr inspect --input examples/sample-walkthrough.md --json
```

### 4. Pro Batch Vault Commands (Offline Ed25519 License Required)

> **Pro Solo ($39/yr, 1 seat)** is available now via [Polar instant checkout](https://allworksai.com/products/promptmask-kr/). You'll automatically receive an Ed25519-signed offline license after checkout. Purchases come with a 14-day refund guarantee.
>
> **Team ($129/yr, up to 10 seats)** is not on sale yet. The shared glossary and PIPA audit summary with no raw PII (`audit-report`) are Team features. [Ask about Team](mailto:content@allworksai.com).
>
> The zero-network browser tool and single-text Python CLI (`mask`, `restore`, `inspect`) remain free forever under MIT. Neither requires a Pro license.

```bash
promptmask-kr license --json
promptmask-kr batch-mask --license pro.license --input-dir docs_in --output-dir docs_masked --vault vault.json --passphrase "change-me"
promptmask-kr batch-restore --license pro.license --input-dir docs_ai_out --output-dir docs_restored --vault vault.json --passphrase "change-me"
promptmask-kr audit-report --license team.license --vault vault.json --passphrase "change-me" --format markdown
```

`batch-mask` and `batch-restore` support `.txt`, `.md`, `.csv`, `.jsonl`, `.docx` (`word/document.xml`, headers/footers/footnotes/comments), and `.xlsx` (`xl/sharedStrings.xml`, inline strings) while preserving Office archive structure and spreadsheet formulas. `audit-report` omits all raw PII values and logs category counts plus input/output SHA-256 hashes.

## Honest Scope & Privacy Limits

- **No network, no telemetry**: Neither the browser tool nor the Python CLI sends document text or usage telemetry anywhere.
- **Not a legal compliance guarantee**: Rule-based/checksum detection reduces accidental leakage dramatically, but always review masked output before pasting highly sensitive or regulated records into external AI tools. Unusual foreign names or unlabelled Korean names without context cannot be guaranteed to be caught automatically — add them via the custom glossary (`--glossary` or the browser input box).
- **Local mapping security**: Keep `map.json` / `vault.json` on your local device (`chmod 600` is applied automatically by the CLI). Do not upload the mapping file to external AI services.
- **MIT open-core honesty**: Because the source is MIT-licensed, offline Ed25519 license verification proves a license token was issued by AllWorksAI; it is not DRM.

## Feedback, Pro Questions & Team Inquiries

- Use [GitHub Issue Forms](https://github.com/AllWorksAI/promptmask-kr/issues/new/choose) for bug reports, Pro questions, feature requests, or Team evaluation inquiries. Use synthetic examples only.
- For private inquiries, email [content@allworksai.com](mailto:content@allworksai.com).
