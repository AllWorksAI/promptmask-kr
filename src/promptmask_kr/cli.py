"""Command-line interface for PromptMask KR (zero external dependencies, zero network)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path

from . import __version__
from .detectors import detect_entities
from .license import LicenseError, load_license_file
from .masker import mask_text, restore_text
from .vault import batch_mask, batch_restore, generate_audit_report


def _load_terms(path: str | None) -> tuple[str, ...]:
    if not path:
        return ()
    p = Path(path)
    text = p.read_text(encoding="utf-8-sig")
    if p.suffix.lower() == ".json":
        raw = json.loads(text)
        if isinstance(raw, list):
            return tuple(str(x).strip() for x in raw if str(x).strip())
        if isinstance(raw, dict):
            terms = raw.get("terms") or raw.get("glossary") or []
            return tuple(str(x).strip() for x in terms if str(x).strip())
    return tuple(line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#"))


def _read_text_input(text_arg: str | None, input_path: str | None) -> str:
    if text_arg is not None:
        return text_arg
    if input_path:
        return Path(input_path).read_text(encoding="utf-8-sig")
    return sys.stdin.read()


def _write_text_output(content: str, output_path: str | None) -> None:
    if output_path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(content, encoding="utf-8")
    else:
        sys.stdout.write(content)
        if content and not content.endswith("\n"):
            sys.stdout.write("\n")


def _write_secure_json(path: str, data: dict[str, object]) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.chmod(out, 0o600)


def _cmd_mask(args: argparse.Namespace) -> int:
    text = _read_text_input(args.text, args.input)
    glossary = _load_terms(args.glossary)
    allowlist = _load_terms(args.allowlist)
    res = mask_text(
        text,
        token_lang=args.token_lang,
        glossary=glossary,
        allowlist=allowlist,
        detect_names=not args.no_names,
    )
    if args.map_out:
        _write_secure_json(args.map_out, {"schema": "promptmask-kr-map/v1", "token_lang": args.token_lang, "mapping": res.mapping, "counts": res.counts})
    if args.json:
        _write_text_output(json.dumps(res.to_dict(), ensure_ascii=False, indent=2), args.output)
    else:
        _write_text_output(res.masked_text, args.output)
    return 0


def _cmd_restore(args: argparse.Namespace) -> int:
    text = _read_text_input(args.text, args.input)
    raw = json.loads(Path(args.map).read_text(encoding="utf-8-sig"))
    mapping = raw["mapping"] if isinstance(raw, dict) and isinstance(raw.get("mapping"), dict) else raw
    if not isinstance(mapping, dict):
        print("error: mapping file must be a JSON object", file=sys.stderr)
        return 2
    res = restore_text(text, mapping)
    if args.json:
        _write_text_output(json.dumps(res.to_dict(), ensure_ascii=False, indent=2), args.output)
    else:
        _write_text_output(res.restored_text, args.output)
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    text = _read_text_input(args.text, args.input)
    glossary = _load_terms(args.glossary)
    allowlist = _load_terms(args.allowlist)
    dets = detect_entities(text, glossary=glossary, allowlist=allowlist, detect_names=not args.no_names)
    counts = dict(Counter(d.category for d in dets))
    payload = {
        "total_detected": len(dets),
        "counts": counts,
        "zero_pii_output": True,
    }
    if args.json:
        _write_text_output(json.dumps(payload, ensure_ascii=False, indent=2), None)
    else:
        lines = [f"Detected {len(dets)} sensitive entities (raw values omitted):"]
        for cat, cnt in sorted(counts.items()):
            lines.append(f"  {cat}: {cnt}")
        _write_text_output("\n".join(lines), None)
    return 0


def _cmd_batch_mask(args: argparse.Namespace) -> int:
    try:
        lic = load_license_file(args.license)
        res = batch_mask(
            license_obj=lic,
            input_dir=Path(args.input_dir) if args.input_dir else None,
            files=[Path(p) for p in (args.files or ())],
            output_dir=Path(args.output_dir),
            vault_path=Path(args.vault),
            token_lang=args.token_lang,
            glossary=_load_terms(args.glossary),
            allowlist=_load_terms(args.allowlist),
            detect_names=not args.no_names,
            passphrase=args.passphrase,
        )
    except LicenseError as exc:
        print(json.dumps({"valid": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 3
    _write_text_output(json.dumps(res, ensure_ascii=False, indent=2), None)
    return 0


def _cmd_batch_restore(args: argparse.Namespace) -> int:
    try:
        lic = load_license_file(args.license)
        res = batch_restore(
            license_obj=lic,
            input_dir=Path(args.input_dir) if args.input_dir else None,
            files=[Path(p) for p in (args.files or ())],
            output_dir=Path(args.output_dir),
            vault_path=Path(args.vault),
            passphrase=args.passphrase,
        )
    except LicenseError as exc:
        print(json.dumps({"valid": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 3
    _write_text_output(json.dumps(res, ensure_ascii=False, indent=2), None)
    return 0


def _cmd_audit_report(args: argparse.Namespace) -> int:
    try:
        lic = load_license_file(args.license)
        report = generate_audit_report(
            license_obj=lic,
            vault_path=Path(args.vault),
            passphrase=args.passphrase,
            fmt=args.format,
        )
    except LicenseError as exc:
        print(json.dumps({"valid": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 3
    _write_text_output(report, args.output)
    return 0


def _cmd_license(args: argparse.Namespace) -> int:
    try:
        lic = load_license_file(args.license)
    except LicenseError as exc:
        payload = {"valid": False, "error": str(exc)}
        _write_text_output(json.dumps(payload, ensure_ascii=False, indent=2), None)
        return 3
    payload = lic.to_status_dict()
    if args.json:
        _write_text_output(json.dumps(payload, ensure_ascii=False, indent=2), None)
    else:
        _write_text_output(f"valid={payload['valid']} plan={payload['plan']} expires={payload['expires']} customer={payload['customer']}", None)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="promptmask-kr",
        description="Zero-network reversible Korean & global PII pseudonymizer and restorer.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_mask = sub.add_parser("mask", help="Mask PII into reversible co-reference tokens (free MIT).")
    p_mask.add_argument("--text", help="Inline text to mask (defaults to --input or stdin).")
    p_mask.add_argument("--input", help="Input UTF-8 text file.")
    p_mask.add_argument("--output", help="Output path (defaults to stdout).")
    p_mask.add_argument("--map-out", help="Write local reversible mapping JSON (chmod 600).")
    p_mask.add_argument("--token-lang", choices=("ko", "en"), default="ko")
    p_mask.add_argument("--glossary", help="Optional custom terms file (txt or json).")
    p_mask.add_argument("--allowlist", help="Optional allowlist file (txt or json).")
    p_mask.add_argument("--no-names", action="store_true", help="Disable Korean name-with-title heuristic.")
    p_mask.add_argument("--json", action="store_true", help="Print JSON including counts and mapping.")
    p_mask.set_defaults(func=_cmd_mask)

    p_restore = sub.add_parser("restore", help="Restore reversible tokens in AI responses back to original values (free MIT).")
    p_restore.add_argument("--text", help="Inline AI response text (defaults to --input or stdin).")
    p_restore.add_argument("--input", help="Input UTF-8 text file.")
    p_restore.add_argument("--map", required=True, help="Mapping JSON generated by mask --map-out.")
    p_restore.add_argument("--output", help="Output path (defaults to stdout).")
    p_restore.add_argument("--json", action="store_true", help="Print JSON including restoration count.")
    p_restore.set_defaults(func=_cmd_restore)

    p_inspect = sub.add_parser("inspect", help="Dry-run PII count summary without outputting raw PII (free MIT).")
    p_inspect.add_argument("--text", help="Inline text to scan.")
    p_inspect.add_argument("--input", help="Input UTF-8 text file.")
    p_inspect.add_argument("--glossary", help="Optional custom terms file (txt or json).")
    p_inspect.add_argument("--allowlist", help="Optional allowlist file (txt or json).")
    p_inspect.add_argument("--no-names", action="store_true")
    p_inspect.add_argument("--json", action="store_true")
    p_inspect.set_defaults(func=_cmd_inspect)

    p_bmask = sub.add_parser("batch-mask", help="Batch-mask TXT/MD/CSV/JSONL/DOCX/XLSX into a reversible vault (Pro license).")
    p_bmask.add_argument("--license", help="Path to offline Ed25519 Pro license file.")
    p_bmask.add_argument("--input-dir", help="Directory containing source documents.")
    p_bmask.add_argument("--files", nargs="*", help="Explicit list of source files.")
    p_bmask.add_argument("--output-dir", required=True, help="Destination directory for masked files.")
    p_bmask.add_argument("--vault", required=True, help="Path to output reversible vault JSON.")
    p_bmask.add_argument("--passphrase", help="Optional passphrase to seal the vault with PBKDF2-HMAC-SHA256.")
    p_bmask.add_argument("--token-lang", choices=("ko", "en"), default="ko")
    p_bmask.add_argument("--glossary", help="Optional custom terms file.")
    p_bmask.add_argument("--allowlist", help="Optional allowlist file.")
    p_bmask.add_argument("--no-names", action="store_true")
    p_bmask.set_defaults(func=_cmd_batch_mask)

    p_brestore = sub.add_parser("batch-restore", help="Batch-restore masked TXT/MD/CSV/JSONL/DOCX/XLSX files (Pro license).")
    p_brestore.add_argument("--license", help="Path to offline Ed25519 Pro license file.")
    p_brestore.add_argument("--input-dir", help="Directory containing masked documents.")
    p_brestore.add_argument("--files", nargs="*", help="Explicit list of masked files.")
    p_brestore.add_argument("--output-dir", required=True, help="Destination directory for restored files.")
    p_brestore.add_argument("--vault", required=True, help="Path to vault JSON generated by batch-mask.")
    p_brestore.add_argument("--passphrase", help="Passphrase if the vault is sealed.")
    p_brestore.set_defaults(func=_cmd_batch_restore)

    p_audit = sub.add_parser("audit-report", help="Generate zero-PII PIPA pseudonymization audit summary (Team license).")
    p_audit.add_argument("--license", help="Path to offline Ed25519 Team license file.")
    p_audit.add_argument("--vault", required=True, help="Path to vault JSON.")
    p_audit.add_argument("--passphrase", help="Passphrase if the vault is sealed.")
    p_audit.add_argument("--format", choices=("json", "markdown"), default="json")
    p_audit.add_argument("--output", help="Optional output file path.")
    p_audit.set_defaults(func=_cmd_audit_report)

    p_lic = sub.add_parser("license", help="Verify an offline Ed25519 Pro license token.")
    p_lic.add_argument("--license", help="Path to license file.")
    p_lic.add_argument("--json", action="store_true", help="Output JSON status.")
    p_lic.set_defaults(func=_cmd_license)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
