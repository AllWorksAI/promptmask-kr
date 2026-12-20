"""Pro batch document reversible vault (.txt/.md/.csv/.jsonl/.docx/.xlsx) & zero-PII audit summary."""

from __future__ import annotations

import base64
import csv
import datetime as _dt
import hashlib
import hmac
import io
import json
import os
import secrets
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Mapping

from .license import License, LicenseError
from .masker import MaskSession, restore_text

SUPPORTED_SUFFIXES = frozenset({".txt", ".md", ".csv", ".jsonl", ".docx", ".xlsx"})
_PBKDF2_ITERS = 200_000


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    blocks: list[bytes] = []
    counter = 0
    produced = 0
    while produced < length:
        digest = hashlib.sha256(key + nonce + counter.to_bytes(8, "big")).digest()
        blocks.append(digest)
        produced += len(digest)
        counter += 1
    return b"".join(blocks)[:length]


def seal_vault(payload: dict[str, Any], passphrase: str | None = None) -> dict[str, Any]:
    """Optionally authenticate-encrypt vault mapping using stdlib PBKDF2-HMAC-SHA256."""
    if not passphrase:
        return payload
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, _PBKDF2_ITERS, dklen=64)
    enc_key, mac_key = derived[:32], derived[32:]
    plaintext = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    stream = _keystream(enc_key, nonce, len(plaintext))
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
    return {
        "schema": "promptmask-kr-vault-sealed/v1",
        "kdf": "pbkdf2-hmac-sha256",
        "iterations": _PBKDF2_ITERS,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "mac": base64.b64encode(tag).decode("ascii"),
    }


def open_vault(raw: dict[str, Any], passphrase: str | None = None) -> dict[str, Any]:
    if raw.get("schema") != "promptmask-kr-vault-sealed/v1":
        return raw
    if not passphrase:
        raise ValueError("vault file is passphrase-sealed; pass --passphrase to unlock")
    salt = base64.b64decode(raw["salt"])
    nonce = base64.b64decode(raw["nonce"])
    ciphertext = base64.b64decode(raw["ciphertext"])
    expected_mac = base64.b64decode(raw["mac"])
    iterations = int(raw.get("iterations", _PBKDF2_ITERS))
    derived = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations, dklen=64)
    enc_key, mac_key = derived[:32], derived[32:]
    actual_mac = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(actual_mac, expected_mac):
        raise ValueError("vault passphrase is incorrect or vault data was tampered")
    stream = _keystream(enc_key, nonce, len(ciphertext))
    plaintext = bytes(a ^ b for a, b in zip(ciphertext, stream))
    return json.loads(plaintext.decode("utf-8"))


def save_vault_file(path: Path, payload: dict[str, Any], passphrase: str | None = None) -> None:
    data = seal_vault(payload, passphrase=passphrase)
    path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(serialized)
    os.chmod(path, 0o600)


def load_vault_file(path: Path, passphrase: str | None = None) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    if not isinstance(raw, dict):
        raise ValueError("vault file must contain a JSON object")
    return open_vault(raw, passphrase=passphrase)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _collect_target_text_nodes(container: ET.Element, target_tags: set[str]) -> list[ET.Element]:
    return [el for el in container.iter() if _local_name(el.tag) in target_tags and el.text]


def _transform_xml_text_elements(
    xml_bytes: bytes,
    *,
    container_tags: set[str],
    target_tags: set[str],
    transform_fn: Any,
) -> tuple[bytes, int]:
    """Rewrite text across formatted runs inside paragraph/shared-string containers.

    Returns the exact original bytes when no replacements occur (preserving mc:Ignorable
    and every unused namespace declaration verbatim).
    """
    for _event, elem in ET.iterparse(io.BytesIO(xml_bytes), events=("start-ns",)):
        prefix, uri = elem
        try:
            ET.register_namespace(prefix, uri)
        except ValueError:
            pass
    root = ET.fromstring(xml_bytes)
    changes = 0
    visited_nodes: set[int] = set()

    containers = [el for el in root.iter() if _local_name(el.tag) in container_tags]
    for container in containers:
        nodes = [n for n in _collect_target_text_nodes(container, target_tags) if id(n) not in visited_nodes]
        if not nodes:
            continue
        for n in nodes:
            visited_nodes.add(id(n))
        combined = "".join(n.text or "" for n in nodes)
        if not combined:
            continue
        new_text, n_changes = transform_fn(combined)
        if n_changes and new_text != combined:
            nodes[0].text = new_text
            for extra in nodes[1:]:
                extra.text = ""
            changes += n_changes

    # Fallback for any target text node not enclosed in a container tag.
    for elem in root.iter():
        if _local_name(elem.tag) in target_tags and elem.text and id(elem) not in visited_nodes:
            new_text, n_changes = transform_fn(elem.text)
            if n_changes and new_text != elem.text:
                elem.text = new_text
                changes += n_changes

    if changes == 0:
        return xml_bytes, 0
    out = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    return out, changes


def _process_zip_office(
    src_path: Path,
    dst_path: Path,
    *,
    xml_matcher: Any,
    container_tags: set[str],
    target_tags: set[str],
    transform_fn: Any,
) -> tuple[int, dict[str, int]]:
    if src_path.resolve() == dst_path.resolve():
        raise ValueError(f"source and destination paths must differ: {src_path}")
    total_changes = 0
    file_counts: Counter[str] = Counter()
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_fd, tmp_name = tempfile.mkstemp(prefix=".pmkr-", suffix=dst_path.suffix, dir=str(dst_path.parent))
    os.close(tmp_fd)
    tmp_path = Path(tmp_name)
    try:
        with zipfile.ZipFile(src_path, "r") as zin, zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                data = zin.read(info.filename)
                if xml_matcher(info.filename):
                    new_data, n = _transform_xml_text_elements(
                        data,
                        container_tags=container_tags,
                        target_tags=target_tags,
                        transform_fn=lambda txt: _wrap_transform(transform_fn, txt, file_counts),
                    )
                    total_changes += n
                    zout.writestr(info, new_data)
                else:
                    zout.writestr(info, data)
        os.replace(tmp_path, dst_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    return total_changes, dict(file_counts)


def _wrap_transform(transform_fn: Any, text: str, counter: Counter[str]) -> tuple[str, int]:
    new_text, n, counts = transform_fn(text)
    if counts:
        counter.update(counts)
    return new_text, n


def _is_docx_text_xml(filename: str) -> bool:
    norm = filename.replace("\\", "/")
    return norm.startswith("word/") and norm.endswith(".xml") and (
        norm == "word/document.xml"
        or norm.startswith("word/header")
        or norm.startswith("word/footer")
        or norm in {"word/footnotes.xml", "word/endnotes.xml", "word/comments.xml"}
    )


def _is_xlsx_text_xml(filename: str) -> bool:
    norm = filename.replace("\\", "/")
    return norm == "xl/sharedStrings.xml" or (norm.startswith("xl/worksheets/sheet") and norm.endswith(".xml"))


def _mask_jsonl(text: str, session: MaskSession) -> tuple[str, int, dict[str, int]]:
    lines = text.splitlines(keepends=True)
    out_lines: list[str] = []
    counts: Counter[str] = Counter()
    total = 0

    def _walk(node: Any) -> Any:
        nonlocal total
        if isinstance(node, str):
            res = session.mask(node)
            counts.update(res.counts)
            total += res.total_replacements
            return res.masked_text
        if isinstance(node, list):
            return [_walk(v) for v in node]
        if isinstance(node, dict):
            return {k: _walk(v) for k, v in node.items()}
        return node

    for line in lines:
        stripped = line.strip()
        if not stripped:
            out_lines.append(line)
            continue
        ending = line[len(line.rstrip("\r\n")):]
        obj = json.loads(stripped)
        out_lines.append(json.dumps(_walk(obj), ensure_ascii=False) + ending)
    return "".join(out_lines), total, dict(counts)


def _restore_jsonl(text: str, mapping: Mapping[str, str]) -> tuple[str, int, dict[str, int]]:
    lines = text.splitlines(keepends=True)
    out_lines: list[str] = []
    total = 0

    def _walk(node: Any) -> Any:
        nonlocal total
        if isinstance(node, str):
            res = restore_text(node, mapping)
            total += res.restored_count
            return res.restored_text
        if isinstance(node, list):
            return [_walk(v) for v in node]
        if isinstance(node, dict):
            return {k: _walk(v) for k, v in node.items()}
        return node

    for line in lines:
        stripped = line.strip()
        if not stripped:
            out_lines.append(line)
            continue
        ending = line[len(line.rstrip("\r\n")):]
        obj = json.loads(stripped)
        out_lines.append(json.dumps(_walk(obj), ensure_ascii=False) + ending)
    return "".join(out_lines), total, {}


def _mask_csv(text: str, session: MaskSession) -> tuple[str, int, dict[str, int]]:
    reader = csv.reader(io.StringIO(text, newline=""))
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    counts: Counter[str] = Counter()
    total = 0
    for row in reader:
        out_row: list[str] = []
        for cell in row:
            res = session.mask(cell)
            counts.update(res.counts)
            total += res.total_replacements
            out_row.append(res.masked_text)
        writer.writerow(out_row)
    return buf.getvalue(), total, dict(counts)


def _restore_csv(text: str, mapping: Mapping[str, str]) -> tuple[str, int, dict[str, int]]:
    reader = csv.reader(io.StringIO(text, newline=""))
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    total = 0
    for row in reader:
        out_row: list[str] = []
        for cell in row:
            res = restore_text(cell, mapping)
            total += res.restored_count
            out_row.append(res.restored_text)
        writer.writerow(out_row)
    return buf.getvalue(), total, {}


def _collect_inputs(input_dir: Path | None, files: Iterable[Path]) -> list[tuple[Path, Path]]:
    pairs: list[tuple[Path, Path]] = []
    if input_dir is not None:
        base = input_dir.resolve()
        for p in sorted(base.rglob("*")):
            if p.is_file() and p.suffix.lower() in SUPPORTED_SUFFIXES:
                pairs.append((p, p.relative_to(base)))
    for f in files:
        fp = f.resolve()
        if not fp.is_file():
            raise FileNotFoundError(f"input file not found: {f}")
        if fp.suffix.lower() not in SUPPORTED_SUFFIXES:
            raise ValueError(f"unsupported file type: {fp.suffix}")
        pairs.append((fp, Path(fp.name)))
    if not pairs:
        raise ValueError(f"no supported files found ({', '.join(sorted(SUPPORTED_SUFFIXES))})")
    return pairs


def require_pro_license(lic: License) -> None:
    if not lic.is_pro:
        raise LicenseError("valid Pro license (solo_annual or team_annual) is required for batch vault operations")


def batch_mask(
    *,
    license_obj: License,
    input_dir: Path | None = None,
    files: Iterable[Path] = (),
    output_dir: Path,
    vault_path: Path,
    token_lang: str = "ko",
    glossary: Iterable[str] = (),
    allowlist: Iterable[str] = (),
    detect_names: bool = True,
    passphrase: str | None = None,
) -> dict[str, Any]:
    require_pro_license(license_obj)
    inputs = _collect_inputs(input_dir, files)
    session = MaskSession(
        token_lang=token_lang,
        glossary=tuple(glossary),
        allowlist=tuple(allowlist),
        detect_names=detect_names,
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    processed: list[dict[str, Any]] = []

    def _mask_piece(text: str) -> tuple[str, int, dict[str, int]]:
        res = session.mask(text)
        return res.masked_text, res.total_replacements, res.counts

    for src, rel in inputs:
        dst = output_dir / rel
        if src.resolve() == dst.resolve():
            raise ValueError(f"output_dir must be separate from input path ({src})")
        dst.parent.mkdir(parents=True, exist_ok=True)
        in_sha = _sha256_bytes(src.read_bytes())
        suffix = src.suffix.lower()
        if suffix == ".docx":
            repl, counts = _process_zip_office(
                src, dst, xml_matcher=_is_docx_text_xml, container_tags={"p"}, target_tags={"t"}, transform_fn=_mask_piece
            )
        elif suffix == ".xlsx":
            repl, counts = _process_zip_office(
                src, dst, xml_matcher=_is_xlsx_text_xml, container_tags={"si", "is"}, target_tags={"t"}, transform_fn=_mask_piece
            )
        elif suffix == ".csv":
            raw = src.read_text(encoding="utf-8-sig")
            out_txt, repl, counts = _mask_csv(raw, session)
            dst.write_text(out_txt, encoding="utf-8")
        elif suffix == ".jsonl":
            raw = src.read_text(encoding="utf-8-sig")
            out_txt, repl, counts = _mask_jsonl(raw, session)
            dst.write_text(out_txt, encoding="utf-8")
        else:
            raw = src.read_text(encoding="utf-8-sig")
            res = session.mask(raw)
            dst.write_text(res.masked_text, encoding="utf-8")
            repl, counts = res.total_replacements, res.counts
        out_sha = _sha256_bytes(dst.read_bytes())
        processed.append({
            "file": rel.as_posix(),
            "type": suffix.lstrip("."),
            "input_sha256": in_sha,
            "output_sha256": out_sha,
            "replacements": repl,
            "counts": counts,
        })

    vault_payload: dict[str, Any] = {
        "schema": "promptmask-kr-vault/v1",
        "created_at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "token_lang": token_lang,
        "plan": license_obj.plan,
        "total_replacements": sum(p["replacements"] for p in processed),
        "category_totals": session.cumulative_counts,
        "files": processed,
        "mapping": dict(session.mapping),
    }
    save_vault_file(vault_path, vault_payload, passphrase=passphrase)
    return {
        "files_processed": len(processed),
        "total_replacements": vault_payload["total_replacements"],
        "category_totals": vault_payload["category_totals"],
        "vault_path": str(vault_path),
        "output_dir": str(output_dir),
        "sealed": bool(passphrase),
    }


def batch_restore(
    *,
    license_obj: License,
    input_dir: Path | None = None,
    files: Iterable[Path] = (),
    output_dir: Path,
    vault_path: Path,
    passphrase: str | None = None,
) -> dict[str, Any]:
    require_pro_license(license_obj)
    vault = load_vault_file(vault_path, passphrase=passphrase)
    mapping = vault.get("mapping")
    if not isinstance(mapping, dict):
        raise ValueError("vault file does not contain a valid mapping table")
    inputs = _collect_inputs(input_dir, files)
    output_dir.mkdir(parents=True, exist_ok=True)
    total_restored = 0

    def _restore_piece(text: str) -> tuple[str, int, dict[str, int]]:
        res = restore_text(text, mapping)
        return res.restored_text, res.restored_count, {}

    for src, rel in inputs:
        dst = output_dir / rel
        if src.resolve() == dst.resolve():
            raise ValueError(f"output_dir must be separate from input path ({src})")
        dst.parent.mkdir(parents=True, exist_ok=True)
        suffix = src.suffix.lower()
        if suffix == ".docx":
            restored, _ = _process_zip_office(
                src, dst, xml_matcher=_is_docx_text_xml, container_tags={"p"}, target_tags={"t"}, transform_fn=_restore_piece
            )
        elif suffix == ".xlsx":
            restored, _ = _process_zip_office(
                src, dst, xml_matcher=_is_xlsx_text_xml, container_tags={"si", "is"}, target_tags={"t"}, transform_fn=_restore_piece
            )
        elif suffix == ".csv":
            raw = src.read_text(encoding="utf-8-sig")
            out_txt, restored, _ = _restore_csv(raw, mapping)
            dst.write_text(out_txt, encoding="utf-8")
        elif suffix == ".jsonl":
            raw = src.read_text(encoding="utf-8-sig")
            out_txt, restored, _ = _restore_jsonl(raw, mapping)
            dst.write_text(out_txt, encoding="utf-8")
        else:
            raw = src.read_text(encoding="utf-8-sig")
            res = restore_text(raw, mapping)
            dst.write_text(res.restored_text, encoding="utf-8")
            restored = res.restored_count
        total_restored += restored

    return {
        "files_processed": len(inputs),
        "total_restored": total_restored,
        "output_dir": str(output_dir),
    }


def generate_audit_report(
    *,
    license_obj: License,
    vault_path: Path,
    passphrase: str | None = None,
    fmt: str = "json",
) -> str:
    """Emit a zero-PII PIPA §24-2 / §28-2 pseudonymization compliance summary report."""
    require_pro_license(license_obj)
    if not license_obj.can_audit_report:
        raise LicenseError("team_annual license with audit_report entitlement is required for compliance audit reports")
    vault = load_vault_file(vault_path, passphrase=passphrase)
    # Strictly exclude raw PII mapping entries from the audit report.
    report = {
        "schema": "promptmask-kr-audit-report/v1",
        "zero_pii_guarantee": True,
        "regulatory_reference": "Korean PIPA Art. 24-2 (unique identifiers) & Art. 28-2 (pseudonymized data)",
        "generated_at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "vault_created_at": vault.get("created_at", ""),
        "files_processed": len(vault.get("files") or []),
        "total_replacements": int(vault.get("total_replacements") or 0),
        "category_totals": dict(vault.get("category_totals") or {}),
        "files": [
            {
                "file_id": f"doc_{idx:04d}",
                "type": f.get("type"),
                "input_sha256": f.get("input_sha256"),
                "output_sha256": f.get("output_sha256"),
                "replacements": int(f.get("replacements") or 0),
                "counts": dict(f.get("counts") or {}),
            }
            for idx, f in enumerate((vault.get("files") or []), start=1)
        ],
    }
    if fmt == "markdown":
        lines = [
            "# PromptMask KR Zero-PII Pseudonymization Audit Report",
            "",
            f"- Generated: `{report['generated_at']}`",
            f"- Reference: {report['regulatory_reference']}",
            f"- Files processed: **{report['files_processed']}**",
            f"- Total tokens pseudonymized: **{report['total_replacements']}**",
            "- Raw PII included: **None (zero-PII summary; filenames replaced with opaque file IDs)**",
            "",
            "## Category Totals",
            "",
            "| Category | Count |",
            "| --- | ---: |",
        ]
        for cat, count in sorted(report["category_totals"].items()):
            lines.append(f"| `{cat}` | {count} |")
        lines.extend([
            "",
            "## File Integrity Log",
            "",
            "| File ID | Type | Replacements | Input SHA-256 (16) | Output SHA-256 (16) |",
            "| --- | --- | ---: | --- | --- |",
        ])
        for f in report["files"]:
            in16 = str(f["input_sha256"] or "")[:16]
            out16 = str(f["output_sha256"] or "")[:16]
            lines.append(f"| `{f['file_id']}` | `{f['type']}` | {f['replacements']} | `{in16}` | `{out16}` |")
        return "\n".join(lines) + "\n"
    return json.dumps(report, ensure_ascii=False, indent=2) + "\n"
