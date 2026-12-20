"""Offline Ed25519 license verification for PromptMask KR Pro.

Token format (single line, tamper-evident):
    PMKR1.<payload_b64url_no_pad>.<sig_hex_128_lower>

The Ed25519 signature covers the exact ASCII bytes of ``PMKR1.<payload_b64url_no_pad>``.
Only the public key ships in this package; the private signing seed stays offline.
"""

from __future__ import annotations

import base64
import datetime as _dt
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any

from . import _ed25519

PRODUCT_SLUG = "promptmask-kr"
TOKEN_PREFIX = "PMKR1"
PAID_PLANS = ("solo_annual", "team_annual")
PUBLIC_KEY_HEX = "2927d22382cc4de750a4ea57528fdfda25a9e54c065fb80251042951c937d601"

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_SIG_HEX_RE = re.compile(r"^[0-9a-f]{128}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class LicenseError(ValueError):
    """Raised when a license token is missing, malformed, tampered, or expired."""


@dataclass(frozen=True)
class License:
    customer: str
    email: str
    plan: str
    expires: str
    order_id: str = ""
    product: str = PRODUCT_SLUG
    entitlement: dict[str, Any] = field(default_factory=dict)

    @property
    def is_pro(self) -> bool:
        return self.plan in PAID_PLANS

    @property
    def can_audit_report(self) -> bool:
        return bool(self.entitlement.get("audit_report")) or self.plan == "team_annual"

    @property
    def max_seats(self) -> int:
        raw = self.entitlement.get("seats", 10 if self.plan == "team_annual" else 1)
        return int(raw) if isinstance(raw, int) and raw > 0 else 1

    def to_status_dict(self) -> dict[str, Any]:
        return {
            "valid": True,
            "product": self.product,
            "plan": self.plan,
            "customer": self.customer,
            "expires": self.expires,
            "entitlement": dict(self.entitlement),
            "seats": self.max_seats,
            "audit_report": self.can_audit_report,
        }


def _canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode_strict(encoded: str) -> bytes:
    if not _B64URL_RE.fullmatch(encoded):
        raise LicenseError("license payload is not valid base64url")
    padded = encoded + "=" * (-len(encoded) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except ValueError as exc:
        raise LicenseError("license payload could not be decoded") from exc
    if _b64url_encode(raw) != encoded:
        raise LicenseError("license payload encoding is non-canonical")
    return raw


def _parse_iso_date(value: str) -> _dt.date:
    if not isinstance(value, str) or not _DATE_RE.fullmatch(value):
        raise LicenseError("license expires date must be YYYY-MM-DD")
    try:
        return _dt.date.fromisoformat(value)
    except ValueError as exc:
        raise LicenseError("license expires date is invalid") from exc


def resolve_public_key_bytes(public_key_hex: str | None = None) -> bytes:
    """Resolve the bundled Ed25519 trust anchor (explicit override allowed only for isolated tests)."""
    hex_str = (public_key_hex if public_key_hex is not None else PUBLIC_KEY_HEX).strip()
    try:
        key = bytes.fromhex(hex_str)
    except ValueError:
        key = b""
    if len(key) != 32:
        raise LicenseError("public key must be 32 bytes in hex")
    return key


def sign_license_token(payload: dict[str, Any], *, secret_seed: bytes) -> str:
    if len(secret_seed) != 32:
        raise LicenseError("Ed25519 secret seed must be 32 bytes")
    body = _b64url_encode(_canonical_json_bytes(payload))
    signing_input = f"{TOKEN_PREFIX}.{body}".encode("ascii")
    sig_hex = _ed25519.sign(secret_seed, signing_input).hex()
    return f"{TOKEN_PREFIX}.{body}.{sig_hex}"


def parse_license(
    token: str,
    *,
    public_key_hex: str | None = None,
    today: _dt.date | None = None,
    allow_expired: bool = False,
) -> License:
    text = (token or "").strip()
    if not text or "\n" in text or "\r" in text:
        raise LicenseError("license token must be a single non-empty line")
    parts = text.split(".")
    if len(parts) != 3:
        raise LicenseError("license token must have 3 dot-separated parts")
    prefix, body_b64, sig_hex = parts
    if prefix != TOKEN_PREFIX:
        raise LicenseError(f"unsupported license token prefix: {prefix!r}")
    if not _SIG_HEX_RE.fullmatch(sig_hex):
        raise LicenseError("license signature must be 128 lowercase hex characters")

    raw_payload = _b64url_decode_strict(body_b64)
    pub_bytes = resolve_public_key_bytes(public_key_hex)
    signing_input = f"{TOKEN_PREFIX}.{body_b64}".encode("ascii")
    if not _ed25519.verify(pub_bytes, signing_input, bytes.fromhex(sig_hex)):
        raise LicenseError("license signature verification failed")

    try:
        data = json.loads(raw_payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LicenseError("license payload is not valid UTF-8 JSON") from exc
    if not isinstance(data, dict):
        raise LicenseError("license payload must be a JSON object")

    product = str(data.get("product") or "")
    if product != PRODUCT_SLUG:
        raise LicenseError(f"license is for another product: {product!r}")
    plan = str(data.get("plan") or "")
    if plan not in PAID_PLANS:
        raise LicenseError(f"license plan must be one of {PAID_PLANS}")
    customer = str(data.get("customer") or "").strip()
    if not customer:
        raise LicenseError("license customer is missing")
    expires = str(data.get("expires") or "")
    exp_date = _parse_iso_date(expires)
    ref_today = today or _dt.date.today()
    if not allow_expired and exp_date < ref_today:
        raise LicenseError(f"license expired on {expires}")

    ent = data.get("entitlement") if isinstance(data.get("entitlement"), dict) else {}
    return License(
        customer=customer,
        email=str(data.get("email") or ""),
        plan=plan,
        expires=expires,
        order_id=str(data.get("order_id") or ""),
        product=product,
        entitlement=dict(ent),
    )


def load_license_file(path: str | None) -> License:
    if not path:
        raise LicenseError("no license file provided (pass --license <file>)")
    try:
        with open(path, "r", encoding="utf-8") as f:
            token = f.read()
    except OSError as exc:
        raise LicenseError(f"could not read license file: {exc}") from exc
    return parse_license(token)
