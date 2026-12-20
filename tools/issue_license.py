#!/usr/bin/env python3
"""Seller tool: sign one PromptMask KR offline Ed25519 license token.

stdin:  JSON object {"order_id": "...", "customer": "...", "email": "...", "plan": "solo_annual",
                     "entitlement": {...}, "expires": "2027-12-31", "product": "promptmask-kr"}
stdout: single-line token PMKR1.<payload_b64url>.<sig_hex>, and nothing else.
env:    NEWBIZ_LICENSE_KEY_FILE        file containing the 32-byte hex Ed25519 seed
        NEWBIZ_LICENSE_PUBLIC_KEY_HEX  tests only: verify against this key instead of bundled PUBLIC_KEY_HEX
"""

from __future__ import annotations

import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from promptmask_kr import _ed25519  # noqa: E402
from promptmask_kr.license import (  # noqa: E402
    PAID_PLANS,
    PRODUCT_SLUG,
    LicenseError,
    parse_license,
    resolve_public_key_bytes,
    sign_license_token,
)


def _hex_seed(text: str) -> bytes:
    try:
        raw = bytes.fromhex(text.strip())
    except ValueError:
        raw = b""
    if len(raw) != 32:
        raise LicenseError("the seed in NEWBIZ_LICENSE_KEY_FILE must be 32 bytes in hex")
    return raw


def issue(order: object) -> str:
    if not isinstance(order, dict):
        raise LicenseError("stdin must be one JSON object")
    customer = order.get("customer")
    plan = order.get("plan")
    expires = order.get("expires")
    if not isinstance(customer, str) or not customer.strip():
        raise LicenseError("customer must be a non-empty string")
    if plan not in PAID_PLANS:
        raise LicenseError(f"plan must be one of {', '.join(PAID_PLANS)}")
    if not isinstance(expires, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", expires):
        raise LicenseError("expires must be a YYYY-MM-DD string")
    entitlement = order.get("entitlement") if isinstance(order.get("entitlement"), dict) else {}

    key_file = os.environ.get("NEWBIZ_LICENSE_KEY_FILE")
    if not key_file:
        raise LicenseError("NEWBIZ_LICENSE_KEY_FILE is not set")
    with open(key_file, "r", encoding="ascii", errors="replace") as f:
        seed = _hex_seed(f.read())
    expected_pub = resolve_public_key_bytes(os.environ.get("NEWBIZ_LICENSE_PUBLIC_KEY_HEX") or None)
    derived_pub = _ed25519.public_key(seed)
    if derived_pub != expected_pub:
        raise LicenseError("the seed does not match the bundled public key")

    payload = {
        "product": PRODUCT_SLUG,
        "order_id": str(order.get("order_id") or ""),
        "customer": customer.strip(),
        "email": str(order.get("email") or "").strip().lower(),
        "plan": plan,
        "expires": expires,
        "entitlement": dict(entitlement),
    }
    token = sign_license_token(payload, secret_seed=seed)
    # Verify signature and schema (allow_expired=True so caller can test product refusal of expired tokens).
    parse_license(token, public_key_hex=expected_pub.hex(), allow_expired=True)
    return token


def main() -> int:
    try:
        token = issue(json.load(sys.stdin))
    except json.JSONDecodeError as exc:
        print(f"issue_license: stdin is not valid JSON: {exc}", file=sys.stderr)
        return 1
    except (LicenseError, OSError, UnicodeDecodeError) as exc:
        print(f"issue_license: {exc}", file=sys.stderr)
        return 1
    print(token)
    return 0


if __name__ == "__main__":
    sys.exit(main())
