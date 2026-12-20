"""PromptMask KR — zero-network reversible Korean & global PII pseudonymizer and restorer."""

from .detectors import Detection, detect_entities
from .license import License, LicenseError, PAID_PLANS, PUBLIC_KEY_HEX, parse_license
from .masker import MaskResult, MaskSession, RestoreResult, mask_text, restore_text

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "Detection",
    "detect_entities",
    "License",
    "LicenseError",
    "PAID_PLANS",
    "PUBLIC_KEY_HEX",
    "parse_license",
    "MaskResult",
    "MaskSession",
    "RestoreResult",
    "mask_text",
    "restore_text",
]
