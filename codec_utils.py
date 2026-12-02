import base64
import logging
from typing import Any, Optional

_audit_logger = logging.getLogger("audit")


def b64url_encode(data: bytes) -> str:
    """Encode bytes using unpadded URL-safe Base64."""
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(text: str) -> bytes:
    """Decode unpadded or padded URL-safe Base64 string into bytes."""
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def parse_int(
    val: Any,
    min_val: Optional[int] = None,
    max_val: Optional[int] = None,
) -> Optional[int]:
    """
    Safely parse an integer with optional inclusive bounds checking.
    Rejects booleans, non-integer floats, malformed strings, and out-of-range values.
    """
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        num = val
    elif isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        try:
            num = int(s, 10)
        except ValueError:
            return None
    else:
        return None

    if min_val is not None and num < min_val:
        return None
    if max_val is not None and num > max_val:
        return None
    return num


def audit_log(
    actor_id: Any,
    role: str,
    source: str,
    action: str,
    target: str = "-",
    outcome: str = "ok",
) -> None:
    """Emit a structured audit log entry for state-changing actions without secrets."""
    _audit_logger.info(
        "AUDIT | actor=%s role=%s src=%s action=%s target=%s outcome=%s",
        actor_id,
        role,
        source,
        action,
        target,
        outcome,
    )
