import base64
import contextlib
import gzip
import io
import logging
import re
import warnings
from typing import Any, Iterator, Optional, Union

_audit_logger = logging.getLogger("audit")

MAX_DECOMPRESSED_BYTES = 262144  # 256 KB bomb guard for compressed URL/RPC payloads

_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_UNSAFE_NAME_CHARS_RE = re.compile(r"[\x00-\x1f\x7f'\"`$\\;|&<>()]")


def normalize_mac(val: Any, reject_zero: bool = False) -> Optional[str]:
    """Validate and normalize MAC address to lowercase colon-separated 'aa:bb:cc:dd:ee:ff'."""
    if not isinstance(val, str):
        return None
    s = val.strip().lower().replace("-", ":")
    if not _MAC_RE.fullmatch(s):
        return None
    if reject_zero and s == "00:00:00:00:00:00":
        return None
    return s


def validate_safe_id(val: Any, max_len: int = 64) -> Optional[str]:
    """Validate REST/resource identifiers (alphanumeric, '_' or '-') to block path traversal."""
    if not isinstance(val, str):
        return None
    s = val.strip()
    if not s or len(s) > max_len or not _SAFE_ID_RE.fullmatch(s):
        return None
    return s


def sanitize_hostname(val: Any, max_len: int = 64) -> str:
    """Strip shell metacharacters and control bytes from hostnames/display names."""
    raw = "" if val is None else str(val)
    cleaned = _UNSAFE_NAME_CHARS_RE.sub("", raw)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_len]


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


def parse_verify_tls(val: Any, default: Union[bool, str] = False) -> Union[bool, str]:
    """Parse TLS verification setting supporting bool, string flags, or CA bundle path."""
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        s = val.strip()
        low = s.lower()
        if low in ("true", "1", "yes", "on"):
            return True
        if low in ("false", "0", "no", "off", ""):
            return False
        return s
    return bool(val)


@contextlib.contextmanager
def suppress_insecure_tls_warning(verify_tls: Any) -> Iterator[None]:
    """Scope InsecureRequestWarning suppression strictly to requests with verify_tls=False."""
    if verify_tls is False:
        import urllib3

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", urllib3.exceptions.InsecureRequestWarning)
            yield
    else:
        yield


def safe_gzip_decompress(
    data: bytes, max_bytes: int = MAX_DECOMPRESSED_BYTES
) -> bytes:
    """Decompress gzip stream while capping maximum output size to prevent zip bombs."""
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
        out = gz.read(max_bytes + 1)
    if len(out) > max_bytes:
        raise ValueError(f"Decompressed gzip payload exceeds {max_bytes} bytes")
    return out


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
