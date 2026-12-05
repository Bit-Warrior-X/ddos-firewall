# core/license_token.py
"""dorian.v2 RS256 entitlement tokens (see license/DORIAN_V2_SPEC.md)."""
from __future__ import annotations

import base64
import json
import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import config

TOKEN_PREFIX = "dorian.v2"
TOKEN_PREFIX_DOT = TOKEN_PREFIX + "."  # wire: dorian.v2.<hdr>.<pay>.<sig>
SUPPORTED_TYPS = frozenset({"edge", "node", "sparta", "athens", "site"})
LICENSE_TYPES = frozenset({"l4", "l7", "unified", "trial"})
SITE_KINDS = frozenset({"SITE_OWN", "SITE_PLATFORM"})
DEFAULT_KID = "platform-1"
CLOCK_SKEW_SEC = 300


class TokenError(ValueError):
    """Invalid or forged entitlement token."""


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def _public_key_paths() -> List[Path]:
    """Candidate verify-key paths, in priority order.

    Order: PUBKEY_FILE (edge dual-run PEM), DORIAN_LICENSE_PUBKEYS,
    packaged platform_public_key.pem next to Angelos, license/ runtime dir.
    """
    paths: List[Path] = []
    primary = getattr(config, "PUBKEY_FILE", None)
    if primary:
        paths.append(Path(primary))
    extra = os.environ.get("DORIAN_LICENSE_PUBKEYS", "").strip()
    for part in extra.split(":"):
        part = part.strip()
        if part:
            paths.append(Path(part))
    # Packaged with Angelos payload (platform key after cutover)
    try:
        angelos_root = Path(__file__).resolve().parents[1]
        paths.append(angelos_root / "platform_public_key.pem")
    except Exception:
        pass
    base = Path(getattr(config, "BASE_LICENSE_DIR", "/usr/local/share/dorian/license"))
    paths.append(base / "platform_public_key.pem")
    paths.append(base / "server_public_key.pem")
    return paths


def public_keys_signature() -> Tuple:
    """Cheap stat-based fingerprint of the verify-key set (changes on rotate)."""
    sig = []
    for path in _public_key_paths():
        try:
            st = os.stat(path)
        except OSError:
            sig.append((str(path), None))
            continue
        sig.append((str(path), st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns))
    return tuple(sig)


_KEYS_CACHE: Optional[Tuple[Tuple, List[Any]]] = None


def _load_public_keys() -> List[Any]:
    """Load verify keys; parsed PEMs are reused while the key files are unchanged."""
    global _KEYS_CACHE

    sig = public_keys_signature()
    cached = _KEYS_CACHE
    if cached is not None and cached[0] == sig:
        return cached[1]
    keys = _load_public_keys_uncached(_public_key_paths())
    _KEYS_CACHE = (sig, keys)
    return keys


def _load_public_keys_uncached(paths: List[Path]) -> List[Any]:
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    keys = []
    seen = set()
    for path in paths:
        try:
            key_path = str(path.resolve())
        except OSError:
            key_path = str(path)
        if key_path in seen or not path.is_file():
            continue
        seen.add(key_path)
        try:
            keys.append(load_pem_public_key(path.read_bytes()))
        except Exception:
            continue
    if not keys:
        raise TokenError("no platform public key available for dorian.v2 verify")
    return keys


def _load_private_key(path: Path):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    return load_pem_private_key(path.read_bytes(), password=None)


def mint_token(
    *,
    typ: str,
    claims: Dict[str, Any],
    private_key_path: str,
    kid: str = DEFAULT_KID,
) -> str:
    """Create a dorian.v2 token (panel / mk_entitlement)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    typ = str(typ).strip().lower()
    if typ not in SUPPORTED_TYPS:
        raise TokenError(f"unsupported typ={typ}")
    header = {"alg": "RS256", "typ": typ, "kid": kid, "v": 2}
    payload = dict(claims)
    payload.setdefault("iss", "dorian")
    payload.setdefault("jti", str(uuid.uuid4()))
    now = int(time.time())
    payload.setdefault("iat", now)
    payload.setdefault("nbf", now)
    if "exp" not in payload:
        raise TokenError("exp required")

    h = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    p = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{h}.{p}".encode("ascii")
    key = _load_private_key(Path(private_key_path))
    sig = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{TOKEN_PREFIX_DOT}{h}.{p}.{_b64url_encode(sig)}"


@dataclass(frozen=True)
class VerifiedToken:
    typ: str
    kid: str
    header: Dict[str, Any]
    payload: Dict[str, Any]
    raw: str

    @property
    def exp(self) -> int:
        return int(self.payload["exp"])

    @property
    def nbf(self) -> int:
        return int(self.payload.get("nbf") or 0)

    @property
    def machine_id(self) -> str:
        return str(self.payload.get("mid") or "").strip()

    @property
    def license_type(self) -> str:
        return str(self.payload.get("lt") or "").strip().lower()

    @property
    def allow_sparta(self) -> bool:
        if "allow_sparta" in self.payload:
            return bool(self.payload.get("allow_sparta"))
        return self.license_type in ("l4", "unified", "trial")

    @property
    def allow_athens(self) -> bool:
        if "allow_athens" in self.payload:
            return bool(self.payload.get("allow_athens"))
        return self.license_type in ("l7", "unified", "trial")

    @property
    def site_id(self) -> Optional[int]:
        if "sid" not in self.payload:
            return None
        try:
            return int(self.payload["sid"])
        except (TypeError, ValueError):
            return None

    @property
    def site_kind(self) -> str:
        return str(self.payload.get("lk") or "").strip().upper()


def parse_and_verify(
    token: str,
    *,
    expect_typ: Optional[str] = None,
    machine_id: str = "",
    now: Optional[int] = None,
    require_time_valid: bool = False,
) -> VerifiedToken:
    """Verify signature and structural claims. Time validity is optional for grace mapping."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    text = (token or "").strip()
    if not text.startswith(TOKEN_PREFIX_DOT):
        raise TokenError("not a dorian.v2 token")
    parts = text[len(TOKEN_PREFIX_DOT):].split(".")
    if len(parts) != 3:
        raise TokenError("not a dorian.v2 token")
    h_b64, p_b64, s_b64 = parts
    try:
        header = json.loads(_b64url_decode(h_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
        signature = _b64url_decode(s_b64)
    except Exception as exc:
        raise TokenError(f"malformed token: {exc}") from exc

    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise TokenError("header/payload must be objects")
    if header.get("alg") != "RS256" or int(header.get("v") or 0) != 2:
        raise TokenError("unsupported header alg/v")
    typ = str(header.get("typ") or "").strip().lower()
    if typ not in SUPPORTED_TYPS:
        raise TokenError(f"unsupported typ={typ}")
    if expect_typ and typ != expect_typ:
        raise TokenError(f"expected typ={expect_typ}, got {typ}")
    if str(payload.get("iss") or "") != "dorian":
        raise TokenError("invalid iss")
    if "exp" not in payload or "jti" not in payload:
        raise TokenError("missing exp/jti")

    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    verified = False
    last_err: Optional[Exception] = None
    for key in _load_public_keys():
        try:
            key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
            verified = True
            break
        except InvalidSignature as exc:
            last_err = exc
            continue
        except Exception as exc:
            last_err = exc
            continue
    if not verified:
        raise TokenError(f"signature verify failed: {last_err}")

    mid = str(payload.get("mid") or "").strip()
    if typ in ("edge", "node", "sparta", "athens") and not mid:
        raise TokenError("mid required")
    if typ == "site":
        lk = str(payload.get("lk") or "").strip().upper()
        if lk not in SITE_KINDS:
            raise TokenError("invalid lk")
        if lk == "SITE_OWN" and not mid:
            raise TokenError("mid required for SITE_OWN")
        try:
            sid = int(payload.get("sid"))
        except (TypeError, ValueError) as exc:
            raise TokenError("sid required") from exc
        if sid <= 0:
            raise TokenError("invalid sid")
    if typ in ("edge", "node"):
        lt = str(payload.get("lt") or "").strip().lower()
        if lt not in LICENSE_TYPES:
            raise TokenError("invalid lt")

    if machine_id and mid and mid != machine_id:
        raise TokenError("machine_id mismatch")

    ts = int(now if now is not None else time.time())
    nbf = int(payload.get("nbf") or 0)
    exp = int(payload["exp"])
    if require_time_valid:
        if nbf and ts + CLOCK_SKEW_SEC < nbf:
            raise TokenError("not yet valid")
        if ts - CLOCK_SKEW_SEC >= exp:
            raise TokenError("expired")

    return VerifiedToken(
        typ=typ,
        kid=str(header.get("kid") or ""),
        header=header,
        payload=payload,
        raw=text,
    )


def timeline_state(exp: int, *, now: Optional[int] = None, grace_days: Optional[int] = None) -> Tuple[str, int, int]:
    """Return (state, days_left, days_overdue) using edge grace after exp."""
    ts = int(now if now is not None else time.time())
    grace = int(
        grace_days
        if grace_days is not None
        else getattr(config, "LICENSE_PAST_DUE_GRACE_DAYS", 14) or 14
    )
    if ts + CLOCK_SKEW_SEC < exp:
        days_left = max(0, (exp - ts + 86399) // 86400)
        return "active", days_left, 0
    overdue_sec = max(0, ts - exp)
    overdue_days = max(1, (overdue_sec + 86399) // 86400) if overdue_sec else 1
    if overdue_days <= grace:
        return "past_due", 0, overdue_days
    return "expired", 0, overdue_days


def is_dorian_v2_token(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text.startswith(TOKEN_PREFIX_DOT):
        return False
    return len(text[len(TOKEN_PREFIX_DOT):].split(".")) == 3
