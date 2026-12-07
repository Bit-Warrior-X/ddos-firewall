# core/license_token.py
"""dorian.v2 RS256 entitlement tokens (see license/DORIAN_V2_SPEC.md)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import threading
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


# Resolved once: Path(__file__).resolve() is an lstat per path component and
# _public_key_paths() runs several times per license tick.
try:
    _ANGELOS_ROOT: Optional[Path] = Path(__file__).resolve().parents[1]
except Exception:
    _ANGELOS_ROOT = None


# --- Per-snapshot memo -------------------------------------------------------
# One license evaluation (license_check.get_license_info) verifies the edge,
# component and site tokens, and each verify used to re-stat the whole key set.
# Inside a snapshot scope the key-set signature is taken once (per thread);
# outside a scope nothing is memoized, so deploy/route paths see every change.
_scope = threading.local()


def begin_snapshot() -> None:
    depth = getattr(_scope, "depth", 0)
    if depth == 0:
        _scope.memo = {}
    _scope.depth = depth + 1


def end_snapshot() -> None:
    depth = getattr(_scope, "depth", 0) - 1
    _scope.depth = max(0, depth)
    if depth <= 0:
        _scope.memo = None


def snapshot_memo() -> Optional[Dict[str, Any]]:
    """The current thread's snapshot memo, or None outside begin/end_snapshot()."""
    if getattr(_scope, "depth", 0) > 0:
        return _scope.memo
    return None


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
    if _ANGELOS_ROOT is not None:
        paths.append(_ANGELOS_ROOT / "platform_public_key.pem")
    base = Path(getattr(config, "BASE_LICENSE_DIR", "/usr/local/share/dorian/license"))
    paths.append(base / "platform_public_key.pem")
    paths.append(base / "server_public_key.pem")
    return paths


def _stat_sig(path: Path) -> Tuple:
    try:
        st = os.stat(path)
    except OSError:
        return (str(path), None)
    return (str(path), st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)


# --- Previous per-machine PEM (spec 3.2) ----------------------------------
#
# Every edge license renewal ships a new server_public_key.pem, while the
# sites/*.dlic already on the edge were signed with the old key. Angelos keeps
# a copy of the PEM it last saw (<stem>.seen.pem); when the live PEM differs,
# that copy becomes <stem>.prev.pem with its replaced-at time in
# <stem>.prev.json, and the previous key verifies *site* tokens only for
# PREV_PUBKEY_GRACE_DAYS (default 30) after the replacement.

_rotation_lock = threading.Lock()
_prev_meta_cache: Dict[str, Any] = {"sig": None, "replaced_at": 0}
_PREV_KEYS_CACHE: Optional[Tuple[Tuple, List[Any]]] = None


def _rotation_paths() -> Optional[Tuple[Path, Path, Path, Path]]:
    """(live PEM, seen copy, previous PEM, previous meta) or None without PUBKEY_FILE."""
    primary = getattr(config, "PUBKEY_FILE", None)
    if not primary:
        return None
    live = Path(primary)
    stem = live.name[:-4] if live.name.endswith(".pem") else live.name
    return (
        live,
        live.with_name(stem + ".seen.pem"),
        live.with_name(stem + ".prev.pem"),
        live.with_name(stem + ".prev.json"),
    )


def prev_pubkey_grace_sec() -> int:
    return int(float(getattr(config, "PREV_PUBKEY_GRACE_DAYS", 30)) * 86400)


def _atomic_write(path: Path, data: bytes, mode: int = 0o644) -> None:
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def track_pubkey_rotation(now: Optional[float] = None) -> bool:
    """Notice a replaced server_public_key.pem and keep the previous one.

    Returns True when a rotation was recorded. Never raises.
    """
    paths = _rotation_paths()
    if paths is None:
        return False
    live, seen, prev, meta = paths
    with _rotation_lock:
        try:
            current = live.read_bytes()
        except OSError:
            return False
        try:
            from cryptography.hazmat.primitives.serialization import load_pem_public_key

            load_pem_public_key(current)
        except Exception:
            return False  # missing / half-written PEM: look again later
        try:
            try:
                before = seen.read_bytes()
            except OSError:
                _atomic_write(seen, current)
                return False
            if before.strip() == current.strip():
                return False
            ts = int(now if now is not None else time.time())
            _atomic_write(prev, before)
            _atomic_write(meta, json.dumps({
                "replaced_at": ts,
                "prev_sha256": hashlib.sha256(before).hexdigest(),
                "new_sha256": hashlib.sha256(current).hexdigest(),
            }).encode("utf-8"))
            _atomic_write(seen, current)
            memo = snapshot_memo()
            if memo is not None:
                memo.pop("keys_sig", None)  # prev PEM/meta just appeared
        except OSError as exc:
            print(f"[LICENSE] public key rotation bookkeeping failed: {exc}", flush=True)
            return False
    print(
        f"[LICENSE] {live.name} replaced; previous key kept as {prev.name} for "
        f"site tokens ({prev_pubkey_grace_sec() // 86400}d)",
        flush=True,
    )
    return True


def _prev_key_state(now: Optional[float] = None) -> Tuple:
    """(stat sig of prev PEM, stat sig of meta, active?) -- cheap, cached meta read."""
    paths = _rotation_paths()
    if paths is None:
        return (None, None, False)
    _live, _seen, prev, meta = paths
    prev_sig = _stat_sig(prev)
    meta_sig = _stat_sig(meta)
    if prev_sig[1] is None or meta_sig[1] is None:
        return (prev_sig, meta_sig, False)
    if _prev_meta_cache["sig"] != meta_sig:
        replaced_at = 0
        try:
            replaced_at = int(json.loads(meta.read_text()).get("replaced_at") or 0)
        except Exception:
            replaced_at = 0
        _prev_meta_cache["sig"], _prev_meta_cache["replaced_at"] = meta_sig, replaced_at
    replaced_at = _prev_meta_cache["replaced_at"]
    ts = now if now is not None else time.time()
    active = bool(replaced_at) and ts < replaced_at + prev_pubkey_grace_sec()
    return (prev_sig, meta_sig, active)


def _load_prev_keys() -> List[Any]:
    """Previous PEM key(s) while inside the grace window, else []."""
    global _PREV_KEYS_CACHE

    state = _prev_key_state()
    cached = _PREV_KEYS_CACHE
    if cached is not None and cached[0] == state:
        return cached[1]
    keys: List[Any] = []
    paths = _rotation_paths()
    if state[2] and paths is not None:
        try:
            from cryptography.hazmat.primitives.serialization import load_pem_public_key

            keys = [load_pem_public_key(paths[2].read_bytes())]
        except Exception:
            keys = []
    _PREV_KEYS_CACHE = (state, keys)
    return keys


def public_keys_signature() -> Tuple:
    """Cheap stat-based fingerprint of the verify-key set (changes on rotate)."""
    memo = snapshot_memo()
    if memo is not None:
        hit = memo.get("keys_sig")
        if hit is not None:
            return hit
    sig = [_stat_sig(path) for path in _public_key_paths()]
    sig.append(("prev",) + _prev_key_state())
    result = tuple(sig)
    if memo is not None:
        memo["keys_sig"] = result
    return result


_KEYS_CACHE: Optional[Tuple[Tuple, List[Any]]] = None


def _load_public_keys() -> List[Any]:
    """Load verify keys; parsed PEMs are reused while the key files are unchanged."""
    global _KEYS_CACHE

    sig = public_keys_signature()
    cached = _KEYS_CACHE
    if cached is not None and cached[0] == sig:
        return cached[1]
    # Key files changed (or first load): record a PEM replacement first.
    if track_pubkey_rotation():
        sig = public_keys_signature()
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
    # "current", or "prev" when only the previous server PEM verified it.
    key_source: str = "current"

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
    key_source = "current"
    if not verified and typ == "site":
        # Site tokens signed before the last edge-license renewal.
        for key in _load_prev_keys():
            try:
                key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
                verified = True
                key_source = "prev"
                break
            except Exception as exc:
                last_err = exc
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
        key_source=key_source,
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
