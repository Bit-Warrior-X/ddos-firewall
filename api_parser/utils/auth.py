# utils/auth.py
"""Authentication utilities."""
import hashlib
import hmac
import os
import threading
import time
from collections import OrderedDict
from functools import wraps
from flask import g, request, jsonify
import config

_token_cache = {"key": None, "token": ""}


def get_token() -> str:
    """Read API token from TOKEN_FILE (cached until the file changes)."""
    try:
        st = os.stat(config.TOKEN_FILE)
        key = (st.st_mtime_ns, st.st_size, st.st_ino)
        if key == _token_cache["key"]:
            return _token_cache["token"]
        with open(config.TOKEN_FILE, "r") as f:
            token = f.read().strip()
        _token_cache["key"], _token_cache["token"] = key, token
        return token
    except Exception as e:
        print(f"[AUTH] Failed to read token file {config.TOKEN_FILE}: {e}")
    return ""

def token_matches(token) -> bool:
    """Constant-time comparison against the agent token (empty never matches)."""
    expected = get_token()
    if not expected or not isinstance(token, str) or not token:
        return False
    return hmac.compare_digest(token.encode(), expected.encode())

def _auth_passed() -> bool:
    """True when the /API/* before_request hook already authenticated this request."""
    try:
        return bool(g.get("dorian_auth"))
    except RuntimeError:
        return False


def token_required(f):
    """Decorator for token authentication.

    Requests already authenticated by api_auth_before_request() (valid v1
    signature or valid token) pass straight through; the body may then carry
    no token at all. Otherwise the legacy check applies: JSON body with the
    agent token, 403 on mismatch.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if _auth_passed():
            return f(*args, **kwargs)
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"status": "error", "message": "Request must be a JSON object"}), 400

        if not token_matches(data.get('token')):
            return jsonify({"status": "error", "message": "Invalid token"}), 403
        return f(*args, **kwargs)
    return decorated_function

def extract_token(req) -> str:
    """Get token from Authorization header or query param."""
    auth = req.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth.split(None, 1)[1].strip()
    return req.args.get("token", "")


def request_token(req) -> str:
    """Legacy token from anywhere the panel puts it: Bearer, ?token=, JSON body."""
    tok = extract_token(req)
    if tok:
        return tok
    data = req.get_json(silent=True)
    if isinstance(data, dict):
        val = data.get("token")
        if isinstance(val, str):
            return val
    return ""


# --- Panel request signing (Phase 1) -------------------------------------
#
# X-Dorian-Timestamp: <unix seconds>
# X-Dorian-Signature: v1=<hex hmac_sha256(token, METHOD\npath\nts\nsha256_hex(body))>
# `path` is the request path; the path with query string is also accepted.

SIG_HEADER = "X-Dorian-Signature"
TS_HEADER = "X-Dorian-Timestamp"
SIGNATURE_MAX_SKEW = int(getattr(config, "API_SIGNATURE_MAX_SKEW", 300))
REPLAY_WINDOW_SEC = int(getattr(config, "API_SIGNATURE_REPLAY_WINDOW", 600))
REPLAY_MAX_ENTRIES = int(getattr(config, "API_SIGNATURE_REPLAY_MAX", 100000))

ERR_MISSING = "missing_signature"
ERR_STALE = "stale_timestamp"
ERR_BAD = "bad_signature"
ERR_REPLAYED = "replayed"

_ERR_MESSAGES = {
    ERR_MISSING: "Request signature required",
    ERR_STALE: "Request timestamp outside the allowed window",
    ERR_BAD: "Invalid request signature",
    ERR_REPLAYED: "Request signature already used",
}


class ReplayCache:
    """Signatures seen in the last `window` seconds; bounded and thread-safe.

    Entries are kept in insertion order, which is also expiry order (constant
    window), so pruning only ever looks at the front. Past `max_entries` the
    oldest entry is dropped first.
    """

    def __init__(self, window: int, max_entries: int):
        self.window = window
        self.max_entries = max_entries
        self._seen = OrderedDict()
        self._lock = threading.Lock()

    def check_and_add(self, key: str, now=None) -> bool:
        """Record `key`; return True when it was already seen inside the window."""
        now = time.monotonic() if now is None else now
        with self._lock:
            seen = self._seen
            while seen:
                oldest_key, oldest_exp = next(iter(seen.items()))
                if oldest_exp > now:
                    break
                seen.popitem(last=False)
            exp = seen.get(key)
            if exp is not None and exp > now:
                return True
            seen[key] = now + self.window
            while len(seen) > self.max_entries:
                seen.popitem(last=False)
            return False

    def __len__(self) -> int:
        with self._lock:
            return len(self._seen)


_replay_cache = ReplayCache(REPLAY_WINDOW_SEC, REPLAY_MAX_ENTRIES)


def has_signature_headers(req) -> bool:
    return bool(req.headers.get(SIG_HEADER, "").strip()
                or req.headers.get(TS_HEADER, "").strip())


def compute_signature(token: str, method: str, path: str, ts, body: bytes = b"") -> str:
    """hex hmac_sha256(token, METHOD\npath\nts\nsha256_hex(body)) (no "v1=" prefix)."""
    body_hash = hashlib.sha256(body or b"").hexdigest()
    msg = f"{method.upper()}\n{path}\n{ts}\n{body_hash}".encode()
    return hmac.new(token.encode(), msg, hashlib.sha256).hexdigest()


def signed_headers(method: str, path: str, body: bytes = b"", token: str = "") -> dict:
    """Headers for a v1-signed request (used for Angelos -> Athens calls)."""
    key = token or get_token()
    if not key:
        return {}
    ts = str(int(time.time()))
    return {
        TS_HEADER: ts,
        SIG_HEADER: "v1=" + compute_signature(key, method, path, ts, body),
    }


def verify_signature(req, *, record_replay: bool = True):
    """Check the v1 signature. Returns (ok, error_code or None).

    error codes: missing_signature, stale_timestamp, bad_signature, replayed.
    A valid signature is remembered for the replay window; the same
    signature again inside it is `replayed`.
    """
    ts = req.headers.get(TS_HEADER, "").strip()
    sig = req.headers.get(SIG_HEADER, "").strip()
    if not sig or not ts:
        return False, ERR_MISSING
    try:
        ts_int = int(ts)
    except ValueError:
        return False, ERR_STALE
    if abs(time.time() - ts_int) > SIGNATURE_MAX_SKEW:
        return False, ERR_STALE
    if not sig.startswith("v1="):
        return False, ERR_BAD
    key = get_token()
    if not key:
        return False, ERR_BAD
    given = sig[3:].strip().lower()
    body = req.get_data(cache=True) or b""
    paths = [req.path]
    if req.query_string:
        paths.append(req.full_path)
    for path in paths:
        expected = compute_signature(key, req.method, path, ts, body)
        if hmac.compare_digest(expected, given):
            if record_replay and _replay_cache.check_and_add(expected):
                return False, ERR_REPLAYED
            return True, None
    return False, ERR_BAD


def signature_ok(req) -> bool:
    """Back-compat boolean form of verify_signature()."""
    return verify_signature(req)[0]


def auth_error_response(code: str):
    return jsonify({
        "status": "error",
        "error": code,
        "message": _ERR_MESSAGES.get(code, "Unauthorized"),
    }), 401


def api_auth_before_request():
    """Authenticate every /API/* request (Phase 1 signing; see utils/auth.py).

    Order:
      1. Signature headers present and valid -> authenticated, no token needed.
      2. Otherwise a legacy token (Bearer, ?token=, JSON body "token") that
         matches -> authenticated. This also covers a signed request whose
         signature fails (stale clock, proxy path rewrite, replay) while the
         panel still sends the token: the token alone was already sufficient,
         so accepting it adds no exposure. Once the edge advertises hmac-v1
         the panel stops sending tokens and signature failures become 401.
      3. A token is present but wrong and no signature headers were sent ->
         403 "Invalid token" (unchanged legacy behaviour).
      4. Else 401 with the signature error code (missing_signature when no
         signature and no token were sent).

    API_AUTH_ENFORCE=False (ops escape hatch) turns step 3/4 failures into a
    log line and leaves the route's own legacy decorator in charge.
    """
    if not request.path.startswith("/API/"):
        return None
    sig_present = has_signature_headers(request)
    code = ERR_MISSING
    if sig_present:
        ok, code = verify_signature(request)
        if ok:
            g.dorian_auth = "signature"
            return None
    tok = request_token(request)
    if tok:
        if token_matches(tok):
            g.dorian_auth = "token"
            if sig_present:
                print(f"[AUTH] {request.method} {request.path}: signature rejected "
                      f"({code}); accepted legacy token", flush=True)
            return None
        if not sig_present:
            if not getattr(config, "API_AUTH_ENFORCE", True):
                return None
            return jsonify({"status": "error", "message": "Invalid token"}), 403
    if not getattr(config, "API_AUTH_ENFORCE", True):
        print(f"[AUTH] {request.method} {request.path}: {code} (not enforced)", flush=True)
        return None
    return auth_error_response(code)


def panel_auth_required(f):
    """Signed panel request (X-Dorian-Signature), or the agent token as Bearer / ?token=."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if _auth_passed():
            return f(*args, **kwargs)
        if not token_matches(extract_token(request)):
            ok, code = verify_signature(request)
            if not ok:
                return jsonify({"status": "error", "message": "Invalid signature or token"}), 403
        return f(*args, **kwargs)
    return decorated_function
