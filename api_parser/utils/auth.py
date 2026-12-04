# utils/auth.py
"""Authentication utilities."""
import hashlib
import hmac
import os
import time
from functools import wraps
from flask import request, jsonify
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

def token_required(f):
    """Decorator for token authentication."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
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


SIGNATURE_MAX_SKEW = 300


def signature_ok(req) -> bool:
    """Verify panel request signing (keyed with the agent token).

    X-Dorian-Timestamp: <unix seconds>
    X-Dorian-Signature: v1=<hex hmac_sha256(token, METHOD\\npath\\nts\\nsha256_hex(body))>
    `path` is the request path; the path with query string is also accepted.
    """
    ts = req.headers.get("X-Dorian-Timestamp", "").strip()
    sig = req.headers.get("X-Dorian-Signature", "").strip()
    key = get_token()
    if not ts or not sig.startswith("v1=") or not key:
        return False
    try:
        if abs(time.time() - int(ts)) > SIGNATURE_MAX_SKEW:
            return False
    except ValueError:
        return False
    given = sig[3:].strip().lower()
    body_hash = hashlib.sha256(req.get_data(cache=True) or b"").hexdigest()
    paths = [req.path]
    if req.query_string:
        paths.append(req.full_path)
    for path in paths:
        msg = f"{req.method.upper()}\n{path}\n{ts}\n{body_hash}".encode()
        expected = hmac.new(key.encode(), msg, hashlib.sha256).hexdigest()
        if hmac.compare_digest(expected, given):
            return True
    return False


def panel_auth_required(f):
    """Signed panel request (X-Dorian-Signature), or the agent token as Bearer / ?token=."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not (signature_ok(request) or token_matches(extract_token(request))):
            return jsonify({"status": "error", "message": "Invalid signature or token"}), 403
        return f(*args, **kwargs)
    return decorated_function
