# core/api_client.py
"""External API client for blocklist/whitelist operations."""
import socket
import threading
import time
from typing import Any, Dict, Optional

import requests
import urllib3
import urllib3.util.connection as urllib3_connection

import config
from utils.auth import get_token

if getattr(config, "PANEL_TLS_VERIFY", True) is False:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# This edge often has IPv6 addresses (RA) but no default IPv6 route. DNS AAAA
# then makes requests fail with Errno 101 (Network is unreachable). Prefer A.
if getattr(config, "FORCE_IPV4", True):
    urllib3_connection.allowed_gai_family = lambda: socket.AF_INET  # type: ignore[assignment]


_temp_bl_notify_failures = 0
_POST_FAIL_LOG_SEC = 30.0
_post_fail = {"count": 0, "logged_at": -_POST_FAIL_LOG_SEC}
_post_fail_lock = threading.Lock()

# One Session per thread: the FIFO, notify and sync workers post concurrently
# and requests.Session is not thread-safe.
_tls = threading.local()


_env_inert = None


def _environment_is_inert() -> bool:
    """True when requests' trust_env lookups cannot change a panel request.

    With trust_env on, every request re-reads the proxy env vars, the CA-bundle
    env vars and ~/.netrc (parsed with shlex): ~0.5 ms CPU per POST, one POST
    per shield event / temp-blacklist entry. When none of them applies to the
    configured panel URLs, skipping those lookups changes nothing.
    """
    global _env_inert
    if _env_inert is None:
        try:
            import os
            import urllib.request
            from requests.utils import get_netrc_auth

            urls = {v for k, v in vars(config).items()
                    if k.endswith("_URL") and isinstance(v, str) and v.startswith("http")}
            _env_inert = (
                not urllib.request.getproxies()
                and not os.environ.get("REQUESTS_CA_BUNDLE")
                and not os.environ.get("CURL_CA_BUNDLE")
                and all(get_netrc_auth(u) is None for u in urls)
            )
        except Exception:
            _env_inert = False
    return _env_inert


def _session() -> requests.Session:
    session = getattr(_tls, "session", None)
    if session is None:
        session = _tls.session = requests.Session()
        session.verify = getattr(config, "PANEL_TLS_VERIFY", True)
        if _environment_is_inert():
            session.trust_env = False
    return session


class APIClient:
    """Handles external API requests."""

    @staticmethod
    def fetch_blocklist(token: str) -> tuple:
        """Fetch blocklist from API."""
        headers = {"Content-Type": "application/json"}
        data = {"token": token}

        try:
            response = _session().post(
                config.BLOCKLIST_API_URL,
                headers=headers,
                json=data,
                timeout=10,
            )
            response.raise_for_status()
            return True, response.json()
        except requests.exceptions.RequestException as e:
            return False, str(e)

    @staticmethod
    def fetch_whitelist(token: str) -> tuple:
        """Fetch whitelist from API."""
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        }
        data = {"token": token}

        try:
            response = _session().post(
                config.WHITELIST_API_URL,
                headers=headers,
                json=data,
                timeout=10,
            )
            response.raise_for_status()
            return True, response.json()
        except Exception as e:
            return False, str(e)

    @staticmethod
    def post_report(url: str, body: Any, token: str, timeout: float = 15) -> tuple:
        """POST a JSON report (object or array) without raising.

        Returns (http_status or None on connection error / timeout,
        response body, error text). The caller classifies the result.
        """
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            response = _session().post(url, headers=headers, json=body, timeout=timeout)
        except requests.exceptions.RequestException as exc:
            return None, "", str(exc)
        text = (response.text or "").replace("\n", " ")[:1000]
        return response.status_code, text, "" if response.ok else f"HTTP {response.status_code}"

    @staticmethod
    def notify_temporary_blacklist_added(item: Dict[str, Any]) -> bool:
        """Notify backend that a new temporary blacklist entry was added."""
        global _temp_bl_notify_failures
        token = get_token()
        payload = dict(item)
        if token:
            payload["token"] = token
        try:
            response = _session().post(
                config.TEMPORARY_BLACKLIST_NOTIFY_URL,
                headers={"Content-Type": "application/json"},
                json=payload,
                timeout=5,
            )
            response.raise_for_status()
            return True
        except requests.exceptions.RequestException as e:
            # Called once per blocked IP (thousands per minute in an attack);
            # while the panel is down, log the 1st and every 100th failure only.
            _temp_bl_notify_failures += 1
            if _temp_bl_notify_failures % 100 == 1:
                print(
                    "[TEMP_BL_NOTIFY] backend request failed for ip=%s error=%s (failures=%d)"
                    % (payload.get("ip", ""), str(e), _temp_bl_notify_failures),
                    flush=True,
                )
            return False

    @staticmethod
    def report_edge_l4_lists(payload: Dict[str, Any]) -> bool:
        """Deprecated alias — use report_edge_configure."""
        return APIClient.report_edge_configure(payload)

    @staticmethod
    def report_edge_configure(payload: Dict[str, Any]) -> bool:
        """Push full edge L4+L7 configure snapshot to the panel."""
        headers = {"Content-Type": "application/json"}
        url = getattr(config, "EDGE_CONFIG_REPORT_URL", None) or getattr(
            config,
            "EDGE_L4_LISTS_REPORT_URL",
            f"{config.API_BASE_URL}/report_edge_configure",
        )
        try:
            response = _session().post(
                url,
                headers=headers,
                json=payload,
                timeout=30,
            )
            response.raise_for_status()
            return True
        except requests.exceptions.RequestException as e:
            body = ""
            resp = getattr(e, "response", None)
            if resp is not None and getattr(resp, "text", None):
                body = resp.text.replace("\n", " ")[:500]
            print(
                f"[EDGE_LIST_SYNC] report_edge_configure failed: {e}"
                + (f" body={body}" if body else ""),
                flush=True,
            )
            return False

    @staticmethod
    def _post_panel(
        url: str, payload: Dict[str, Any], log_tag: str
    ) -> tuple:
        """POST JSON to panel with edge token (Bearer + body token).

        Returns (ok: bool, http_status: Optional[int]).
        """
        headers = {"Content-Type": "application/json"}
        body = dict(payload or {})
        token = body.get("token") or get_token()
        if token:
            headers["Authorization"] = f"Bearer {token}"
            body.setdefault("token", token)
        try:
            response = _session().post(
                url,
                headers=headers,
                json=body,
                timeout=30,
            )
            response.raise_for_status()
            return True, response.status_code
        except requests.exceptions.RequestException as e:
            resp_body = ""
            resp = getattr(e, "response", None)
            status = getattr(resp, "status_code", None) if resp is not None else None
            if resp is not None and getattr(resp, "text", None):
                resp_body = resp.text.replace("\n", " ")[:300]
            # One call per shield event: a panel that rejects them all would
            # otherwise get a log line per event. At most one line per
            # _POST_FAIL_LOG_SEC, with the number of failures since.
            now = time.monotonic()
            with _post_fail_lock:
                _post_fail["count"] += 1
                emit = now - _post_fail["logged_at"] >= _POST_FAIL_LOG_SEC
                if emit:
                    count = _post_fail["count"]
                    _post_fail["count"] = 0
                    _post_fail["logged_at"] = now
            if emit:
                print(
                    f"[{log_tag}] POST {url} failed: {e}"
                    + (f" body={resp_body}" if resp_body else "")
                    + (f" (failures since last log: {count})" if count > 1 else ""),
                    flush=True,
                )
            return False, status

    @staticmethod
    def report_sharing_event(payload: Dict[str, Any]) -> tuple:
        url = getattr(config, "SHIELD_SHARING_REPORT_URL", None) or (
            f"{config.API_BASE_URL}/report_sharing_event"
        )
        return APIClient._post_panel(url, payload, "SHIELD")

    @staticmethod
    def report_mac_scan(payload: Dict[str, Any]) -> tuple:
        url = getattr(config, "SHIELD_MAC_SCAN_REPORT_URL", None) or (
            f"{config.API_BASE_URL}/report_mac_scan"
        )
        return APIClient._post_panel(url, payload, "SHIELD")

    @staticmethod
    def report_shield_decision(payload: Dict[str, Any]) -> tuple:
        url = getattr(config, "SHIELD_DECISION_REPORT_URL", None) or (
            f"{config.API_BASE_URL}/report_shield_decision"
        )
        return APIClient._post_panel(url, payload, "SHIELD")

    @staticmethod
    def report_cache_hit(payload: Dict[str, Any]) -> bool:
        """Push L7 cache-hit breakdown (content types + top miss URLs) to the panel."""
        headers = {"Content-Type": "application/json"}
        token = payload.get("token") or get_token()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        url = getattr(config, "CACHE_HIT_REPORT_URL", None) or (
            f"{config.API_BASE_URL}/report_cache_hit"
        )
        try:
            response = _session().post(
                url,
                headers=headers,
                json=payload,
                timeout=30,
            )
            response.raise_for_status()
            return True
        except requests.exceptions.RequestException as e:
            body = ""
            resp = getattr(e, "response", None)
            if resp is not None and getattr(resp, "text", None):
                body = resp.text.replace("\n", " ")[:500]
            print(
                f"[CACHE_HIT_SYNC] report_cache_hit failed: {e}"
                + (f" body={body}" if body else ""),
                flush=True,
            )
            return False

    @staticmethod
    def report_edge_metrics(payload: Dict[str, Any]) -> bool:
        """Push one closed metrics bucket (athens or sparta) to the panel."""
        headers = {"Content-Type": "application/json"}
        token = payload.get("token") or get_token()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        url = getattr(config, "EDGE_METRICS_REPORT_URL", None) or (
            f"{config.API_BASE_URL}/report_edge_metrics"
        )
        try:
            response = _session().post(
                url,
                headers=headers,
                json=payload,
                timeout=30,
            )
            response.raise_for_status()
            return True
        except requests.exceptions.RequestException as e:
            body = ""
            resp = getattr(e, "response", None)
            if resp is not None and getattr(resp, "text", None):
                body = resp.text.replace("\n", " ")[:500]
            print(
                f"[METRICS_SYNC] report_edge_metrics "
                f"source={payload.get('source')} endpoint={payload.get('endpoint')} "
                f"ts={payload.get('timestamp')} failed: {e}"
                + (f" body={body}" if body else ""),
                flush=True,
            )
            return False
