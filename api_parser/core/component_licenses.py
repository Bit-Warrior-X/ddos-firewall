# core/component_licenses.py
"""Multi-file edge licenses (dorian.v2 .dlic + classic bridge.lic).

See license/DORIAN_V2_SPEC.md and EDGE_COMPONENT_LICENSES.md.
"""
from __future__ import annotations

import json
import os
import stat as stat_mod
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import config
from core.license_token import (
    TokenError,
    VerifiedToken,
    is_dorian_v2_token,
    parse_and_verify,
    public_keys_signature,
    snapshot_memo,
    timeline_state,
)

STATE_ACTIVE = "active"
STATE_PAST_DUE = "past_due"
STATE_EXPIRED = "expired"
STATE_MISSING = "missing"
STATE_MANIPULATED = "manipulated"


# Path objects for the configured root, rebuilt only when the setting changes
# (these helpers run dozens of times per license tick).
_root_paths: Tuple[Any, ...] = (None,)


def _paths() -> Tuple[Any, ...]:
    global _root_paths
    raw = getattr(config, "COMPONENT_LICENSES_DIR", "/usr/local/share/dorian/licenses")
    cached = _root_paths
    if cached[0] is not None and cached[0] == raw:
        return cached
    root = Path(raw)
    cached = (raw, root, root / "components", root / "sites", root / "edge.dlic")
    _root_paths = cached
    return cached


def licenses_root() -> Path:
    return _paths()[1]


def components_dir() -> Path:
    return _paths()[2]


def sites_dir() -> Path:
    return _paths()[3]


def edge_dlic_path() -> Path:
    return _paths()[4]


def bridge_lic_path() -> Path:
    return Path(getattr(config, "BRIDGE_LICENSE_FILE", str(licenses_root() / "bridge.lic")))


def _iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _dirs_ok(paths) -> bool:
    """All paths are directories with mode 0700 (one stat each)."""
    for path in paths:
        try:
            st = os.stat(path)
        except OSError:
            return False
        if not stat_mod.S_ISDIR(st.st_mode) or stat_mod.S_IMODE(st.st_mode) != 0o700:
            return False
    return True


def ensure_license_dirs() -> None:
    root = licenses_root()
    # Runs several times per license tick: three stats when nothing to fix,
    # none when already checked in this snapshot.
    memo = snapshot_memo()
    if memo is not None and memo.get("dirs_ok"):
        return
    if _dirs_ok((root, components_dir(), sites_dir())):
        if memo is not None:
            memo["dirs_ok"] = True
        return
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    components_dir().mkdir(mode=0o700, parents=True, exist_ok=True)
    sites_dir().mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(root, 0o700)
        os.chmod(components_dir(), 0o700)
        os.chmod(sites_dir(), 0o700)
    except OSError:
        pass


def _atomic_write_text(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (text if text.endswith("\n") else text + "\n").encode("utf-8")
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        try:
            os.chmod(path, mode)
        except OSError:
            pass
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def write_token_file(path: Path, token: str) -> None:
    _atomic_write_text(path, token.strip(), mode=0o600)


def read_token_file(path: Path) -> str:
    return path.read_text(encoding="utf-8").strip()


_MACHINE_ID_CACHE = ""


def local_machine_id() -> str:
    """Best-effort machine_id from helper binary or empty (cached once known)."""
    global _MACHINE_ID_CACHE
    if _MACHINE_ID_CACHE:
        return _MACHINE_ID_CACHE
    _MACHINE_ID_CACHE = _read_machine_id()
    return _MACHINE_ID_CACHE


def _read_machine_id() -> str:
    helper = Path(getattr(config, "BASE_LICENSE_DIR", "/usr/local/share/dorian/license")) / "machine_id"
    try:
        import subprocess

        if helper.is_file() and os.access(helper, os.X_OK):
            out = subprocess.check_output([str(helper)], stderr=subprocess.DEVNULL, timeout=5)
            return out.decode("utf-8", "replace").strip().splitlines()[0].strip()
    except Exception:
        pass
    return ""


# (classic lstat, classic target, bridge) stat keys of the last verified-good
# license.lic -> bridge.lic symlink. While none of them changed the link still
# resolves to the bridge file and the realpath() walks are skipped.
_bridge_link_ok: Optional[Tuple] = None


def _bridge_link_key(classic: Path, bridge: Path) -> Optional[Tuple]:
    try:
        lst = os.lstat(classic)
        if not stat_mod.S_ISLNK(lst.st_mode):
            return None
        tgt = os.stat(classic)
        bst = os.stat(bridge)
    except OSError:
        return None
    return (
        (lst.st_dev, lst.st_ino, lst.st_mtime_ns, lst.st_ctime_ns),
        (tgt.st_dev, tgt.st_ino),
        (bst.st_dev, bst.st_ino),
        str(classic), str(bridge),
    )


def ensure_bridge_symlink() -> None:
    """Keep LICENSE_PATH compat: license/license.lic -> licenses/bridge.lic."""
    global _bridge_link_ok
    bridge = bridge_lic_path()
    classic = Path(config.LICENSE_FILE)
    link_key = _bridge_link_key(classic, bridge)
    if link_key is not None and link_key == _bridge_link_ok:
        return
    classic.parent.mkdir(parents=True, exist_ok=True)
    if not bridge.exists():
        return
    try:
        if classic.is_symlink() or classic.exists():
            if classic.is_symlink() and os.path.realpath(classic) == os.path.realpath(bridge):
                _bridge_link_ok = link_key
                return
            if classic.exists() and not classic.is_symlink():
                # One-time migrate classic file into bridge if bridge missing was false —
                # if both exist as files, prefer bridge already written by deploy.
                pass
            classic.unlink()
        classic.symlink_to(os.path.relpath(bridge, start=classic.parent))
    except OSError as exc:
        # Fallback: copy bytes so Sparta still finds LICENSE_PATH
        try:
            classic.write_text(bridge.read_text(encoding="utf-8"), encoding="utf-8")
        except OSError:
            print(f"[LICENSE] bridge symlink failed: {exc}", flush=True)


def write_bridge_license(content: str) -> None:
    ensure_license_dirs()
    text = (content or "").strip()
    write_token_file(bridge_lic_path(), text)
    ensure_bridge_symlink()


def migrate_classic_to_bridge_if_needed() -> None:
    """On upgrade: move license/license.lic file into licenses/bridge.lic + symlink."""
    memo = snapshot_memo()
    if memo is not None and memo.get("bridge_ok"):
        return
    ensure_license_dirs()
    classic = Path(config.LICENSE_FILE)
    bridge = bridge_lic_path()
    if bridge.is_file():
        ensure_bridge_symlink()
        if memo is not None:
            memo["bridge_ok"] = True
        return
    if classic.is_file() and not classic.is_symlink():
        try:
            write_bridge_license(classic.read_text(encoding="utf-8"))
        except OSError:
            return


# Stat key of (licenses root, sites dir, the *.lic files kept) after the last
# clean pass. Creating, renaming or deleting an entry changes a directory's
# mtime, rewriting a kept sites/*.lic changes its own key: either re-runs it.
_legacy_clean_key: Optional[Tuple] = None


def _legacy_scan_key(root: Path, keep: Tuple) -> Optional[Tuple]:
    try:
        rst = os.stat(root)
        sst = os.stat(sites_dir())
        kept = tuple(
            (p, os.stat(p).st_ino, os.stat(p).st_mtime_ns, os.stat(p).st_ctime_ns)
            for p in keep
        )
    except OSError:
        return None
    return (
        str(root), (rst.st_ino, rst.st_mtime_ns, rst.st_ctime_ns),
        (sst.st_ino, sst.st_mtime_ns, sst.st_ctime_ns), kept,
    )


def remove_legacy_plaintext_components() -> None:
    """Delete old cleartext JSON component/site .lic files (not .dlic / bridge)."""
    global _legacy_clean_key
    root = licenses_root()
    prev = _legacy_clean_key
    if prev is not None and _legacy_scan_key(root, tuple(k[0] for k in prev[3])) == prev:
        return
    for name in ("node.lic", "sparta.lic", "athens.lic"):
        path = root / name
        if path.is_file():
            try:
                path.unlink()
            except OSError:
                pass
    # Old sites/*.lic that are JSON (not dorian.v2)
    if sites_dir().is_dir():
        for path in sites_dir().glob("*.lic"):
            try:
                raw = path.read_text(encoding="utf-8").strip()
            except OSError:
                continue
            if raw.startswith("{") or not is_dorian_v2_token(raw):
                try:
                    path.unlink()
                except OSError:
                    pass
    keep: List[str] = []
    if sites_dir().is_dir():
        keep = sorted(str(p) for p in sites_dir().glob("*.lic"))
    _legacy_clean_key = _legacy_scan_key(root, tuple(keep))


@dataclass(frozen=True)
class ComponentFileStatus:
    name: str
    state: str
    path: str
    present: bool
    detail: str = ""
    typ: str = ""
    kid: str = ""
    exp: int = 0
    key_source: str = ""


def component_path(name: str) -> Path:
    return components_dir() / f"{name}.dlic"


def site_file_path(site_id: int) -> Path:
    return sites_dir() / f"{int(site_id)}.dlic"


def install_signed_bundle(
    *,
    edge_token: str,
    components: Dict[str, str],
    bridge_license: str,
    machine_id: str = "",
) -> Tuple[VerifiedToken, Dict[str, ComponentFileStatus]]:
    """Verify and write edge + component .dlic files and classic bridge."""
    ensure_license_dirs()
    mid = machine_id or local_machine_id()
    edge = parse_and_verify(edge_token, expect_typ="edge", machine_id=mid)
    if not bridge_license or not str(bridge_license).strip():
        raise TokenError("bridge_license required for Sparta/Athens")

    statuses: Dict[str, ComponentFileStatus] = {}
    write_token_file(edge_dlic_path(), edge.raw)
    st, _, _ = timeline_state(edge.exp)
    statuses["edge"] = ComponentFileStatus(
        "edge", st, str(edge_dlic_path()), True, typ="edge", kid=edge.kid, exp=edge.exp
    )

    required = ["node"]
    if edge.allow_sparta:
        required.append("sparta")
    if edge.allow_athens:
        required.append("athens")

    written = set()
    for name in ("node", "sparta", "athens"):
        path = component_path(name)
        raw = (components or {}).get(name) or ""
        if name not in required:
            if path.exists():
                try:
                    path.unlink()
                except OSError:
                    pass
            statuses[name] = ComponentFileStatus(
                name, STATE_MISSING, str(path), False, "not entitled", typ=name
            )
            continue
        if not raw.strip():
            raise TokenError(f"missing component token: {name}")
        tok = parse_and_verify(raw, expect_typ=name, machine_id=mid)
        if tok.machine_id and edge.machine_id and tok.machine_id != edge.machine_id:
            raise TokenError(f"{name} mid mismatch vs edge")
        write_token_file(path, tok.raw)
        cst, _, _ = timeline_state(tok.exp)
        statuses[name] = ComponentFileStatus(
            name, cst, str(path), True, typ=name, kid=tok.kid, exp=tok.exp
        )
        written.add(name)

    for name in required:
        if name not in written:
            raise TokenError(f"component not installed: {name}")

    write_bridge_license(bridge_license)
    remove_legacy_plaintext_components()
    return edge, statuses


def install_site_token(site_id: int, token: str, machine_id: str = "") -> ComponentFileStatus:
    """Verify and write sites/<id>.dlic. Rejects unsigned JSON."""
    if isinstance(token, dict):
        raise TokenError("unsigned JSON site license rejected; send dorian.v2 token")
    if not is_dorian_v2_token(token):
        raise TokenError("site license must be a dorian.v2 token")
    ensure_license_dirs()
    mid = machine_id or local_machine_id()
    tok = parse_and_verify(token, expect_typ="site", machine_id=mid)
    if tok.site_id != int(site_id):
        raise TokenError("site_id mismatch vs token sid")
    path = site_file_path(site_id)
    write_token_file(path, tok.raw)
    # remove legacy plaintext sibling
    legacy = sites_dir() / f"{int(site_id)}.lic"
    if legacy.is_file():
        try:
            legacy.unlink()
        except OSError:
            pass
    st, _, _ = timeline_state(tok.exp)
    return ComponentFileStatus(
        f"site:{site_id}", st, str(path), True, typ="site", kid=tok.kid, exp=tok.exp
    )


def clear_component_files() -> None:
    """Remove signed component files (hard-fail). Keeps sites/ and bridge unless caller decides."""
    for name in ("node", "sparta", "athens"):
        path = component_path(name)
        if path.exists():
            try:
                path.unlink()
            except OSError:
                pass
    if edge_dlic_path().exists():
        try:
            edge_dlic_path().unlink()
        except OSError:
            pass


def list_site_license_ids() -> List[int]:
    memo = snapshot_memo()
    if memo is not None:
        hit = memo.get("site_ids")
        if hit is not None:
            return list(hit)
    ids = _list_site_license_ids()
    if memo is not None:
        memo["site_ids"] = tuple(ids)
    return ids


def _list_site_license_ids() -> List[int]:
    out: List[int] = []
    directory = sites_dir()
    if not directory.is_dir():
        return out
    for path in list(directory.glob("*.dlic")) + list(directory.glob("*.lic")):
        try:
            out.append(int(path.stem))
        except ValueError:
            continue
    return sorted(set(out))


def site_license_enforcement_active() -> bool:
    forced = getattr(config, "SITE_LICENSE_ENFORCE", None)
    if forced is True:
        return True
    if forced is False:
        return False
    return bool(list_site_license_ids())


# Signature verification is the expensive part of each license tick; cache it
# per file while the file (and the verify-key set) is unchanged. Only the
# signature/structure result is cached -- expiry is always re-evaluated against
# "now" by timeline_state() on every call.
_VERIFY_CACHE_MAX_AGE_SEC = 600
_VERIFY_CACHE_MAX_ENTRIES = 4096
_verify_cache: Dict[Tuple[str, str, str], Any] = {}
_verify_cache_lock = threading.Lock()


def _file_stat_sig(path: Path) -> Tuple:
    st = os.stat(path)
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def verify_token_file_cached(path: Path, *, expect_typ: str, machine_id: str = "") -> VerifiedToken:
    """parse_and_verify(read_token_file(path)) with a (path, stat, keys) cache.

    Raises TokenError (cached as well) or OSError (never cached).
    """
    key = (str(path), expect_typ, machine_id or "")
    stat_sig = _file_stat_sig(path)
    keys_sig = public_keys_signature()
    now = time.monotonic()
    with _verify_cache_lock:
        hit = _verify_cache.get(key)
    if (
        hit is not None
        and hit[0] == stat_sig
        and hit[1] == keys_sig
        and (now - hit[2]) < _VERIFY_CACHE_MAX_AGE_SEC
    ):
        result = hit[3]
        if isinstance(result, TokenError):
            raise result
        return result

    raw = read_token_file(path)
    try:
        result = parse_and_verify(raw, expect_typ=expect_typ, machine_id=machine_id)
    except TokenError as exc:
        result = exc
    with _verify_cache_lock:
        if len(_verify_cache) >= _VERIFY_CACHE_MAX_ENTRIES:
            _verify_cache.clear()
        _verify_cache[key] = (stat_sig, keys_sig, now, result)
    if isinstance(result, TokenError):
        raise result
    return result


def _evaluate_token_file(
    name: str,
    path: Path,
    *,
    expect_typ: str,
    machine_id: str = "",
) -> ComponentFileStatus:
    if not path.is_file():
        return ComponentFileStatus(name, STATE_MISSING, str(path), False, "file missing", typ=expect_typ)
    try:
        tok = verify_token_file_cached(path, expect_typ=expect_typ, machine_id=machine_id)
    except TokenError as exc:
        return ComponentFileStatus(
            name, STATE_MANIPULATED, str(path), True, str(exc), typ=expect_typ
        )
    except OSError as exc:
        return ComponentFileStatus(
            name, STATE_MANIPULATED, str(path), True, str(exc), typ=expect_typ
        )
    st, _, overdue = timeline_state(tok.exp)
    detail = f"overdue={overdue}d" if overdue else ""
    if tok.key_source == "prev":
        detail = (detail + " " if detail else "") + "verified with previous server key"
    return ComponentFileStatus(
        name, st, str(path), True, detail, typ=tok.typ, kid=tok.kid, exp=tok.exp,
        key_source=tok.key_source,
    )


def evaluate_site_license(site_id: int, machine_id: str = "") -> ComponentFileStatus:
    path = site_file_path(site_id)
    legacy = sites_dir() / f"{int(site_id)}.lic"
    if path.is_file():
        return _evaluate_token_file(
            f"site:{site_id}", path, expect_typ="site", machine_id=machine_id
        )
    # Legacy plaintext is not entitled under the new model.
    if legacy.is_file():
        return ComponentFileStatus(
            f"site:{site_id}",
            STATE_MANIPULATED,
            str(legacy),
            True,
            "unsigned legacy site license; redeploy dorian.v2",
            typ="site",
        )
    return ComponentFileStatus(
        f"site:{site_id}", STATE_MISSING, str(path), False, "file missing", typ="site"
    )


def site_is_entitled(site_id: int, machine_id: str = "") -> bool:
    status = evaluate_site_license(site_id, machine_id=machine_id)
    return status.state in (STATE_ACTIVE, STATE_PAST_DUE)


def remove_site_license(site_id: int) -> bool:
    ok = True
    for path in (site_file_path(site_id), sites_dir() / f"{int(site_id)}.lic"):
        if not path.exists():
            continue
        try:
            path.unlink()
        except OSError:
            ok = False
    return ok


# ent:* / license:site_entitlements projection: written only when the
# entitlement content changes, when any projected key went missing (Redis
# restart / flush / external delete), or at least every _PROJECTION_REFRESH_SEC.
_PROJECTION_REFRESH_SEC = 300
_projection_lock = threading.Lock()
_last_projection: Dict[str, Any] = {"sig": None, "at": 0.0}


def _projection_keys_present(rcli, entitled: List[int]) -> bool:
    keys = ["license:site_entitlements"] + [f"ent:{sid}" for sid in entitled]
    return int(rcli.exists(*keys) or 0) == len(keys)


def project_site_entitlements_to_redis(
    machine_id: str = "",
    *,
    _statuses_out: Optional[Dict[int, ComponentFileStatus]] = None,
) -> Dict[str, Any]:
    entitled: List[int] = []
    statuses: List[Dict[str, Any]] = []
    site_ids = list_site_license_ids()
    for site_id in site_ids:
        st = evaluate_site_license(site_id, machine_id=machine_id)
        if _statuses_out is not None:
            _statuses_out[site_id] = st
        statuses.append({
            "site_id": site_id,
            "state": st.state,
            "path": st.path,
            "detail": st.detail,
            "typ": st.typ,
            "kid": st.kid,
            "exp": st.exp,
        })
        if st.state in (STATE_ACTIVE, STATE_PAST_DUE):
            entitled.append(site_id)

    meta = {
        "updated_at": _iso_now(),
        "enforcement": site_license_enforcement_active(),
        "entitled_site_ids": entitled,
        "sites": statuses,
    }
    try:
        from core.redis_client import RedisClient

        rcli = RedisClient.get_client()
        sig = json.dumps(
            [meta["enforcement"], entitled, statuses, site_ids], sort_keys=True
        )
        with _projection_lock:
            now = time.monotonic()
            if (
                _last_projection["sig"] == sig
                and (now - _last_projection["at"]) < _PROJECTION_REFRESH_SEC
                and _projection_keys_present(rcli, entitled)
            ):
                return meta
            pipe = rcli.pipeline(transaction=False)
            pipe.set("license:site_entitlements", json.dumps(meta))
            for site_id in entitled:
                pipe.set(f"ent:{site_id}", json.dumps({
                    "site_id": site_id,
                    "state": STATE_ACTIVE,
                    "updated_at": meta["updated_at"],
                }))
            for site_id in site_ids:
                if site_id not in entitled:
                    pipe.delete(f"ent:{site_id}")
            _last_projection["sig"] = None
            pipe.execute()
            _last_projection["sig"] = sig
            _last_projection["at"] = now
    except Exception as exc:
        meta["redis_error"] = str(exc)
    return meta


# Expired/manipulated sites whose L7 config was already deleted: site_id ->
# monotonic time of the last full delete_site_config(). While none of the
# site's fixed keys reappear, the full delete (SCAN domain:* + waf:* and
# acl/ssl/shield PUBLISH fan-out) is not repeated every tick; it is still
# re-run at least every _RECONCILE_REFRESH_SEC.
_RECONCILE_REFRESH_SEC = 600
_reconciled_sites: Dict[int, Any] = {}
_reconcile_lock = threading.Lock()


def _site_config_keys_present(rcli, site_id: int) -> bool:
    from core.redis_client import RedisClient

    keys = [f"site:{site_id}:domain"]
    keys += [f"waf:{site_id}:{rt}" for rt in RedisClient.WAF_RULE_TYPES]
    for prefix in ("cache", "listening", "upstreamservers",
                   RedisClient.ORIGINROUTES_PREFIX, "compress", "ssl", "shield"):
        keys.append(f"{prefix}:{site_id}")
    return int(rcli.exists(*keys) or 0) > 0


def reconcile_expired_sites(
    machine_id: str = "",
    *,
    statuses: Optional[Dict[int, ComponentFileStatus]] = None,
) -> List[int]:
    removed: List[int] = []
    if not site_license_enforcement_active():
        return removed
    try:
        from core.redis_client import RedisClient
    except Exception:
        return removed

    with _reconcile_lock:
        seen = set()
        for site_id in list_site_license_ids():
            st = (statuses or {}).get(site_id)
            if st is None:
                st = evaluate_site_license(site_id, machine_id=machine_id)
            if st.state not in (STATE_EXPIRED, STATE_MANIPULATED):
                continue
            seen.add(site_id)
            last = _reconciled_sites.get(site_id)
            if last is not None and (time.monotonic() - last) < _RECONCILE_REFRESH_SEC:
                try:
                    if not _site_config_keys_present(RedisClient.get_client(), site_id):
                        removed.append(site_id)
                        continue
                except Exception:
                    pass
            domain = ""
            try:
                rcli = RedisClient.get_client()
                raw = rcli.get(f"site:{site_id}:domain")
                if raw:
                    domain = raw.decode() if isinstance(raw, bytes) else str(raw)
            except Exception:
                domain = ""
            ok, _ = RedisClient.delete_site_config(site_id, domain)
            if ok:
                removed.append(site_id)
                _reconciled_sites[site_id] = time.monotonic()
            else:
                _reconciled_sites.pop(site_id, None)
        for site_id in list(_reconciled_sites):
            if site_id not in seen:
                _reconciled_sites.pop(site_id, None)
    return removed


def site_token_report(site_ids: List[int], machine_id: str = "") -> Tuple[List[int], List[int]]:
    """(site ids whose token fails verification, site ids verified only by the previous PEM)."""
    failures: List[int] = []
    prev_key: List[int] = []
    for site_id in site_ids:
        try:
            st = evaluate_site_license(site_id, machine_id=machine_id)
        except Exception:
            failures.append(site_id)
            continue
        if st.present and st.state == STATE_MANIPULATED:
            failures.append(site_id)
        elif st.key_source == "prev":
            prev_key.append(site_id)
    return failures, prev_key


def read_edge_token(machine_id: str = "") -> Optional[VerifiedToken]:
    path = edge_dlic_path()
    if not path.is_file():
        return None
    try:
        return verify_token_file_cached(
            path, expect_typ="edge", machine_id=machine_id or local_machine_id()
        )
    except TokenError:
        return None


def component_status_snapshot(
    *,
    allow_sparta: bool,
    allow_athens: bool,
    edge_state: str,
    machine_id: str = "",
) -> Dict[str, Any]:
    mid = machine_id or local_machine_id()
    out: Dict[str, Any] = {"root": str(licenses_root()), "format": "dorian.v2", "files": {}}
    edge_st = _evaluate_token_file("edge", edge_dlic_path(), expect_typ="edge", machine_id=mid)
    out["files"]["edge"] = {
        "state": edge_st.state,
        "present": edge_st.present,
        "required": True,
        "typ": edge_st.typ,
        "kid": edge_st.kid,
        "exp": edge_st.exp,
        "detail": edge_st.detail,
        "path": edge_st.path,
    }
    for name, required in (
        ("node", True),
        ("sparta", allow_sparta),
        ("athens", allow_athens),
    ):
        st = _evaluate_token_file(name, component_path(name), expect_typ=name, machine_id=mid)
        if not required and not st.present:
            out["files"][name] = {
                "state": STATE_MISSING,
                "present": False,
                "required": False,
                "typ": name,
            }
            continue
        out["files"][name] = {
            "state": st.state if st.present else (STATE_MISSING if required else STATE_MISSING),
            "present": st.present,
            "required": required,
            "typ": st.typ or name,
            "kid": st.kid,
            "exp": st.exp,
            "detail": st.detail,
            "path": st.path,
        }
    site_ids = list_site_license_ids()
    failures, prev_key = site_token_report(site_ids, machine_id=mid)
    out["sites"] = {
        "count": len(site_ids),
        "ids": site_ids,
        "enforcement": site_license_enforcement_active(),
        # Present tokens that no verify key (current or previous PEM) accepts.
        "token_failures": failures,
        # Tokens only the previous PEM still accepts (panel should resend).
        "prev_key": prev_key,
    }
    out["bridge"] = {
        "path": str(bridge_lic_path()),
        "present": bridge_lic_path().is_file(),
    }
    out["edge_state_hint"] = edge_state
    return out


# Back-compat name used by older license_check materialize path.
def materialize_from_edge_license(**_kwargs) -> Dict[str, ComponentFileStatus]:
    """No longer derives plaintext JSON. Cleans legacy files only."""
    ensure_license_dirs()
    migrate_classic_to_bridge_if_needed()
    remove_legacy_plaintext_components()
    return {}
