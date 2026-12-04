# core/component_licenses.py
"""Multi-file edge licenses (dorian.v2 .dlic + classic bridge.lic).

See license/DORIAN_V2_SPEC.md and EDGE_COMPONENT_LICENSES.md.
"""
from __future__ import annotations

import json
import os
import tempfile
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
    timeline_state,
)

STATE_ACTIVE = "active"
STATE_PAST_DUE = "past_due"
STATE_EXPIRED = "expired"
STATE_MISSING = "missing"
STATE_MANIPULATED = "manipulated"


def licenses_root() -> Path:
    return Path(getattr(config, "COMPONENT_LICENSES_DIR", "/usr/local/share/dorian/licenses"))


def components_dir() -> Path:
    return licenses_root() / "components"


def sites_dir() -> Path:
    return licenses_root() / "sites"


def edge_dlic_path() -> Path:
    return licenses_root() / "edge.dlic"


def bridge_lic_path() -> Path:
    return Path(getattr(config, "BRIDGE_LICENSE_FILE", str(licenses_root() / "bridge.lic")))


def _iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ensure_license_dirs() -> None:
    root = licenses_root()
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


def ensure_bridge_symlink() -> None:
    """Keep LICENSE_PATH compat: license/license.lic -> licenses/bridge.lic."""
    bridge = bridge_lic_path()
    classic = Path(config.LICENSE_FILE)
    classic.parent.mkdir(parents=True, exist_ok=True)
    if not bridge.exists():
        return
    try:
        if classic.is_symlink() or classic.exists():
            if classic.is_symlink() and os.path.realpath(classic) == os.path.realpath(bridge):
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
    ensure_license_dirs()
    classic = Path(config.LICENSE_FILE)
    bridge = bridge_lic_path()
    if bridge.is_file():
        ensure_bridge_symlink()
        return
    if classic.is_file() and not classic.is_symlink():
        try:
            write_bridge_license(classic.read_text(encoding="utf-8"))
        except OSError:
            return


def remove_legacy_plaintext_components() -> None:
    """Delete old cleartext JSON component/site .lic files (not .dlic / bridge)."""
    root = licenses_root()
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
        raw = read_token_file(path)
        tok = parse_and_verify(raw, expect_typ=expect_typ, machine_id=machine_id)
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
    return ComponentFileStatus(
        name, st, str(path), True, detail, typ=tok.typ, kid=tok.kid, exp=tok.exp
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


def project_site_entitlements_to_redis(machine_id: str = "") -> Dict[str, Any]:
    entitled: List[int] = []
    statuses: List[Dict[str, Any]] = []
    for site_id in list_site_license_ids():
        st = evaluate_site_license(site_id, machine_id=machine_id)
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
        rcli.set("license:site_entitlements", json.dumps(meta))
        for site_id in entitled:
            rcli.set(f"ent:{site_id}", json.dumps({
                "site_id": site_id,
                "state": STATE_ACTIVE,
                "updated_at": meta["updated_at"],
            }))
        for site_id in list_site_license_ids():
            if site_id not in entitled:
                rcli.delete(f"ent:{site_id}")
    except Exception as exc:
        meta["redis_error"] = str(exc)
    return meta


def reconcile_expired_sites(machine_id: str = "") -> List[int]:
    removed: List[int] = []
    if not site_license_enforcement_active():
        return removed
    try:
        from core.redis_client import RedisClient
    except Exception:
        return removed

    for site_id in list_site_license_ids():
        st = evaluate_site_license(site_id, machine_id=machine_id)
        if st.state not in (STATE_EXPIRED, STATE_MANIPULATED):
            continue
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
    return removed


def read_edge_token(machine_id: str = "") -> Optional[VerifiedToken]:
    path = edge_dlic_path()
    if not path.is_file():
        return None
    try:
        return parse_and_verify(
            read_token_file(path), expect_typ="edge", machine_id=machine_id or local_machine_id()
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
    out["sites"] = {
        "count": len(site_ids),
        "ids": site_ids,
        "enforcement": site_license_enforcement_active(),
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
