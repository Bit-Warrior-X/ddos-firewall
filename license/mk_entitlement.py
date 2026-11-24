#!/usr/bin/env python3
"""Mint dorian.v2 entitlement tokens for panel / license-server reference.

Example:
  python3 license/mk_entitlement.py \\
    --key license/server_private_key.pem \\
    --typ edge \\
    --machine-id 25e0c1... \\
    --license-type unified \\
    --exp-unix 1796000000 \\
    --allow-sparta --allow-athens
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "api_parser"))

from core.license_token import mint_token  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="Mint a dorian.v2 entitlement token")
    ap.add_argument("--key", required=True, help="platform RSA private key PEM")
    ap.add_argument("--typ", required=True, choices=["edge", "node", "sparta", "athens", "site"])
    ap.add_argument("--machine-id", default="", help="machine_id (mid)")
    ap.add_argument("--license-type", default="", help="l4|l7|unified|trial")
    ap.add_argument("--exp-unix", type=int, default=0, help="expiry unix seconds")
    ap.add_argument("--duration-days", type=int, default=0, help="exp = now + days (if exp-unix unset)")
    ap.add_argument("--kid", default="platform-1")
    ap.add_argument("--jti", default="")
    ap.add_argument("--fid", type=int, default=0)
    ap.add_argument("--allow-sparta", action="store_true")
    ap.add_argument("--allow-athens", action="store_true")
    ap.add_argument("--site-id", type=int, default=0)
    ap.add_argument("--site-kind", default="SITE_OWN", choices=["SITE_OWN", "SITE_PLATFORM"])
    ap.add_argument("--out", default="", help="write token to file")
    args = ap.parse_args()

    now = int(time.time())
    exp = int(args.exp_unix) if args.exp_unix else 0
    if exp <= 0:
        if args.duration_days <= 0:
            print("error: provide --exp-unix or --duration-days", file=sys.stderr)
            return 2
        exp = now + int(args.duration_days) * 86400

    claims = {
        "iss": "dorian",
        "iat": now,
        "nbf": now,
        "exp": exp,
    }
    if args.jti:
        claims["jti"] = args.jti
    if args.machine_id:
        claims["mid"] = args.machine_id
    if args.fid:
        claims["fid"] = int(args.fid)

    typ = args.typ
    if typ in ("edge", "node"):
        lt = (args.license_type or "").strip().lower()
        if lt not in ("l4", "l7", "unified", "trial"):
            print("error: --license-type required for edge/node", file=sys.stderr)
            return 2
        if not args.machine_id:
            print("error: --machine-id required", file=sys.stderr)
            return 2
        claims["lt"] = lt
        allow_s = args.allow_sparta or lt in ("l4", "unified", "trial")
        allow_a = args.allow_athens or lt in ("l7", "unified", "trial")
        claims["allow_sparta"] = bool(allow_s)
        claims["allow_athens"] = bool(allow_a)
    elif typ in ("sparta", "athens"):
        if not args.machine_id:
            print("error: --machine-id required", file=sys.stderr)
            return 2
        if args.license_type:
            claims["lt"] = args.license_type.strip().lower()
    elif typ == "site":
        if args.site_id <= 0:
            print("error: --site-id required", file=sys.stderr)
            return 2
        claims["sid"] = int(args.site_id)
        claims["lk"] = args.site_kind
        if args.site_kind == "SITE_OWN" and not args.machine_id:
            print("error: --machine-id required for SITE_OWN", file=sys.stderr)
            return 2

    token = mint_token(
        typ=typ,
        claims=claims,
        private_key_path=args.key,
        kid=args.kid,
    )
    if args.out:
        Path(args.out).write_text(token + "\n", encoding="utf-8")
        print(args.out)
    else:
        print(token)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
