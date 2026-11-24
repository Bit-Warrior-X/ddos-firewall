# dorian.v2 entitlement token spec

Status: edge + panel contract (Nov 2026)  
Implementations: Angelos `api_parser/core/license_token.py`, reference mint `license/mk_entitlement.py`

---

## 1. Wire format

One line, JWT-shaped:

```
dorian.v2.<base64url(header)>.<base64url(payload)>.<base64url(signature)>
```

- `base64url` = URL-safe Base64 **without** padding.
- Signing input = `base64url(header) + "." + base64url(payload)` (UTF-8 bytes).
- Algorithm: **RS256** (RSA PKCS#1 v1.5 + SHA-256) with the Dorian platform private key.
- Files on disk use the `.dlic` suffix and mode `0600`.

### Header JSON

```json
{"alg":"RS256","typ":"edge|node|sparta|athens|site","kid":"platform-1","v":2}
```

| Field | Required | Notes |
|---|---|---|
| `alg` | yes | must be `RS256` |
| `typ` | yes | token kind |
| `kid` | yes | key id for rotation |
| `v` | yes | must be `2` |

### Common payload claims

| Claim | Type | Required | Meaning |
|---|---|---|---|
| `iss` | string | yes | must be `dorian` |
| `iat` | int | yes | issued-at unix seconds |
| `nbf` | int | yes | not-before unix seconds |
| `exp` | int | yes | expiry = paid period end (no +14) |
| `jti` | string | yes | unique id |
| `mid` | string | see below | machine_id hex |
| `lt` | string | edge/node | `l4` \| `l7` \| `unified` \| `trial` |
| `fid` | int | optional | feature bitset (classic parity) |

### Type-specific claims

| `typ` | Extra claims |
|---|---|
| `edge` / `node` | `allow_sparta` (bool), `allow_athens` (bool); `mid` required |
| `sparta` / `athens` | `mid` required; must match edge `lt` entitlements |
| `site` | `sid` (int site_id), `lk` (`SITE_OWN` \| `SITE_PLATFORM`); `mid` required for `SITE_OWN` |

Edge grace after `exp` is applied on the edge (+14 days → `past_due`, then freeze). Do **not** bake grace into `exp`.

---

## 2. On-disk layout

```
/usr/local/share/dorian/licenses/
  edge.dlic
  bridge.lic                 # classic RSA license.lic body (Sparta/Athens bridge)
  components/
    node.dlic
    sparta.dlic              # if L4/unified/trial
    athens.dlic              # if L7/unified/trial
  sites/
    <site_id>.dlic
/usr/local/share/dorian/license/
  license.lic -> ../licenses/bridge.lic
  machine_id, token, edge_clock_state
```

---

## 3. Panel mint + deploy

### Mint

For each order approve / renew / L4→Unified / site place:

1. Mint `edge` + `node` tokens (and `sparta` / `athens` as entitled) with the
   **same RSA private key** that signs that edge’s classic bridge.
2. Mint classic **bridge** with same `machine_id`, `license_type`, and period end (existing `mklicense`).
3. Mint per-site `site` tokens when placing/renewing sites.
4. `exp` = paid period end (no +14); edge applies grace itself.

Reference CLI (ops / license-server port):

```bash
python3 license/mk_entitlement.py \
  --key /path/to/signing_private_key.pem \
  --typ edge \
  --machine-id <mid> \
  --license-type unified \
  --exp-unix <period_end_unix> \
  --allow-sparta --allow-athens
```

### Deploy edge bundle

```http
POST /API/license/deploy
{
  "token": "<agent>",
  "format": "dorian.v2",
  "edge": "dorian.v2....",
  "components": {
    "node": "dorian.v2....",
    "sparta": "dorian.v2....",
    "athens": "dorian.v2...."
  },
  "bridge_license": "<classic license.lic body>",
  "bridge_license_encoding": "plain"
}
```

### Deploy site

```http
POST /API/license/sites
{
  "token": "<agent>",
  "site_id": 4,
  "format": "dorian.v2",
  "license": "dorian.v2...."
}
```

Unsigned JSON entitlement objects are rejected (`400`).

Legacy classic-only deploy (`license` field without `format=dorian.v2`) remains accepted during migration: writes bridge only; does **not** invent plaintext component JSON.

---

## 4. Verification rules (edge)

1. Parse `dorian.v2` parts; reject wrong prefix / alg / v.
2. Verify RS256 with embedded platform pubkey (dual PEM fallback).
3. Check `nbf`/`exp` with small clock skew; map overdue into past_due/expired using grace.
4. `mid` must match local machine when present/required.
5. Component tokens must agree with edge `allow_*` / `lt`.
6. Tampered signature → `manipulated`.
