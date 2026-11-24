# Panel work for edge order-driven licensing (dorian.v2)

Status: **signed entitlement model** — panel mints opaque `dorian.v2` tokens; classic `license.lic` is only a temporary Sparta/Athens bridge.  
Wire format: [DORIAN_V2_SPEC.md](DORIAN_V2_SPEC.md)  
Edge layout: [EDGE_COMPONENT_LICENSES.md](EDGE_COMPONENT_LICENSES.md)  
Reference mint: `license/mk_entitlement.py`

---

## 1. What the edge expects

| Artifact | Who signs | On disk |
|---|---|---|
| `edge.dlic` + `components/*.dlic` + `sites/*.dlic` | License server (platform RSA) | `/usr/local/share/dorian/licenses/` |
| `bridge.lic` (classic RSA body) | License server (existing mklicense) | same tree; `license/license.lic` → symlink |
| Agent `token` / `machine_id` | Edge local | `/usr/local/share/dorian/license/` (not entitlements) |

**Rule:** unsigned JSON entitlement objects are **rejected** (`400`). Forging requires the platform private key.

---

## 2. Mint checklist (license server)

On **order approve**, **renew**, **L4→Unified**, **site place/renew**:

1. Read edge `machine_id`.
2. Set `exp` = DB `current_period_end` (unix). **Do not** add 14 days (edge applies grace).
3. Mint with the **same RSA private key** that signs that edge’s classic bridge
   (`kid` e.g. `platform-1`; after cutover: single platform key):
   - always: `typ=edge`, `typ=node` (`lt`, `allow_sparta`, `allow_athens`, `mid`)
   - if L4/unified/trial: `typ=sparta`
   - if L7/unified/trial: `typ=athens`
   - per site: `typ=site` (`sid`, `lk=SITE_OWN|SITE_PLATFORM`, `mid` for SITE_OWN)
4. Dual-mint classic **bridge** with same `machine_id` / `license_type` / period (existing classic format).

Reference:

```bash
python3 license/mk_entitlement.py \
  --key /path/to/server_private_key.pem \
  --typ edge \
  --machine-id "$MID" \
  --license-type unified \
  --exp-unix "$EXP" \
  --allow-sparta --allow-athens
```

---

## 3. Deploy APIs

### 3.1 Edge / renew / L4 upgrade — preferred

```http
POST http://{edge}:5000/API/license/deploy
Content-Type: application/json

{
  "token": "<edge agent token>",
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

Omit `sparta` / `athens` keys only when that layer is not entitled (edge must not send empty required tokens).

Success: Angelos verifies all signatures, writes the tree, starts/stops Sparta/Athens, reports state.

### 3.2 Legacy classic-only (migration)

```json
{ "token": "...", "license": "<classic body>", "license_encoding": "plain" }
```

Writes **bridge only**. Does not create plaintext component JSON. Panel should move to §3.1 promptly.

### 3.3 Site place / renew

```http
POST http://{edge}:5000/API/license/sites
{
  "token": "<edge agent token>",
  "site_id": 4,
  "format": "dorian.v2",
  "license": "dorian.v2...."
}
```

Then push L7 config with existing `l7_update_site`.

### 3.4 Site cancel / move off edge

```
1. DELETE /API/license/sites/{site_id}     # removes .dlic only
2. POST  /API/L7/l7_delete_site           # drops Redis/Athens config
```

Do **not** expect license DELETE to wipe traffic config.

---

## 4. Suggested call order

### New edge from order approve

```
1. Create edge; mint dorian.v2 edge/node/(sparta|athens) + classic bridge
2. Install/upgrade edge payload if needed
3. POST /API/license/deploy  { format: dorian.v2, ... }
4. Push L4/L7 config as today
```

### Place site

```
1. Mint site token; POST /API/license/sites { format: dorian.v2, license: token }
2. POST /API/L7/l7_update_site
```

### Renew edge

```
1. Remint edge/components + bridge with new exp
2. POST /API/license/deploy
```

### Renew site only

```
1. Remint site token; POST /API/license/sites
```

---

## 5. Honour edge HTTP codes

| Code | Meaning |
|---|---|
| **423** | Config locked (expired after grace / bad license) |
| **403** | L4/L7 not allowed for license type |
| **402** | Site not entitled while enforcement is on |
| **400** | Bad/unsigned token, verify failure |

---

## 6. Expiry contract

| Source | Meaning |
|---|---|
| Panel `current_period_end` | Paid period end |
| Token / bridge `exp` | **Must equal** period end |
| Edge `past_due` | exp … exp+14d |
| Edge `expired` (freeze) | after exp+14d |

---

## 7. Key rollout

| Phase | Panel | Edge |
|---|---|---|
| Now | Mint dorian.v2 + classic bridge; deploy §3.1 | Verify with embedded pubkey (`dual` OK) |
| After fleet on this Angelos | Stop unsigned site JSON entirely | Prefer `DORIAN_LICENSE_KEY_MODE=embedded` |
| Later | — | Sparta/Athens verify v2 natively; drop bridge |

**Order:** upgrade Angelos first, then switch panel mint/deploy.

---

## 8. Alarms / reports

Consume `report_license`: `active` / `past_due` / `expired` / `manipulated` / `clock_rollback`.  
`/API/license/status` includes per-file `typ`, `kid`, `exp`, `state` under `components.files`.
