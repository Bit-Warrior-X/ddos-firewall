# Edge component licenses — Angelos, Sparta, Athens

Status: **dorian.v2 signed entitlements** (Nov 2026)  
Panel contract: [PANEL_EDGE_LICENSE_INTEGRATION.md](PANEL_EDGE_LICENSE_INTEGRATION.md)  
Wire format: [DORIAN_V2_SPEC.md](DORIAN_V2_SPEC.md)  
Commercial model: [LICENSE_LOGIC.md](LICENSE_LOGIC.md)

---

## 1. Premise

One edge keeps **platform-signed** entitlement files. Angelos verifies signatures; Sparta/Athens still consume a classic **bridge** file until native v2 lands in C/ngx.

Cleartext JSON `node.lic` / `sites/*.lic` are **obsolete** and removed on upgrade.

---

## 2. Layout

```
/usr/local/share/dorian/licenses/
  edge.dlic                 # signed edge entitlement
  bridge.lic                # classic RSA body (temporary dataplane bridge)
  components/
    node.dlic
    sparta.dlic             # if L4/unified/trial
    athens.dlic             # if L7/unified/trial
  sites/
    <site_id>.dlic
/usr/local/share/dorian/license/
  license.lic -> ../licenses/bridge.lic
  machine_id, token, edge_clock_state
```

Permissions: directories `0700`, entitlement files `0600`.

| File | Bound to | Read by | Meaning |
|---|---|---|---|
| `edge.dlic` | `mid` | Angelos | Host may run Dorian; `lt` / allows |
| `components/node.dlic` | `mid` | Angelos | Node grant (must match edge) |
| `components/sparta.dlic` | `mid` | Angelos | L4 entitled |
| `components/athens.dlic` | `mid` | Angelos | L7 entitled |
| `sites/<id>.dlic` | `sid` (+ `mid` for SITE_OWN) | Angelos | Site may be served |
| `bridge.lic` | classic RSA | Sparta / Athens / Angelos native | Dataplane bridge only |

---

## 3. Angelos duties

1. Verify every `.dlic` (RS256, embedded pubkey / dual PEM).
2. Reject unsigned site JSON (`400`).
3. Start Sparta only if bridge + edge allow L4; Athens only if L7.
4. Project site entitlements to Redis when enforcement is on (any site `.dlic` present).
5. Report `active` / `past_due` / `expired` / `manipulated` / `clock_rollback`.
6. Apply deploy immediately (`apply_license_now`).

---

## 4. Timeline

Unchanged: `active` → `past_due` (0–14d after `exp`) → `expired` freeze (423). Hard-stop on manipulated / clock rollback.

---

## 5. Migration

1. `install.sh` moves classic `license/license.lic` → `licenses/bridge.lic` + symlink.
2. Deletes legacy plaintext `licenses/{node,sparta,athens}.lic`.
3. Panel switches to `format=dorian.v2` deploy bundles.
4. Later: dataplane verifies v2; drop `bridge.lic`.
