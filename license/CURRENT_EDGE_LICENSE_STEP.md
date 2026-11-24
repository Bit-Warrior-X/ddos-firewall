# Current step — signed dorian.v2 rollout

Status: **edge implements dorian.v2 verify + unified `licenses/` tree**; panel must mint/deploy signed bundles  
Spec: [DORIAN_V2_SPEC.md](DORIAN_V2_SPEC.md)  
Panel checklist: [PANEL_EDGE_LICENSE_INTEGRATION.md](PANEL_EDGE_LICENSE_INTEGRATION.md)

---

## 1. Goal

1. Every entitlement on disk is a platform-signed opaque `dorian.v2` token (`.dlic`)
2. Single tree under `/usr/local/share/dorian/licenses/` (+ `license/` for token/machine_id + bridge symlink)
3. Classic `bridge.lic` remains only for Sparta/Athens until native v2
4. Unsigned site JSON rejected

**Not in this step:** Ed25519, Sparta/Athens native v2 parsers, drop bridge.

---

## 2. Already done (edge)

| Item | Behaviour |
|---|---|
| `dorian.v2` verify | RS256, embedded/dual pubkey |
| Layout | `edge.dlic`, `components/*.dlic`, `sites/*.dlic`, `bridge.lic` |
| Deploy API | `format=dorian.v2` bundle + bridge; legacy classic-only writes bridge |
| Sites API | signed token only; JSON → 400 |
| DELETE site | removes `.dlic` only |
| install.sh | migrates classic → bridge symlink; drops plaintext JSON components |
| Timeline / freeze / hard-stop | unchanged |

---

## 3. Needed now (panel + ops)

| # | Owner | Task |
|---|---|---|
| P1 | License server | Mint edge/node/sparta/athens/site tokens (`mk_entitlement.py` reference) |
| P2 | Panel | `POST /API/license/deploy` with `format=dorian.v2` + `bridge_license` |
| P3 | Panel | Site place uses signed token; stop unsigned JSON |
| E1 | Ops | Fleet Angelos payload with this tree; then cut PEM dual-run later |

Acceptance: deploy v2 bundle → opaque `.dlic` on disk; tamper → manipulated; unsigned site → 400; Sparta/Athens still start via bridge.

---

## 4. Next step

Native dorian.v2 in Sparta/Athens → remove `bridge.lic`. Platform-key `embedded`-only after fleet green.
