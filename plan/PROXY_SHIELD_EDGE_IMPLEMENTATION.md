# Proxy Shield — Edge Implementation Guide

**Audience:** Angelos / Athens / Sparta engineers  
**Status:** Panel is done (settings + UI + ingest endpoints). This doc is what the edge must implement so those settings enforce live traffic.  
**Related:** [PROXY_SHIELD_EDGE_BACKLOG.md](PROXY_SHIELD_EDGE_BACKLOG.md), panel APIs under `/sites/{id}/shield/*`

---

## 1. Goal

Viewers hit the **proxy (edge)**, not the Xtream/XUI origin. For each site, the panel stores a Shield config. The edge must:

1. **Receive** that config from the panel (via Angelos).
2. **Enforce** it in Athens (L7) and where relevant Sparta (L4 / shared blocklists).
3. **Report** detections back to the panel (`/report_*`).

```text
Viewer → Athens (rules, sharing, filters, decisions)
              ↓ clean
         Xtream / XUI origin

Panel ──push──► Angelos ──apply──► Athens / Sparta
Panel ◄─report─ Angelos ◄─events── Athens
```

---

## 2. Who owns what

| Component | Responsibility |
|---|---|
| **Angelos** | Accept Shield push APIs; store per-site shield JSON; reload Athens/OpenResty modules; authenticate report posts with edge `token`; sync shared bad-IP feeds to Redis/XDP where needed |
| **Athens (OpenResty)** | Request pipeline: access mode, filters, traps, rate/stream limits, sharing, MAC scan, smart score, ASN/nettype, decision logging, closed-user gate |
| **Sparta / XDP** | Optional escalation for auto-bans; apply fleet Spamhaus/FireHOL drops at L4; keep existing flood defense (Firewall chip) |
| **Panel (done)** | CRUD settings, UI, ingest receivers, CLI, backups |

Reuse first: existing WAF push (`l7_update_*`), L7 Guard / `resty.l7_attack`, temporary blacklist, GEO. Prefer **extending** those over parallel engines.

---

## 3. Config push (Angelos must add)

Panel does **not** push Shield yet (stubbed). Angelos should add:

### 3.1 Suggested endpoint

```http
POST /API/L7/l7_update_shield
Authorization / agent token as today
```

Body (camelCase matches panel JSON):

```json
{
  "site_id": 42,
  "domain": "cdn.example.com",
  "settings": { /* ShieldSettings — see §4 */ },
  "filters": [
    {
      "id": 1,
      "name": "ua regex",
      "enabled": true,
      "dryRun": true,
      "matchField": "user_agent",
      "matchOp": "regex",
      "matchValue": "(?i)curl|wget",
      "description": ""
    }
  ],
  "user_blocks": [
    { "username": "baduser", "permanent": true, "reason": "manual", "expiresAt": null }
  ],
  "closed_users": [
    { "username": "shared1", "status": "closed", "opensAt": "2026-11-27T12:00:00Z" }
  ]
}
```

Also accept on full site push (`l7_update_site`) as nested `shield: { ... }` so one reload applies everything.

### 3.2 Panel follow-up (after Angelos accepts)

Wire `dorian-back-end` `l7_site_push.go` to call `l7_update_shield` on Shield save / filter / user-block / reopen. Until then, edge can poll or use a temporary Angelos admin import for testing.

### 3.3 Reload semantics

- Prefer **shared dict / worker update** without dropping open streams (deck: changes without downtime).
- Closed-user and user-block lists must update within seconds (same class as temp blacklist).

---

## 4. Settings schema (authoritative)

From panel `shield_settings.settings_json`:

| Field | Type | Default | Edge action |
|---|---|---|---|
| `tier` | `full` \| `limited` | `full` | Enforcement is the same; tier only gates panel UI. Edge may ignore. |
| `attackMode` | `off` \| `auto` \| `always` | `auto` | Map to L7 attack / Guard — see §5.1 |
| `attackThresholdRpm` | int | `3000` | Auto threshold (req/min site or edge) |
| `attackMultiple` | float | `5` | Auto when traffic ≥ N× baseline |
| `whitelistOnly` | bool | false | Only whitelist IPs pass; others 444/403 |
| `maintenanceMode` | bool | false | Non-whitelist → 503 + `maintenanceMessage` |
| `maintenanceMessage` | string | … | 503 body / JSON message |
| `apiLimitPerIpMinute` | int | `120` | API/sign-in style paths per IP / min |
| `concurrentStreamsPerIp` | int | `3` | Max concurrent media connections / IP |
| `concurrentStreamsPerUser` | int | `3` | Max concurrent / Xtream username |
| `autoBanHits` | int | `30` | Hits on limit in window → ban |
| `autoBanWindowMinutes` | int | `5` | |
| `autoBanDurationMinutes` | int | `60` | Temp ban TTL |
| `sharingEnabled` | bool | true | Enable sharing detector |
| `sharingAlertIps` / `sharingAlertProviders` | int | 3 / 2 | Alert threshold / hour |
| `sharingCloseIps` / `sharingCloseProviders` | int | 5 / 3 | Close threshold / hour |
| `sharingCloseHours` | int | 24 | Close duration |
| `sharingMaxReopen` | int | 2 | Panel-side; edge treats `status=permanent` as forever |
| `sharingWindowMinutes` | int | 60 | Sliding window |
| `macScanEnabled` | bool | true | MAG/Stalker MAC flood |
| `macScanLimit` | int | 10 | Distinct MACs / window |
| `macScanWindowSeconds` | int | 60 | |
| `macScanBanMinutes` | int | 120 | Temp ban |
| `smartMode` | `off` \| `monitor` \| `on` | `monitor` | IP score engine |
| `blockVpn` / `blockTor` / `blockDatacenter` | bool | false | Nettype deny |
| `asnAllow` / `asnDeny` | string[] | [] | ASN allow/deny (e.g. `AS64500`) |
| `denyDirectIp` | bool | false | Host is literal IP → 444 |
| `scanTrapEnabled` | bool | true | Trap paths |
| `scanTrapBanMinutes` | int | 120 | Ban on trap hit |

**Filters** (`shield_request_filters`): `matchField` ∈ `user_agent|referrer|path|query|method|empty_ua`; `matchOp` ∈ `regex|equals|contains|empty`; `dryRun` → log only.

---

## 5. Runtime engines to build (Athens)

Suggested request phases (early → late). On refuse: close with **444** (or 503 for maintenance), write decision, optionally temp-ban.

### 5.1 Attack mode — **extend existing**

Map onto `resty.l7_guard` / `resty.l7_attack` (already reported via `report_l7_attack`):

| Mode | Behaviour |
|---|---|
| `off` | Disable attack detect / keep normal limits only |
| `auto` | Enable detect; arm stricter floors when RPM ≥ `attackThresholdRpm` **or** ≥ `attackMultiple` × learned baseline |
| `always` | Keep “under attack” posture on |

Do **not** cut viewers already watching (align with existing attack mode behaviour).

### 5.2 Access mode — **new**

1. If IP on WAF/L4 whitelist → skip most denies (still honour permanent bans if product requires).
2. If `maintenanceMode` → non-whitelist get **503** + message.
3. If `whitelistOnly` → non-whitelist **444**.

### 5.3 Deny direct IP — **new**

If `denyDirectIp` and `Host` is an IPv4/IPv6 literal (not a configured domain) → 444. Decision: `direct_ip`.

### 5.4 Scan traps — **new** (seed paths)

When `scanTrapEnabled`, match at least:

- `/.env`, `/.git`, `/wp-login.php`, `/wp-admin`, `/xmlrpc.php`, `/vendor/phpunit`, common panel scanners

On hit: temp ban `scanTrapBanMinutes`, decision `trap`, report optional.

### 5.5 Rate limit + auto-ban — **partial exists**

- Apply `apiLimitPerIpMinute` on API/login-like paths (`/player_api.php`, `/portal.php`, `/login`, `/api/`, etc. — confirm path list with product).
- Existing Anti-CC / interval can host this; push a dedicated rule from Shield defaults.
- Track limit hits: if ≥ `autoBanHits` in `autoBanWindowMinutes` → temp ban `autoBanDurationMinutes` (nginx + optional XDP escalate like L7 Guard).

### 5.6 Concurrent streams — **new**

Track active stream connections per IP and per username (Xtream credentials from URI/query/headers — define parser once).

Over limit → 444 or refuse new stream; decision `stream_limit`. Do not kill older streams unless product says so (prefer reject new).

### 5.7 Request filters — **new**

Evaluate enabled filters in order. On match:

- `dryRun=true` → decision `filter` with `dry_run=true`, **allow**
- else → 444, decision `filter`, optional ban

### 5.8 Country / ASN / nettype — **partial + new**

- Country: existing `waf_geolocation`.
- ASN: resolve via MaxMind/IP DB; apply `asnAllow` (if non-empty, only those) and `asnDeny`. Decision `asn`.
- Nettype: VPN / Tor / hosting flags from IP intel DB when `blockVpn|blockTor|blockDatacenter`. Decision `nettype`.

### 5.9 Smart detection — **new** (or harden mock IP-rep)

Score per IP from: request flood, error rate, failed logins, UA churn, scan/MAC behaviour.

- `off` — disabled  
- `monitor` — score + decision `smart` dry-run, no ban  
- `on` — ban with escalating TTL: **5m → 15m → 1h → 6h → 24h**

### 5.10 Account sharing — **new (core IPTV)**

Per username, sliding `sharingWindowMinutes`:

1. Count distinct client IPs and providers (ASN).
2. ≥ alert thresholds → POST `report_sharing_event` `kind=alert` (do not close).
3. ≥ close thresholds → locally deny that user for `sharingCloseHours`, POST `kind=close` (panel upserts `shield_closed_users`).
4. Honour panel `closed_users` / `user_blocks` on every auth/stream request: closed → refuse; `permanent` → refuse until panel removes.

Username extraction: Xtream `username` query / Basic auth / MAG token — **document the exact sources in Athens**.

### 5.11 MAC scanning — **new**

On MAG/Stalker portal paths, count distinct MAC params per IP in `macScanWindowSeconds`. Over `macScanLimit` → ban `macScanBanMinutes`, POST `report_mac_scan`, decision `mac_scan`.

### 5.12 Manual user blocks — **new gate**

Deny requests for usernames in `user_blocks` (permanent or until `expiresAt`). Prefer edge gate; optional Xtream API close is a later enhancement.

### 5.13 Decision logging — **new**

On each refuse (and dry-run matches), sample or full POST `report_shield_decision`. Keep local ring buffer if panel is down; flush via Angelos worker.

`decision` values to use consistently:

`ban | country | asn | filter | sharing | nettype | trap | mac_scan | stream_limit | direct_ip | maintenance | whitelist_only | smart | user_block | allow`

---

## 6. Shared bad-IP feeds (Sparta + Angelos)

| Feed | Action |
|---|---|
| Spamhaus DROP | Periodic fetch; load into shared deny set |
| FireHOL level1 | Same |

- Apply **before** per-customer rules (fleet-wide).
- Prefer XDP/nftables or early Athens deny.
- Expose sync health (last success, count) so panel “Bad IP lists” chip can turn green — either Angelos reports in `report_edge_configure` or a small `report_shield_feeds` payload.

---

## 7. Panel ingest APIs (already live)

All require edge agent **`token`** (body or `Authorization: Bearer`). Base URL = panel (same as `report_l7_attack`).

### 7.1 Sharing

```http
POST /report_sharing_event
POST /api/v1/report_sharing_event
```

```json
{
  "token": "<edge token>",
  "site_id": 42,
  "username": "user1",
  "kind": "alert",
  "ip_count": 3,
  "provider_count": 2,
  "ips": ["203.0.113.1", "198.51.100.2"],
  "providers": ["AS64500", "AS64501"],
  "detail": "optional"
}
```

`kind`: `alert` | `close` | `permanent` (and panel may send `reopen`).

### 7.2 MAC scan

```http
POST /report_mac_scan
```

```json
{
  "token": "<edge token>",
  "site_id": 42,
  "ip": "203.0.113.9",
  "mac_count": 12,
  "detail": "portal mac flood"
}
```

### 7.3 Decision

```http
POST /report_shield_decision
```

```json
{
  "token": "<edge token>",
  "site_id": 42,
  "ip": "203.0.113.9",
  "username": "user1",
  "decision": "filter",
  "dry_run": false,
  "path": "/player_api.php",
  "detail": "ua regex matched"
}
```

Batching: Angelos may queue and flush every few seconds; keep `site_id` accurate.

---

## 8. Recommended build order

| Wave | Deliverable | Depends on | Done when |
|---|---|---|---|
| **E0** | `l7_update_shield` (+ nested in `l7_update_site`); persist + hot reload | — | Panel can push; edge logs applied config |
| **E1** | Access mode (whitelist-only, maintenance), deny direct IP, scan traps, decision report | E0 | Overview chips + Logs show real refuses |
| **E2** | Shield rate limit + auto-ban policy wired to temp ban / XDP escalate | E0, existing Guard | API floods auto-ban with panel TTLs |
| **E3** | Request filters + dry-run | E0, E1 decisions | Dry-run rows in Logs; enforce 444 |
| **E4** | ASN + VPN/Tor/DC | GeoIP DB on edge | Nettype/ASN decisions |
| **E5** | Sharing detector + closed/user-block gates + reports | E0, username parser | Sharing UI fills from edge |
| **E6** | MAC scan + concurrent streams | E5 parser helpers | IPTV-specific limits live |
| **E7** | Attack mode field mapping + smart detection ladder | Existing l7_attack | Attack mode / smart match deck |
| **E8** | Spamhaus + FireHOL sync + health | Sparta/Redis | Bad IP chip can go green |
| **E9** | Panel push wiring in `l7_site_push.go` | E0 stable | Saves in UI apply without manual import |

---

## 9. Already on the edge (reuse)

| Capability | Where | Shield use |
|---|---|---|
| L4 flood / XDP | Sparta | Firewall chip |
| Temp blacklist + XDP escalate | L7 Guard | Auto-ban / smart bans |
| Attack detect + `report_l7_attack` | Athens | Attack mode base |
| WAF Anti-CC / interval / response-freq | Athens | Rate limit / scan-ish |
| GEO country | Athens | Country rules |
| ACME / HTTPS | Angelos | Overview cert (panel) |
| Multi-origin | Athens upstream | Backends (panel weights later) |

---

## 10. Test plan (edge)

1. Push shield with `maintenanceMode=true` → non-whitelist client gets 503 + message.  
2. `denyDirectIp=true`, curl by IP Host → 444 + decision `direct_ip`.  
3. Filter dry-run → request allowed + decision `dry_run=true`; enforce → 444.  
4. Trap `/.env` → ban + decision `trap`.  
5. Same username from ≥ close IPs → local deny + `report_sharing_event` close; panel Closed list updates.  
6. Panel Open (reopen) → push refreshed `closed_users` → user works again.  
7. MAC flood on portal → `report_mac_scan` + ban.  
8. Attack mode `auto` under synthetic flood → stricter posture; existing viewers stay up.  
9. Confirm open streams survive config reload.

---

## 11. Out of scope for edge

- Panel CLI / AI assistant / backups UI (panel-only).  
- Full vs Limited gating (panel API only).  
- TR/EN i18n.  
- Changing `dorian.v2` license mint (unless you later add a `shield` entitlement claim).

---

## 12. Checklist summary

- [x] Angelos: `l7_update_shield` (+ site bundle field)  
- [x] Athens: access mode, direct IP, traps  
- [x] Athens: filters + dry-run → decisions  
- [x] Athens: rate limit + auto-ban TTLs  
- [x] Athens: ASN / VPN / Tor / DC  
- [x] Athens: sharing + user/closed gates + reports  
- [x] Athens: MAC scan + stream limits  
- [x] Athens: attack mode mapping + smart scores  
- [x] Angelos/Sparta: Spamhaus + FireHOL  
- [x] Angelos: report workers for sharing / mac / decisions  
- [x] Panel: enable real push once E0 is stable  

Panel E9 live: `callL7UpdateShield` → `l7_update_shield`; nested `shield` on site push; reopen omits open users; Bad IP from `shield_feeds`.

**Edge impl notes (2026-11-26):** Redis `shield:{site_id}` + pub `shield:updates`; Athens `resty.shield*`; reports via `/internal/shield_report` → `shield:report_queue` → panel; feeds in `core/feed_sync.py` (nft set `shield_feeds` + Redis CIDRs); health in `report_edge_configure` as `shield_feeds`.

**Live verify (2026-11-26):** E0–E8 pass on site 4 (`xstream.wtf`). nft feed apply collapses overlaps and strips bogons (`0/8`, `127/8`, RFC1918, …); input rule is `iif != lo ip saddr @shield_feeds drop`. Stream limits are concurrent (lease + `log_stream_release`), not sequential.
