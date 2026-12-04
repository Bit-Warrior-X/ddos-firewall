# Proxy Shield — edge backlog (panel-first)

Panel settings land in Dorian first. **Full edge implementation guide:** [PROXY_SHIELD_EDGE_IMPLEMENTATION.md](PROXY_SHIELD_EDGE_IMPLEMENTATION.md)

## Status legend

- **panel** — saved in Dorian DB / UI only
- **partial** — related edge capability exists but not wired to Shield fields
- **needed** — no edge enforcement yet
- **edge** — implemented on this edge repo

## Feature → edge status

| Setting / feature | Status | Edge note |
|---|---|---|
| Shield settings store (`shield_settings`) | panel + **edge** | `POST /API/L7/l7_update_shield` → Redis `shield:{site_id}` |
| Five Overview chips | partial | Firewall Sparta; Bad IP via `shield_feeds` in edge configure |
| Attack mode off/auto/always + threshold/multiple | **edge** | Maps onto l7guard `attack_detect` / floors |
| Scan trap paths + ban minutes | **edge** | `resty.shield` traps → temp ban |
| Rate limit 120/min default | **edge** | API paths + auto-ban policy |
| Deny direct IP | **edge** | Host literal → 444 `direct_ip` |
| Smart mode off/monitor/on | **edge** | Score + ladder in `resty.shield` |
| Whitelist-only / maintenance | **edge** | Access mode |
| Concurrent stream limits | **edge** | Per IP / user stream counters |
| Auto-ban policy (hits/window/duration) | **edge** | Wired to temp blacklist |
| Sharing detection thresholds | **edge** | Multi-IP/ASN → report + local close |
| MAC scan limits | **edge** | Portal MAC flood → report + ban |
| Spamhaus DROP / FireHOL | **edge** | `feed_sync` → Redis + nft `shield_feeds` |
| Manual Xtream user block | **edge** | `user_blocks` gate |
| Sharing events / closed users | **edge** | honour push + `report_sharing_event` |
| MAC scan events | **edge** | `report_mac_scan` |
| Request filters + dry-run | **edge** | dry-run decisions; enforce 444 |
| ASN allow/deny + VPN/Tor/DC flags | **edge** | MaxMind ASN + ISP heuristics |
| Decision log | **edge** | `report_shield_decision` via queue |
| Browser CLI + ask assistant | panel | Optional edge `backend check` later |
| Rule backups | panel | Optional edge export of live snapshot |
| Traffic / monthly quota | partial | Uses site_traffic_stats; quota placeholder |

## Build waves

| Wave | Status |
|---|---|
| E0 config push + report client | **done** |
| E1 access / traps / decisions | **done** |
| E2 rate / auto-ban | **done** |
| E3 filters | **done** |
| E4 ASN / nettype | **done** |
| E5 sharing | **done** |
| E6 MAC / streams | **done** |
| E7 attack / smart | **done** |
| E8 feeds | **done** |
| E9 panel push wiring | **done** (panel `callL7UpdateShield` live) |
