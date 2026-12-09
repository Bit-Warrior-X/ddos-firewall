# config.py
"""Configuration constants for the API parser."""
import os
from pathlib import Path

# Base paths (Sparta L4 install layout)
BASE_EBPF_FIREWALL_DIR = Path("/usr/local/share/dorian/sparta")
BASE_LICENSE_DIR = Path("/usr/local/share/dorian/license")
# Unified entitlement tree (dorian.v2 .dlic + classic bridge.lic).
# See license/DORIAN_V2_SPEC.md.
COMPONENT_LICENSES_DIR = Path(
    os.environ.get("DORIAN_COMPONENT_LICENSES_DIR", "/usr/local/share/dorian/licenses")
)

# File paths
FIFO_PATH = "/tmp/firewall_to_api_parser.fifo"
UNIX_DGRAM_PATH = "/tmp/firewall_to_api_parser.sock"
FIREWALL_CONFIG_PATH = str(BASE_EBPF_FIREWALL_DIR / "firewall.config")
FIREWALL_DB_NAME = str(BASE_EBPF_FIREWALL_DIR / "firewall_control.db")
TOKEN_FILE = str(BASE_LICENSE_DIR / "token")
# Sparta/Athens LICENSE_PATH — symlink to licenses/bridge.lic after migrate.
LICENSE_FILE = str(BASE_LICENSE_DIR / "license.lic")
BRIDGE_LICENSE_FILE = str(
    Path(os.environ.get("DORIAN_BRIDGE_LICENSE_FILE", str(COMPONENT_LICENSES_DIR / "bridge.lic")))
)
EDGE_DLIC_FILE = str(COMPONENT_LICENSES_DIR / "edge.dlic")
# Dual-run fallback PEM (DORIAN_LICENSE_KEY_MODE=dual). Ignored after cutover
# when LICENSE_KEY_MODE=embedded.
PUBKEY_FILE = str(BASE_LICENSE_DIR / "server_public_key.pem")
# embedded | dual | file — see license/embedded_pubkey.h
LICENSE_KEY_MODE = os.environ.get("DORIAN_LICENSE_KEY_MODE", "dual").strip() or "dual"
# Days after license.lic expiry before edge freeze / config lock (panel past_due).
LICENSE_PAST_DUE_GRACE_DAYS = int(os.environ.get("LICENSE_PAST_DUE_GRACE_DAYS", "14"))
# None = auto (enforce once any sites/*.lic exists); True/False to force.
_site_enforce = os.environ.get("SITE_LICENSE_ENFORCE", "").strip().lower()
SITE_LICENSE_ENFORCE = (
    True if _site_enforce in ("1", "true", "yes", "on")
    else False if _site_enforce in ("0", "false", "no", "off")
    else None
)
LICENSE_CHECK_INTERVAL = 10
SPARTA_SERVICE = "sparta.service"
L7_SERVICE = "athens.service"
L7_NGINX_CONF_DIR = Path("/usr/local/share/dorian/athens/nginx/conf")
L7_DEFAULT_PORTS_CONF = str(L7_NGINX_CONF_DIR / "server_default_ports.conf")
L7_GZIP_CONF = str(L7_NGINX_CONF_DIR / "http_gzip.conf")
L7_CACHE_PURGE_BASE = os.environ.get("L7_CACHE_PURGE_BASE", "http://127.0.0.1:9000").rstrip("/")
SPARTA_CONTROL_SOCK = "/tmp/ebpf_fw.sock"
L7_NFT_TABLE = "dorian"
L7_NFT_SET = "l7_block"

# Server configuration
SERVER_IP = "0.0.0.0"
SERVER_PORT = 5000
# Only these peers may call the agent API (panel backend + local tools); every
# other source gets 403 before any route runs. PANEL_BACKEND_IPS is added below.
API_ALLOWED_IPS = ("127.0.0.1", "::1")

# API URLs (base with no trailing slash to avoid double slashes)
#API_BASE_URL = "https://fw.dnscrxyz.com/api/e36i5n8t9rgnhov8fe9b1f70oklt"
#API_BASE_URL = "http://93.95.116.174:8080/api".rstrip("/")
API_BASE_URL = "https://panel.dorian.center/api".rstrip("/")

# This edge often has IPv6 addresses but no default IPv6 route. DNS AAAA then
# yields Errno 101 (Network is unreachable) in requests. Force IPv4 to panel.
FORCE_IPV4 = True

# TLS verification for panel calls: True (system CAs), a CA bundle path, or
# False for a panel with a self-signed certificate.
_tls_verify = os.environ.get("PANEL_TLS_VERIFY", "1").strip()
PANEL_TLS_VERIFY = (
    False if _tls_verify.lower() in ("0", "false", "no", "off")
    else True if _tls_verify.lower() in ("", "1", "true", "yes", "on")
    else _tls_verify
)

# L4-related APIs
REPORT_XDP_API_URL = f"{API_BASE_URL}/report_xdp"

# Durable outbound spool for report_xdp / report_l7_attack (core/report_spool.py).
# Outside angelos/ so reinstalls (install.sh, build.sh) do not wipe it.
REPORT_SPOOL_DB = "/usr/local/share/dorian/spool/angelos/reports.db"
REPORT_SPOOL_MAX_EVENTS = 50000
REPORT_SPOOL_MAX_BYTES = 50 * 1024 * 1024
REPORT_SPOOL_EXPIRE_DAYS = 7
# Events per /report_xdp POST (JSON array); 1 disables batching.
REPORT_SPOOL_BATCH_MAX = 100

# Edge logs live in /usr/local/share/dorian/logs/{angelos,athens,sparta}, outside
# the install tree; retention / rotation in core/log_retention.py.
ATTACK_ARCHIVE_RETENTION_DAYS = 30
ATTACK_ARCHIVE_MAX_BYTES = 1024 ** 3
SPARTA_LOG_RETENTION_DAYS = 14
ROTATED_LOG_FILES = (
    "/usr/local/share/dorian/logs/angelos/angelos.log",
    "/usr/local/share/dorian/logs/athens/athens_error.log",
)
ROTATE_MAX_BYTES = 50 * 1024 * 1024
ROTATED_LOG_RETENTION_DAYS = 14

# Block/white list sync APIs used by both startup and firewall_main route.
# Backend endpoints: /api/get_blocklist_ips and /api/get_whitelist_ips
BLOCKLIST_API_URL = f"{API_BASE_URL}/get_blocklist_ips"
WHITELIST_API_URL = f"{API_BASE_URL}/get_whitelist_ips"
CHECK_BLOCKLIST_API_URL = f"{API_BASE_URL}/check_blacklist"

# Temporary blacklist: notify backend when a new item is added to Redis (api_parser monitors Redis)
TEMPORARY_BLACKLIST_NOTIFY_URL = f"{API_BASE_URL}/temporary_blacklist_added"

# Edge → backend periodic sync of L4+L7 configure (SQLite, firewall.config, Redis)
EDGE_CONFIG_REPORT_URL = f"{API_BASE_URL}/report_edge_configure"
# Back-compat alias
EDGE_L4_LISTS_REPORT_URL = EDGE_CONFIG_REPORT_URL
EDGE_LIST_SYNC_INTERVAL = 60
# Include full SSL PEM material in reports (large); default redacts to presence/length only
EDGE_CONFIG_REPORT_INCLUDE_SSL_PEMS = False

# L7 cache-hit UI: content-type hit ratios + top miss URLs (from Athens :9000)
CACHE_HIT_REPORT_URL = f"{API_BASE_URL}/report_cache_hit"
CACHE_HIT_SYNC_INTERVAL = 60
CACHE_HIT_BUCKET_SECONDS = 60
CACHE_HIT_TOP_MISS_URLS = 50
ATHENS_STATS_TIMEOUT = 5

# Edge → panel metrics push (angelos pulls athens/sparta, panel does not scrape :9000)
EDGE_METRICS_REPORT_URL = f"{API_BASE_URL}/report_edge_metrics"
METRICS_SYNC_INTERVAL = 60
METRICS_BUCKET_SECONDS = 60
METRICS_SYNC_MAX_BUCKETS = 5
METRICS_SYNC_MAX_ITEMS_PER_POST = 40
# On angelos start, re-push this much Athens/Sparta history (oldest-first).
METRICS_SYNC_BACKFILL_SEC = 6 * 3600
METRICS_SYNC_CATCHUP_BUCKETS = 30
# Sparta is 1 sample/sec; we aggregate closed minutes and push this many per tick.
METRICS_SYNC_L4_MINUTES_PER_TICK = 30

# L7 attack incidents (Athens resty.l7_attack -> SQLite/JSON archive -> panel)
L7_ATTACK_REPORT_URL = f"{API_BASE_URL}/report_l7_attack"
L7_ATTACK_POLL_INTERVAL = 5
L7_ATTACK_UPDATE_INTERVAL = 30
L7_ATTACK_RETENTION_DAYS = 180
L7_ATTACK_DATA_DIR = "/usr/local/share/dorian/athens/attacks"
L7_ATTACK_DB = f"{L7_ATTACK_DATA_DIR}/l7_attacks.db"
L7_ATTACK_ARCHIVE_DIR = f"{L7_ATTACK_DATA_DIR}/archive"

# Proxy Shield panel ingest (same auth as report_l7_attack)
SHIELD_SHARING_REPORT_URL = f"{API_BASE_URL}/report_sharing_event"
SHIELD_MAC_SCAN_REPORT_URL = f"{API_BASE_URL}/report_mac_scan"
SHIELD_DECISION_REPORT_URL = f"{API_BASE_URL}/report_shield_decision"
SHIELD_REPORT_FLUSH_INTERVAL = float(os.environ.get("SHIELD_REPORT_FLUSH_INTERVAL", "2"))
SHIELD_REPORT_BATCH_MAX = int(os.environ.get("SHIELD_REPORT_BATCH_MAX", "50"))
# Concurrent panel POSTs (one event each); events about one subject stay in order.
SHIELD_REPORT_WORKERS = int(os.environ.get("SHIELD_REPORT_WORKERS", "4"))

# Shared bad-IP feeds (Spamhaus DROP + FireHOL level1)
SHIELD_FEED_SYNC_INTERVAL = int(os.environ.get("SHIELD_FEED_SYNC_INTERVAL", "3600"))
SHIELD_FEED_SPAMHAUS_URL = os.environ.get(
    "SHIELD_FEED_SPAMHAUS_URL",
    "https://www.spamhaus.org/drop/drop.txt",
)
SHIELD_FEED_FIREHOL_URL = os.environ.get(
    "SHIELD_FEED_FIREHOL_URL",
    "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
)

# Tor Project exit list for Proxy Shield "Block Tor" (empty URL turns it off)
SHIELD_FEED_TOR_URL = os.environ.get(
    "SHIELD_FEED_TOR_URL",
    "https://check.torproject.org/torbulkexitlist",
)

# VPN / datacenter ASN lists for Block VPN / Block datacenter (empty URL = off)
SHIELD_FEED_VPN_ASN_URL = os.environ.get(
    "SHIELD_FEED_VPN_ASN_URL",
    "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/input/vpn/ASN.txt",
)
SHIELD_FEED_DC_ASN_URL = os.environ.get(
    "SHIELD_FEED_DC_ASN_URL",
    "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/input/datacenter/ASN.txt",
)

# Redis configuration
REDIS_SOCK = "/tmp/redis.sock"
REDIS_DB = 0
RULE_IDS_KEY = "acl_rule_ids"

# Defaults
DEFAULT_BLOCK_DURATION = 3600
DEFAULT_ACL_RULE_ACTION = 1
DEFAULT_ACL_RULE_PRIORITY = 100

# GeoIP City/Country DB for L4->L7 temp blacklist enrichment (override if your .mmdb lives elsewhere)
GEOIP_MMDB_PATH = "/usr/local/openresty/nginx/lua/geoip2/dbip-full-2026-02.mmdb"

# Always L4-whitelisted before Sparta starts (see core/backend_whitelist.py).
# Real panel backend address: panel.dorian.center is behind Cloudflare, so its
# DNS does not return the IP that calls this agent on :5000.
PANEL_BACKEND_IPS = ("192.142.44.202",)
# Resolved via DNS at whitelist time.
GEODB_DOWNLOAD_HOSTS = (
    "download.maxmind.com",
    "download.db-ip.com",
)
L4_INFRA_WHITELIST_IPS = ()


# --- Panel request signing, Phase 1 (utils/auth.py) -----------------------
# Every /API/* route accepts X-Dorian-Timestamp + X-Dorian-Signature (v1) or,
# until the panel stops sending it, the legacy agent token.
API_SIGNATURE_MAX_SKEW = 300          # seconds either side of the edge clock
API_SIGNATURE_REPLAY_WINDOW = 600     # a signature seen this recently -> 401 replayed
API_SIGNATURE_REPLAY_MAX = 100000     # in-memory replay cache bound
# False = log auth failures but let routes fall back to their own legacy checks
# (escape hatch only; routes without a token decorator are then unauthenticated).
API_AUTH_ENFORCE = True
# Advertise "auth_caps": ["hmac-v1"] in report_edge_metrics. The panel then
# stops sending the token to this edge. Phase 1 is deployed (Dec 2026); set
# False only to roll back an edge whose Angelos cannot verify signatures.
ADVERTISE_HMAC_V1 = True

# Previous server_public_key.pem keeps verifying sites/*.dlic this long after
# an edge license renewal replaced it (core/license_token.py).
PREV_PUBKEY_GRACE_DAYS = 30

# Report bodies stay far below the panel's 8 MiB limit.
METRICS_SYNC_MAX_POST_BYTES = 1024 * 1024
CACHE_HIT_MAX_POST_BYTES = 1024 * 1024

# GET /API/access_logs -> Athens :9000/access_logs (signed) read timeout.
ACCESS_LOGS_PROXY_TIMEOUT = 120
