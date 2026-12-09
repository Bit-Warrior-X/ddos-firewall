# config.example.py — template when config.py is absent (e.g. CI).
# Copy to config.py locally or replace payload/config.py after deploy.
"""Configuration constants for the API parser."""
from pathlib import Path

# Base paths (Sparta L4 install layout)
BASE_EBPF_FIREWALL_DIR = Path("/usr/local/share/dorian/sparta")
BASE_LICENSE_DIR = Path("/usr/local/share/dorian/license")

# File paths
FIFO_PATH = "/tmp/firewall_to_api_parser.fifo"
UNIX_DGRAM_PATH = "/tmp/firewall_to_api_parser.sock"
FIREWALL_CONFIG_PATH = str(BASE_EBPF_FIREWALL_DIR / "firewall.config")
FIREWALL_DB_NAME = str(BASE_EBPF_FIREWALL_DIR / "firewall_control.db")
TOKEN_FILE = str(BASE_LICENSE_DIR / "token")
LICENSE_FILE = str(BASE_LICENSE_DIR / "license.lic")  # symlink → licenses/bridge.lic
# Dual-run fallback PEM when DORIAN_LICENSE_KEY_MODE=dual.
PUBKEY_FILE = str(BASE_LICENSE_DIR / "server_public_key.pem")
LICENSE_KEY_MODE = "dual"
COMPONENT_LICENSES_DIR = Path("/usr/local/share/dorian/licenses")
BRIDGE_LICENSE_FILE = str(COMPONENT_LICENSES_DIR / "bridge.lic")
EDGE_DLIC_FILE = str(COMPONENT_LICENSES_DIR / "edge.dlic")
LICENSE_PAST_DUE_GRACE_DAYS = 14
SITE_LICENSE_ENFORCE = None  # auto when sites/*.dlic exist
LICENSE_CHECK_INTERVAL = 10
SPARTA_SERVICE = "sparta.service"
L7_SERVICE = "athens.service"
SPARTA_CONTROL_SOCK = "/tmp/ebpf_fw.sock"
L7_NFT_TABLE = "dorian"
L7_NFT_SET = "l7_block"
L7_NGINX_CONF_DIR = Path("/usr/local/share/dorian/athens/nginx/conf")
L7_DEFAULT_PORTS_CONF = str(L7_NGINX_CONF_DIR / "server_default_ports.conf")
L7_GZIP_CONF = str(L7_NGINX_CONF_DIR / "http_gzip.conf")

# Server configuration
SERVER_IP = "0.0.0.0"
SERVER_PORT = 5000

# API URLs (override in production config.py)
API_BASE_URL = "http://127.0.0.1:8080/api".rstrip("/")

# Prefer IPv4 to panel when the edge has no default IPv6 route
FORCE_IPV4 = True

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

# Prefer IPv4 to panel when the edge has no default IPv6 route
FORCE_IPV4 = True

# Block/white list sync APIs used by both startup and firewall_main route.
BLOCKLIST_API_URL = f"{API_BASE_URL}/get_blocklist_ips"

# Prefer IPv4 to panel when the edge has no default IPv6 route
FORCE_IPV4 = True
WHITELIST_API_URL = f"{API_BASE_URL}/get_whitelist_ips"

# Prefer IPv4 to panel when the edge has no default IPv6 route
FORCE_IPV4 = True
CHECK_BLOCKLIST_API_URL = f"{API_BASE_URL}/check_blacklist"

# Prefer IPv4 to panel when the edge has no default IPv6 route
FORCE_IPV4 = True

TEMPORARY_BLACKLIST_NOTIFY_URL = f"{API_BASE_URL}/temporary_blacklist_added"

# Prefer IPv4 to panel when the edge has no default IPv6 route
FORCE_IPV4 = True

# Edge → backend periodic sync of L4+L7 configure (SQLite, firewall.config, Redis)
EDGE_CONFIG_REPORT_URL = f"{API_BASE_URL}/report_edge_configure"

# Prefer IPv4 to panel when the edge has no default IPv6 route
FORCE_IPV4 = True
EDGE_L4_LISTS_REPORT_URL = EDGE_CONFIG_REPORT_URL
EDGE_LIST_SYNC_INTERVAL = 60
EDGE_CONFIG_REPORT_INCLUDE_SSL_PEMS = False

# L7 cache-hit UI (content-type ratios + top miss URLs from Athens :9000)
CACHE_HIT_REPORT_URL = f"{API_BASE_URL}/report_cache_hit"
CACHE_HIT_SYNC_INTERVAL = 60
CACHE_HIT_BUCKET_SECONDS = 60
CACHE_HIT_TOP_MISS_URLS = 50
ATHENS_STATS_TIMEOUT = 5

EDGE_METRICS_REPORT_URL = f"{API_BASE_URL}/report_edge_metrics"
METRICS_SYNC_INTERVAL = 60
METRICS_BUCKET_SECONDS = 60
METRICS_SYNC_MAX_BUCKETS = 5
METRICS_SYNC_MAX_ITEMS_PER_POST = 40
METRICS_SYNC_BACKFILL_SEC = 6 * 3600
METRICS_SYNC_CATCHUP_BUCKETS = 30
METRICS_SYNC_L4_MINUTES_PER_TICK = 30

# Redis configuration
REDIS_SOCK = "/tmp/redis.sock"
REDIS_DB = 0
RULE_IDS_KEY = "acl_rule_ids"

# Defaults
DEFAULT_BLOCK_DURATION = 3600
DEFAULT_ACL_RULE_ACTION = 1
DEFAULT_ACL_RULE_PRIORITY = 100

GEOIP_MMDB_PATH = "/usr/local/openresty/nginx/lua/geoip2/dbip-full-2026-02.mmdb"

# Always L4-whitelisted before Sparta starts (see core/backend_whitelist.py).
# Real panel backend address (not the Cloudflare IPs of the panel hostname).
PANEL_BACKEND_IPS = ("192.142.44.202",)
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
