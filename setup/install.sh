#!/usr/bin/env bash
# Install angelos, sparta, and athens from a payload tarball built by setup/pack.sh.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DORIAN_DIR="/usr/local/share/dorian"
DIST_DIR="${ROOT_DIR}/setup/dist"

usage() {
  cat <<EOF
Usage: $(basename "$0") [payload.tar.gz]

Installs angelos, sparta, and athens from a pack.sh tarball.
With no argument, uses the newest tarball in setup/dist/.

Existing firewall.config, firewall database, angelos config.py, Athens
certificates, GeoIP MMDB under athens/nginx/lua/geoip2,
/usr/local/share/dorian/license (token/machine_id),
/usr/local/share/dorian/licenses (dorian.v2 .dlic + bridge.lic), Athens L7
incidents, and the angelos report spool are kept. Logs live in
/usr/local/share/dorian/logs/{angelos,athens,sparta} and are never touched;
logs from older installs are moved there once.
dev in firewall.config is set to this machine's main NIC.
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: run as root" >&2
  exit 1
fi

ARCHIVE="${1:-}"
if [[ -z "${ARCHIVE}" ]]; then
  shopt -s nullglob
  candidates=( "${DIST_DIR}"/dorian-ddos-firewall-*-payload.tar.gz )
  shopt -u nullglob
  if (( ${#candidates[@]} == 0 )); then
    echo "error: no payload tarball in ${DIST_DIR}" >&2
    usage >&2
    exit 1
  fi
  ARCHIVE="$(ls -1t "${candidates[@]}" | head -1)"
fi

if [[ ! -f "${ARCHIVE}" ]]; then
  echo "error: payload not found: ${ARCHIVE}" >&2
  exit 1
fi

STAGE="$(mktemp -d)"
STASH="$(mktemp -d)"
cleanup() {
  rm -rf "${STAGE}" "${STASH}"
}
trap cleanup EXIT

echo "Extracting ${ARCHIVE}"
tar xzf "${ARCHIVE}" -C "${STAGE}"
for part in angelos sparta athens; do
  if [[ ! -d "${STAGE}/${part}" ]]; then
    echo "error: archive is missing ${part}/" >&2
    exit 1
  fi
done

mkdir -p "${STASH}"
if [[ -f "${DORIAN_DIR}/sparta/firewall.config" ]]; then
  cp -a "${DORIAN_DIR}/sparta/firewall.config" "${STASH}/firewall.config"
fi
if [[ -f "${DORIAN_DIR}/sparta/firewall_control.db" ]]; then
  cp -a "${DORIAN_DIR}/sparta/firewall_control.db" "${STASH}/firewall_control.db"
fi
if [[ -f "${DORIAN_DIR}/angelos/config.py" ]]; then
  cp -a "${DORIAN_DIR}/angelos/config.py" "${STASH}/config.py"
fi
if [[ -d "${DORIAN_DIR}/athens/nginx/cert" ]]; then
  cp -a "${DORIAN_DIR}/athens/nginx/cert" "${STASH}/cert"
fi
# GeoIP MMDB is not in the payload; keep it across upgrades (often ~1GB+).
if [[ -d "${DORIAN_DIR}/athens/nginx/lua/geoip2" ]]; then
  cp -a "${DORIAN_DIR}/athens/nginx/lua/geoip2" "${STASH}/geoip2"
fi

echo "Stopping services"
systemctl stop angelos.service athens.service sparta.service >/dev/null 2>&1 || true

mkdir -p "${DORIAN_DIR}"
# Runtime secrets under license/; entitlements under licenses/ (dorian.v2 + bridge).
mkdir -p "${DORIAN_DIR}/license" \
  "${DORIAN_DIR}/licenses/components" \
  "${DORIAN_DIR}/licenses/sites"
chmod 700 "${DORIAN_DIR}/licenses" "${DORIAN_DIR}/licenses/components" "${DORIAN_DIR}/licenses/sites" 2>/dev/null || true
# Migrate classic license/license.lic → licenses/bridge.lic + symlink for LICENSE_PATH.
if [[ -f "${DORIAN_DIR}/license/license.lic" && ! -L "${DORIAN_DIR}/license/license.lic" ]]; then
  if [[ ! -f "${DORIAN_DIR}/licenses/bridge.lic" ]]; then
    cp -a "${DORIAN_DIR}/license/license.lic" "${DORIAN_DIR}/licenses/bridge.lic"
    chmod 600 "${DORIAN_DIR}/licenses/bridge.lic" 2>/dev/null || true
  fi
  rm -f "${DORIAN_DIR}/license/license.lic"
fi
if [[ -f "${DORIAN_DIR}/licenses/bridge.lic" ]]; then
  ln -sfn ../licenses/bridge.lic "${DORIAN_DIR}/license/license.lic"
fi
# Drop legacy cleartext JSON component licenses if sealed/signed tree is present.
if [[ -f "${DORIAN_DIR}/licenses/edge.dlic" || -f "${DORIAN_DIR}/licenses/bridge.lic" ]]; then
  rm -f "${DORIAN_DIR}/licenses/node.lic" \
    "${DORIAN_DIR}/licenses/sparta.lic" \
    "${DORIAN_DIR}/licenses/athens.lic"
fi
# Logs live in logs/{angelos,athens,sparta}, outside the component dirs, so an
# install never removes them and services keep appending. Older installs kept
# them in-tree: move those once (hard links, no extra space), then leave
# symlinks at the old paths for existing readers (panel Full log / backfill
# over SSH, edited firewall.config).
LOG_ROOT="${DORIAN_DIR}/logs"
mkdir -p "${LOG_ROOT}/angelos" "${LOG_ROOT}/athens/access" "${LOG_ROOT}/sparta/attacks"

# migrate_log_dir OLD NEW: merge an in-tree log dir into NEW (never overwrites).
migrate_log_dir() {
  local old="$1" new="$2"
  [[ -d "${old}" && ! -L "${old}" ]] || return 0
  mkdir -p "${new}"
  if ! cp -a -l -n "${old}/." "${new}/" 2>/dev/null && ! cp -a -n "${old}/." "${new}/"; then
    echo "warning: could not move logs ${old} -> ${new}; they are removed with the old install" >&2
    return 0
  fi
  rm -rf "${old}"
  echo "Moved logs ${old} -> ${new}"
}
migrate_log_dir "${DORIAN_DIR}/sparta/logs" "${LOG_ROOT}/sparta"
migrate_log_dir "${DORIAN_DIR}/athens/nginx/logs/access" "${LOG_ROOT}/athens/access"
OLD_ATHENS_ERR="${DORIAN_DIR}/athens/nginx/logs/athens_error.log"
if [[ -f "${OLD_ATHENS_ERR}" && ! -L "${OLD_ATHENS_ERR}" ]]; then
  cat "${OLD_ATHENS_ERR}" >> "${LOG_ROOT}/athens/athens_error.log"
  rm -f "${OLD_ATHENS_ERR}"
fi

# Data (not logs) that must outlive upgrades: L7 incident store.
# Angelos' report spool lives outside the component dirs (spool/angelos).
KEEP_DIRS=(
  "athens/attacks"
)
KEEP_ROOT="${DORIAN_DIR}/.upgrade-keep"
rm -rf "${KEEP_ROOT}"
for rel in "${KEEP_DIRS[@]}"; do
  if [[ -d "${DORIAN_DIR}/${rel}" ]]; then
    mkdir -p "$(dirname "${KEEP_ROOT}/${rel}")"
    mv "${DORIAN_DIR}/${rel}" "${KEEP_ROOT}/${rel}"
  fi
done
rm -rf "${DORIAN_DIR}/angelos" "${DORIAN_DIR}/sparta" "${DORIAN_DIR}/athens"
cp -a "${STAGE}/angelos" "${DORIAN_DIR}/angelos"
cp -a "${STAGE}/sparta" "${DORIAN_DIR}/sparta"
cp -a "${STAGE}/athens" "${DORIAN_DIR}/athens"
for rel in "${KEEP_DIRS[@]}"; do
  mkdir -p "$(dirname "${DORIAN_DIR}/${rel}")"
  if [[ -d "${KEEP_ROOT}/${rel}" ]]; then
    rm -rf "${DORIAN_DIR}/${rel}"
    mv "${KEEP_ROOT}/${rel}" "${DORIAN_DIR}/${rel}"
  else
    mkdir -p "${DORIAN_DIR}/${rel}"
  fi
done
rm -rf "${KEEP_ROOT}"

rm -rf "${DORIAN_DIR}/sparta/logs" "${DORIAN_DIR}/athens/nginx/logs/access"
mkdir -p "${DORIAN_DIR}/athens/nginx/logs"
ln -sfn "${LOG_ROOT}/sparta" "${DORIAN_DIR}/sparta/logs"
ln -sfn "${LOG_ROOT}/athens/access" "${DORIAN_DIR}/athens/nginx/logs/access"

if [[ -f "${STASH}/firewall.config" ]]; then
  cp -a "${STASH}/firewall.config" "${DORIAN_DIR}/sparta/firewall.config"
  # Point the old default log paths at the new log root (custom paths untouched).
  sed -i -E '/^[[:space:]]*(log|attack_log_dir)[[:space:]]*=/ s#/usr/local/share/dorian/sparta/logs#'"${LOG_ROOT}"'/sparta#' \
    "${DORIAN_DIR}/sparta/firewall.config"
fi
if [[ -f "${STASH}/firewall_control.db" ]]; then
  cp -a "${STASH}/firewall_control.db" "${DORIAN_DIR}/sparta/firewall_control.db"
fi
if [[ -f "${STASH}/config.py" ]]; then
  cp -a "${STASH}/config.py" "${DORIAN_DIR}/angelos/config.py"
fi
if [[ -d "${STASH}/cert" ]]; then
  mkdir -p "${DORIAN_DIR}/athens/nginx"
  rm -rf "${DORIAN_DIR}/athens/nginx/cert"
  cp -a "${STASH}/cert" "${DORIAN_DIR}/athens/nginx/cert"
fi
GEOIP_DST="${DORIAN_DIR}/athens/nginx/lua/geoip2"
GEOIP_SRC_OPENRESTY="/usr/local/openresty/nginx/lua/geoip2/dbip-full-2026-02.mmdb"
if [[ -d "${STASH}/geoip2" ]]; then
  mkdir -p "${DORIAN_DIR}/athens/nginx/lua"
  rm -rf "${GEOIP_DST}"
  cp -a "${STASH}/geoip2" "${GEOIP_DST}"
fi
# Seed from OpenResty tree when Athens has no MMDB yet (first install / wiped path).
if [[ ! -f "${GEOIP_DST}/dbip-full-2026-02.mmdb" && -f "${GEOIP_SRC_OPENRESTY}" ]]; then
  mkdir -p "${GEOIP_DST}"
  cp -a "${GEOIP_SRC_OPENRESTY}" "${GEOIP_DST}/dbip-full-2026-02.mmdb"
  echo "GeoIP: copied ${GEOIP_SRC_OPENRESTY} -> ${GEOIP_DST}/"
fi

if [[ -f "${STAGE}/VERSION" ]]; then
  cp -f "${STAGE}/VERSION" "${DORIAN_DIR}/VERSION"
fi
if [[ -f "${STAGE}/BUILD_INFO" ]]; then
  cp -f "${STAGE}/BUILD_INFO" "${DORIAN_DIR}/BUILD_INFO"
fi

if [[ -x "${DORIAN_DIR}/sparta/bin/set-firewall-dev.sh" ]]; then
  "${DORIAN_DIR}/sparta/bin/set-firewall-dev.sh" "${DORIAN_DIR}/sparta/firewall.config"
fi

if [[ -x "${DORIAN_DIR}/athens/ensure-fallback-certs.sh" ]]; then
  ATHENS_CERT_DIR="${DORIAN_DIR}/athens/nginx/cert" \
    bash "${DORIAN_DIR}/athens/ensure-fallback-certs.sh"
fi

# Angelos Cython modules are ABI-specific (e.g. cpython-310). Do not use bare
# `python3` from PATH — conda / pyenv often put a newer interpreter first.
echo "Angelos venv"
ANGELOS_PY_ABI=""
if [[ -f "${STAGE}/BUILD_INFO" ]]; then
  ANGELOS_PY_ABI="$(awk -F= '/^python_abi=/{print $2; exit}' "${STAGE}/BUILD_INFO" | tr -d ' \n\r\t')"
fi
if [[ -z "${ANGELOS_PY_ABI}" ]]; then
  ANGELOS_PY_ABI="$(find "${DORIAN_DIR}/angelos" -name '*.cpython-*-x86_64-linux-gnu.so' -printf '%f\n' 2>/dev/null \
    | sed -n 's/.*\.cpython-\([0-9]\)\([0-9][0-9]*\)-.*/\1.\2/p' | head -1)"
fi
if [[ -z "${ANGELOS_PY_ABI}" ]]; then
  echo "error: cannot detect angelos Python ABI from BUILD_INFO or .so files" >&2
  exit 1
fi
ANGELOS_PY=""
for candidate in "/usr/bin/python${ANGELOS_PY_ABI}" "/bin/python${ANGELOS_PY_ABI}"; do
  if [[ -x "${candidate}" ]]; then
    ANGELOS_PY="${candidate}"
    break
  fi
done
if [[ -z "${ANGELOS_PY}" ]]; then
  echo "error: angelos requires Python ${ANGELOS_PY_ABI} (Cython .so ABI), but python${ANGELOS_PY_ABI} was not found under /usr/bin" >&2
  echo "       install it (e.g. apt install python${ANGELOS_PY_ABI} python${ANGELOS_PY_ABI}-venv) and re-run" >&2
  exit 1
fi
echo "  using ${ANGELOS_PY} (ABI ${ANGELOS_PY_ABI})"
rm -rf "${DORIAN_DIR}/angelos/venv"
"${ANGELOS_PY}" -m venv "${DORIAN_DIR}/angelos/venv"
"${DORIAN_DIR}/angelos/venv/bin/pip" install --upgrade pip setuptools wheel
if [[ -f "${DORIAN_DIR}/angelos/requirements.txt" ]]; then
  "${DORIAN_DIR}/angelos/venv/bin/pip" install -r "${DORIAN_DIR}/angelos/requirements.txt"
fi

install -d /etc/systemd/system
cp -f "${DORIAN_DIR}/angelos/angelos.service" /etc/systemd/system/angelos.service
cp -f "${DORIAN_DIR}/athens/athens.service" /etc/systemd/system/athens.service
cp -f "${DORIAN_DIR}/sparta/service/sparta.service" /etc/systemd/system/sparta.service
rm -f "${DORIAN_DIR}/angelos/angelos.service"

if [[ -f "${STAGE}/redis-socket.conf" ]] && command -v redis-server >/dev/null 2>&1; then
  install -d /etc/redis /var/log/redis /var/lib/redis
  if [[ ! -f /etc/redis/redis-socket.conf ]]; then
    cp -f "${STAGE}/redis-socket.conf" /etc/redis/redis-socket.conf
  fi
  if [[ ! -S /tmp/redis.sock ]]; then
    redis-server /etc/redis/redis-socket.conf
  fi
fi

systemctl daemon-reload
# Enable all three units; angelos license_monitor starts only licensed layer(s).
systemctl enable angelos.service athens.service sparta.service
systemctl restart angelos.service

echo "Installed from ${ARCHIVE}"
echo "angelos=$(systemctl is-active angelos.service 2>/dev/null || true) sparta=$(systemctl is-active sparta.service 2>/dev/null || true) athens=$(systemctl is-active athens.service 2>/dev/null || true)"
echo "Note: angelos starts/stops sparta and athens from the license type."
