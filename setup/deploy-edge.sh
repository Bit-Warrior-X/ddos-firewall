#!/usr/bin/env bash
# Deploy a packed Angelos/Sparta/Athens payload to a remote edge over SSH.
#
# Usage:
#   setup/deploy-edge.sh --host 192.142.44.140
#   setup/deploy-edge.sh --host edge-140 --password '...' --payload setup/dist/...tar.gz
#   EDGE_SSH_PASS='...' setup/deploy-edge.sh --host 192.142.44.140
#
# Auth (first match wins):
#   1) --identity / -i  SSH private key
#   2) --password / -p or EDGE_SSH_PASS  (requires sshpass)
#   3) default ssh agent / keys
#
# Does not print passwords. Does not store credentials.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/setup/dist"
INSTALL_SH="${ROOT_DIR}/setup/install.sh"

HOST=""
USER_NAME="root"
PORT="22"
PASSWORD="${EDGE_SSH_PASS:-}"
IDENTITY=""
PAYLOAD=""
REMOTE_DIR="/tmp/dorian-deploy-$$"
SKIP_VERIFY=0

usage() {
  cat <<EOF
Usage: $(basename "$0") --host <ip-or-name> [options]

Deploy the newest (or given) payload tarball to a remote edge and run install.sh.

Options:
  --host HOST           Remote edge hostname or IP (required)
  --user USER           SSH user (default: root)
  --port PORT           SSH port (default: 22)
  --password PASS       SSH password (or set EDGE_SSH_PASS); needs sshpass
  -i, --identity FILE   SSH private key
  --payload FILE        Payload .tar.gz (default: newest under setup/dist/)
  --skip-verify         Do not run post-install service/version checks
  -h, --help            Show this help

Examples:
  $(basename "$0") --host 192.142.44.140 --password 'secret'
  EDGE_SSH_PASS='secret' $(basename "$0") --host 192.142.44.140
  $(basename "$0") --host 192.142.44.140 -i ~/.ssh/edge_key
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host)
      HOST="${2:-}"; shift 2 ;;
    --user)
      USER_NAME="${2:-}"; shift 2 ;;
    --port)
      PORT="${2:-}"; shift 2 ;;
    --password|-p)
      PASSWORD="${2:-}"; shift 2 ;;
    -i|--identity)
      IDENTITY="${2:-}"; shift 2 ;;
    --payload)
      PAYLOAD="${2:-}"; shift 2 ;;
    --skip-verify)
      SKIP_VERIFY=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 1 ;;
  esac
done

if [[ -z "${HOST}" ]]; then
  echo "error: --host is required" >&2
  usage >&2
  exit 1
fi

if [[ ! -f "${INSTALL_SH}" ]]; then
  echo "error: missing ${INSTALL_SH}" >&2
  exit 1
fi

if [[ -z "${PAYLOAD}" ]]; then
  shopt -s nullglob
  candidates=( "${DIST_DIR}"/dorian-ddos-firewall-*-payload.tar.gz )
  shopt -u nullglob
  if (( ${#candidates[@]} == 0 )); then
    echo "error: no payload in ${DIST_DIR}; run setup/pack.sh first" >&2
    exit 1
  fi
  PAYLOAD="$(ls -1t "${candidates[@]}" | head -1)"
fi

if [[ ! -f "${PAYLOAD}" ]]; then
  echo "error: payload not found: ${PAYLOAD}" >&2
  exit 1
fi

SSH_BASE=(ssh -p "${PORT}" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=20)
SCP_BASE=(scp -P "${PORT}" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=20)
SSH_PREFIX=()

if [[ -n "${IDENTITY}" ]]; then
  if [[ ! -f "${IDENTITY}" ]]; then
    echo "error: identity file not found: ${IDENTITY}" >&2
    exit 1
  fi
  SSH_BASE+=(-i "${IDENTITY}" -o IdentitiesOnly=yes)
  SCP_BASE+=(-i "${IDENTITY}" -o IdentitiesOnly=yes)
elif [[ -n "${PASSWORD}" ]]; then
  if ! command -v sshpass >/dev/null 2>&1; then
    echo "error: sshpass is required for password auth (apt install sshpass)" >&2
    exit 1
  fi
  SSH_PREFIX=(sshpass -p "${PASSWORD}")
  SSH_BASE+=(-o PreferredAuthentications=password -o PubkeyAuthentication=no)
  SCP_BASE+=(-o PreferredAuthentications=password -o PubkeyAuthentication=no)
fi

remote() {
  "${SSH_PREFIX[@]}" "${SSH_BASE[@]}" "${USER_NAME}@${HOST}" "$@"
}

copy_to() {
  local src="$1" dest="$2"
  "${SSH_PREFIX[@]}" "${SCP_BASE[@]}" "${src}" "${USER_NAME}@${HOST}:${dest}"
}

PAYLOAD_NAME="$(basename "${PAYLOAD}")"
echo "Deploy target: ${USER_NAME}@${HOST}:${PORT}"
echo "Payload:       ${PAYLOAD} ($(du -h "${PAYLOAD}" | awk '{print $1}'))"
echo "Remote dir:    ${REMOTE_DIR}"

echo "== probe =="
remote 'set -e; hostname; . /etc/os-release; echo "os=${ID}-${VERSION_ID}"; python3 -V; test -d /usr/local/share/dorian && echo dorian=present || echo dorian=missing'

echo "== upload =="
remote "rm -rf '${REMOTE_DIR}' && mkdir -p '${REMOTE_DIR}'"
copy_to "${PAYLOAD}" "${REMOTE_DIR}/${PAYLOAD_NAME}"
copy_to "${INSTALL_SH}" "${REMOTE_DIR}/install.sh"
remote "chmod 755 '${REMOTE_DIR}/install.sh'"

echo "== install =="
remote "bash '${REMOTE_DIR}/install.sh' '${REMOTE_DIR}/${PAYLOAD_NAME}'"

echo "== cleanup =="
remote "rm -rf '${REMOTE_DIR}'"

if [[ "${SKIP_VERIFY}" -eq 0 ]]; then
  echo "== verify =="
  remote 'set -e
    echo "VERSION=$(cat /usr/local/share/dorian/VERSION 2>/dev/null || true)"
    echo "BUILD_INFO:"
    head -8 /usr/local/share/dorian/BUILD_INFO 2>/dev/null || true
    echo -n "services: "
    echo "angelos=$(systemctl is-active angelos.service 2>/dev/null || true) sparta=$(systemctl is-active sparta.service 2>/dev/null || true) athens=$(systemctl is-active athens.service 2>/dev/null || true)"
    echo -n "license_paths: "
    test -f /usr/local/share/dorian/license/license.lic && echo -n "license.lic=ok " || echo -n "license.lic=missing "
    test -d /usr/local/share/dorian/licenses && echo -n "licenses/=ok " || echo -n "licenses/=missing "
    test -f /usr/local/share/dorian/athens/nginx/lua/geoip2/dbip-full-2026-02.mmdb && echo "geoip=ok" || echo "geoip=missing"
    # Angelos rematerializes / starts layers asynchronously; wait briefly.
    sleep 8
    echo -n "services_after_wait: "
    echo "angelos=$(systemctl is-active angelos.service 2>/dev/null || true) sparta=$(systemctl is-active sparta.service 2>/dev/null || true) athens=$(systemctl is-active athens.service 2>/dev/null || true)"
  '
fi

echo "Deploy finished: ${HOST}"
