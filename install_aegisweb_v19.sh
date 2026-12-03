#!/usr/bin/env bash
set -euo pipefail

APP_NAME="AEGISWEB SENTINEL"
VERSION="19.5.0"
APP_DIR="${HOME}/aegisweb-sentinel"
BIN_DIR="${HOME}/.local/bin"

echo "[*] ${APP_NAME} v${VERSION} installer"
echo "[*] Target directory: ${APP_DIR}"

mkdir -p "${APP_DIR}"
mkdir -p "${BIN_DIR}"

# Optional system packages on Kali/Debian
if command -v apt-get >/dev/null 2>&1; then
  echo "[*] Checking Python prerequisites (may require sudo)..."
  if ! command -v python3 >/dev/null 2>&1; then
    sudo apt-get update
    sudo apt-get install -y python3 python3-pip python3-venv ca-certificates
  fi
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "[!] python3 is required. Install it and re-run."
  exit 1
fi

# Copy application files
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cp -f "${SCRIPT_DIR}/aegisweb_sentinel.py" "${APP_DIR}/"
cp -f "${SCRIPT_DIR}/requirements-aegisweb-v19.txt" "${APP_DIR}/" 2>/dev/null || true
cp -f "${SCRIPT_DIR}/README.md" "${APP_DIR}/" 2>/dev/null || true
cp -f "${SCRIPT_DIR}/aegisweb-sentinel.svg" "${APP_DIR}/" 2>/dev/null || true

cd "${APP_DIR}"

# Virtual environment
if [[ ! -d .venv ]]; then
  echo "[*] Creating virtual environment..."
  python3 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
python -m pip install --upgrade pip -q
if [[ -f requirements-aegisweb-v19.txt ]]; then
  python -m pip install -r requirements-aegisweb-v19.txt -q
fi

# Wrapper command
cat > "${APP_DIR}/aegisweb" <<'INNER'
#!/usr/bin/env bash
set -e
ROOT="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
source "${ROOT}/.venv/bin/activate"
exec python "${ROOT}/aegisweb_sentinel.py" "$@"
INNER
chmod +x "${APP_DIR}/aegisweb"
ln -sfn "${APP_DIR}/aegisweb" "${BIN_DIR}/aegisweb"

echo
echo "[+] ${APP_NAME} v${VERSION} installed."
echo "[+] Command:  aegisweb"
echo "[+] Test:     aegisweb test"
echo "[+] Ensure ${BIN_DIR} is on your PATH (e.g. export PATH=\"\$HOME/.local/bin:\$PATH\")."
echo
