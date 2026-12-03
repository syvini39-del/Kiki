#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m py_compile aegisweb_sentinel.py
python3 aegisweb_sentinel.py test
python3 tests/regression_test.py
bash -n install_aegisweb_v19.sh
echo "[+] smoke_test OK"
