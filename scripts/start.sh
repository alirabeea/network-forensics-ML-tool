#!/usr/bin/env bash
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$root"
if [[ ! -x "$root/.venv/bin/python" ]]; then
  printf 'Project environment unavailable. Run ./scripts/setup.sh first.\n' >&2
  exit 1
fi
source "$root/.venv/bin/activate"

port="${STREAMLIT_SERVER_PORT:-8501}"
if [[ ! "$port" =~ ^[1-9][0-9]{0,4}$ ]] || (( port > 65535 )); then
  printf 'Set STREAMLIT_SERVER_PORT to a port from 1 through 65535.\n' >&2
  exit 2
fi
if python - "$port" <<'PYPORT'
import socket
import sys

with socket.socket() as connection:
    connection.settimeout(1)
    raise SystemExit(connection.connect_ex(("127.0.0.1", int(sys.argv[1]))) != 0)
PYPORT
then
  printf 'Port %s is already in use. Choose another with STREAMLIT_SERVER_PORT=8502 ./scripts/start.sh.\n' "$port" >&2
  exit 2
fi
if ! python -m network_forensics.forensics.local_setup models; then
  printf 'ML coverage may be limited. Run ./scripts/setup.sh and check the model bundles.\n' >&2
fi
if ! python -m network_forensics.forensics.local_setup check; then
  printf 'Starting in ML-only mode. Signature detection is unavailable.\n' >&2
fi

printf 'Launching Network Forensics at http://127.0.0.1:%s\n' "$port"
exec python -m streamlit run "$root/app/main.py" --server.headless true --server.address 127.0.0.1 --server.port "$port"
