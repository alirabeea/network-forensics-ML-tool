#!/usr/bin/env bash
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$root"
case "${1:-}" in
  "") action=ml ;;
  --with-signatures) action=configure ;;
  --update-rules) action=update ;;
  *) printf 'Usage: %s [--with-signatures|--update-rules]\n' "$0" >&2; exit 2 ;;
esac
if (( $# > 1 )); then
  printf 'Usage: %s [--with-signatures|--update-rules]\n' "$0" >&2
  exit 2
fi

printf 'Setting up for %s (%s)\n' "$(uname -s)" "$(uname -m)"
venv="$root/.venv"
if [[ ! -x "$venv/bin/python" ]]; then
  python=""
  for candidate in "${CS565_PYTHON:-}" python3.11 python3.12 python3.13 python3.14 python3; do
    if [[ -n "$candidate" ]] && command -v "$candidate" >/dev/null &&
       "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
      python="$candidate"
      break
    fi
  done
  if [[ -z "$python" ]]; then
    printf 'Install Python 3.11 or newer, then rerun ./scripts/setup.sh.\n' >&2
    exit 1
  fi
  "$python" -m venv "$venv"
fi
source "$venv/bin/activate"
if ! python -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
  printf 'The existing .venv requires Python 3.11+. Move it aside and rerun ./scripts/setup.sh.\n' >&2
  exit 1
fi

mkdir -p .runtime
stamp=.runtime/setup-dependencies.sha256
dependency_key="$(python -c 'import hashlib, pathlib, sys
digest = hashlib.sha256(sys.version.encode())
for name in sys.argv[1:]:
    digest.update(pathlib.Path(name).read_bytes())
print(digest.hexdigest())' pyproject.toml requirements.txt configs/experiment-constraints.txt)"
if [[ ! -f "$stamp" || "$(cat "$stamp")" != "$dependency_key" ]] ||
   ! python -c 'import network_forensics, streamlit, pytest, yaml' >/dev/null 2>&1 ||
   ! python -m pip check >/dev/null; then
  python -m pip install -r requirements.txt -c configs/experiment-constraints.txt
  python -m pip check
  printf '%s\n' "$dependency_key" > "$stamp"
fi
python -m network_forensics.forensics.local_setup models
if [[ "$action" == ml ]]; then
  printf 'ML-only mode is ready. Start with ./scripts/start.sh.\n'
  exit 0
fi

signature_unavailable() {
  if [[ "$action" == update ]]; then
    exit 1
  fi
  printf 'ML-only mode is ready. Start with ./scripts/start.sh.\n' >&2
  exit 0
}

if [[ -z "${CS565_SURICATA_EXECUTABLE:-}" ]] &&
   ! python -c 'from network_forensics.forensics.suricata_config import discover_paths; raise SystemExit(not discover_paths().executable)'; then
  case "$(uname -s)" in
    Darwin)
      if ! command -v brew >/dev/null; then
        printf 'Suricata unavailable. Install Homebrew and rerun setup for hybrid scans.\n' >&2
        signature_unavailable
      fi
      brew install suricata || signature_unavailable
      export PATH="$(brew --prefix)/bin:$PATH"
      ;;
    Linux)
      printf 'Install Suricata with your package manager. On Debian/Ubuntu run:\n' >&2
      printf '  sudo apt update && sudo apt install suricata suricata-update\n' >&2
      signature_unavailable
      ;;
    *)
      printf 'Install Suricata for your platform and make it available on PATH.\n' >&2
      signature_unavailable
      ;;
  esac
fi
if [[ -z "${CS565_SURICATA_EXECUTABLE:-}${CS565_SURICATA_CONFIG:-}${CS565_SURICATA_RULES:-}" ]] &&
   ! command -v suricata-update >/dev/null; then
  if [[ "$action" == update ]] || ! python -m network_forensics.forensics.local_setup check >/dev/null; then
    python -m pip install 'suricata-update==1.3.3' || signature_unavailable
  fi
fi
if ! python -m network_forensics.forensics.local_setup "$action"; then
  printf 'Signature setup did not complete.\n' >&2
  signature_unavailable
fi
printf 'All detection engines are ready. Start with ./scripts/start.sh.\n'
