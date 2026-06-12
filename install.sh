#!/usr/bin/env bash
#
# Swiss Cyber Knife installer (Debian / Kali, apt-based).
# Installs the PyQt6 GUI toolkit and every external tool the app drives.
#
set -euo pipefail

# Re-run with root if needed (preserve env so apt proxy settings survive).
if [[ "${EUID}" -ne 0 ]]; then
    echo "[*] Elevating with sudo..."
    exec sudo -E bash "$0" "$@"
fi

# GUI toolkit + CLI tools the panels shell out to.
PKGS=(
    python3
    python3-pyqt6
    nmap
    bettercap
    responder
    driftnet
)

echo "[*] Updating package lists..."
apt-get update

echo "[*] Installing: ${PKGS[*]}"
apt-get install -y "${PKGS[@]}"

# ettercap ships as either text-only (CLI) or graphical; prefer the lighter
# text-only build, fall back to graphical if that name is unavailable.
echo "[*] Installing ettercap..."
apt-get install -y ettercap-text-only || apt-get install -y ettercap-graphical

chmod +x "$(dirname "$0")/main.py" 2>/dev/null || true

echo
echo "[+] Done. Launch with:"
echo "      sudo python3 $(dirname "$0")/main.py"
