#!/bin/sh
# Builds Defense and installs it with its background agent.
# Run as your normal user; it asks for sudo only for the install step.
set -eu
cd "$(dirname "$0")"

if [ "${1:-}" = "--uninstall" ]; then
  sudo systemctl disable --now defense-agent.service 2>/dev/null || true
  sudo rm -f /etc/systemd/system/defense-agent.service /usr/local/bin/defense \
    /usr/local/share/applications/defense.desktop /usr/local/share/icons/hicolor/scalable/apps/defense.svg
  sudo systemctl daemon-reload
  echo "Defense was removed. Its history is still in /var/lib/defense."
  exit 0
fi

[ "$(uname -s)" = Linux ] || { echo "Defense installs on Linux only." >&2; exit 1; }
[ "$(id -u)" -ne 0 ] || { echo "Run this as your normal user, not with sudo." >&2; exit 1; }

PATH="$HOME/.cargo/bin:$PATH"
command -v cc >/dev/null || { echo "Missing C linker. Run: sudo apt install build-essential" >&2; exit 1; }
v=$(rustc --version 2>/dev/null | cut -d' ' -f2) || true
if [ -z "$v" ] || [ "$(printf '%s\n1.85.0\n' "$v" | sort -V | head -n1)" != 1.85.0 ]; then
  echo "Rust 1.85 or newer is needed (found: ${v:-none}). Get it from https://rustup.rs" >&2
  exit 1
fi

cargo build --release --locked

group=$(id -gn)
unit=$(mktemp)
trap 'rm -f "$unit"' EXIT
sed "s/@GROUP@/$group/" packaging/defense-agent.service > "$unit"
sudo install -Dm755 target/release/defense /usr/local/bin/defense
sudo install -Dm644 packaging/defense.desktop /usr/local/share/applications/defense.desktop
sudo install -Dm644 packaging/defense.svg /usr/local/share/icons/hicolor/scalable/apps/defense.svg
sudo install -Dm644 "$unit" /etc/systemd/system/defense-agent.service
sudo systemctl daemon-reload
sudo systemctl enable defense-agent.service
sudo systemctl restart defense-agent.service
sleep 3
if systemctl is-active --quiet defense-agent.service; then
  echo "Done. Open \"Defense\" from the applications menu, or run: defense"
else
  echo "Installed, but the background agent did not start. See: sudo journalctl -u defense-agent" >&2
  exit 1
fi
