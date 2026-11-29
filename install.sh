#!/bin/sh
# Created by anvex2012
# Installs the latest version of Gauntler (desktop app + "gauntler" command) with a single command:
#
#   curl -fsSL https://raw.githubusercontent.com/anvex2012/Gauntler/main/install.sh | sh
#
# Files downloaded with curl are not quarantined by macOS: the app opens right away, without the
# "Apple cannot verify…" block shown for apps downloaded from the browser.
# Optional variables: GAUNTLER_DEST (installation folder), GAUNTLER_NO_OPEN=1 (do not open the app).
set -eu

REPO="anvex2012/Gauntler"
API="https://api.github.com/repos/$REPO/releases/latest"

say()  { printf '\033[1;34m▸\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m✔\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m✖\033[0m %s\n' "$*" >&2; exit 1; }

command -v curl >/dev/null 2>&1 || fail "curl is required."
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

OS=$(uname -s)
ARCH=$(uname -m)
case "$OS" in
  Darwin)
    [ "$ARCH" = "arm64" ] || fail "The app is for Macs with Apple silicon (M1 and later). On an Intel Mac use the terminal version: https://github.com/$REPO/blob/main/INSTRUCTIONS.md"
    PATTERN='macOS-arm64\.zip' ;;
  Linux)
    case "$ARCH" in
      x86_64|amd64) PATTERN='Linux-x64\.tar\.gz' ;;
      aarch64|arm64) PATTERN='Linux-arm64\.tar\.gz' ;;
      *) fail "No Linux package for $ARCH (only x86_64 and ARM64). Use the terminal version: https://github.com/$REPO/blob/main/INSTRUCTIONS.md" ;;
    esac ;;
  MINGW*|MSYS*|CYGWIN*) fail "On Windows run this in PowerShell instead:  irm https://raw.githubusercontent.com/$REPO/main/install.ps1 | iex" ;;
  *) fail "System not supported by this script ($OS). On Windows, in PowerShell:  irm https://raw.githubusercontent.com/$REPO/main/install.ps1 | iex" ;;
esac

say "Looking for the latest version of Gauntler…"
JSON=$(curl -fsSL -H 'Accept: application/vnd.github+json' "$API") || fail "Unable to reach GitHub."
URL=$(printf '%s' "$JSON" | grep -o '"browser_download_url": *"[^"]*"' | sed 's/.*"\(https[^"]*\)"/\1/' | grep -E "$PATTERN" | head -n 1)
SUMS=$(printf '%s' "$JSON" | grep -o '"browser_download_url": *"[^"]*SHA256SUMS.txt"' | sed 's/.*"\(https[^"]*\)"/\1/' | head -n 1)
[ -n "$URL" ] || fail "No package for this system ($OS $ARCH) in the latest release."
FILE=$(basename "$URL")

say "Downloading ${FILE}…"
curl -fL --progress-bar -o "$TMP/$FILE" "$URL" || fail "Download failed."
# The fingerprint is mandatory: without it nothing is installed
[ -n "$SUMS" ] || fail "SHA256SUMS.txt not found in the release: nothing installed."
curl -fsSL -o "$TMP/SHA256SUMS.txt" "$SUMS" || fail "Unable to download SHA256SUMS.txt: nothing installed."
EXPECTED=$(grep " $FILE\$" "$TMP/SHA256SUMS.txt" | cut -d' ' -f1)
[ -n "$EXPECTED" ] || fail "$FILE is not listed in SHA256SUMS.txt: nothing installed."
if command -v shasum >/dev/null 2>&1; then ACTUAL=$(shasum -a 256 "$TMP/$FILE" | cut -d' ' -f1); else ACTUAL=$(sha256sum "$TMP/$FILE" | cut -d' ' -f1); fi
[ "$EXPECTED" = "$ACTUAL" ] || fail "SHA-256 fingerprint does not match: damaged or altered file, nothing installed."
ok "File verified (SHA-256 $ACTUAL)"

if [ "$OS" = "Darwin" ]; then
  DEST=${GAUNTLER_DEST:-/Applications}
  if [ ! -w "$DEST" ]; then DEST="$HOME/Applications"; mkdir -p "$DEST"; fi
  say "Installing Gauntler in ${DEST}…"
  ditto -x -k "$TMP/$FILE" "$TMP/app"
  [ -d "$TMP/app/Gauntler.app" ] || fail "Invalid archive."
  pkill -x Gauntler 2>/dev/null || true
  rm -rf "$DEST/Gauntler.app"
  ditto "$TMP/app/Gauntler.app" "$DEST/Gauntler.app"
  ok "Gauntler installed: $DEST/Gauntler.app"
  if [ -z "${GAUNTLER_NO_OPEN:-}" ]; then
    open "$DEST/Gauntler.app"
    ok "App opened: on first launch it installs the \"gauntler\" command, ClamAV and bsdtar by itself."
  fi
else
  DEST=${GAUNTLER_DEST:-$HOME/.local/share/gauntler}
  say "Installing Gauntler in ${DEST}…"
  mkdir -p "$TMP/x"
  tar -xzf "$TMP/$FILE" -C "$TMP/x"
  SRC=$(find "$TMP/x" -mindepth 1 -maxdepth 1 -type d | head -n 1)
  rm -rf "$DEST"
  mkdir -p "$(dirname "$DEST")"
  mv "$SRC" "$DEST"
  ok "Gauntler installed: $DEST"
  # Libraries the app needs that are missing on this system (minimal or server installs)
  missing() { ldd "$DEST/gauntler-app" 2>/dev/null | awk '/not found/ {print $1}' | tr '\n' ' '; }
  INNER="$DEST/install.sh"; [ -x "$INNER" ] || INNER="$DEST/installa.sh"
  # Menu entry + "gauntler" command. stdin from /dev/null: with "curl … | sh" it is this very script
  CMD_OK=1
  if "$INNER" </dev/null; then
    ok "\"gauntler\" command installed"
  else
    CMD_OK=0
    printf '\033[1;33m!\033[0m %s\n' "The \"gauntler\" command could not be installed." >&2
    LIBS=$(missing); [ -z "$LIBS" ] || printf '  %s\n  %s\n' "Missing system libraries: $LIBS" "Ubuntu/Debian: sudo apt install libnss3 libgtk-3-0 libgbm1 libasound2 libxss1  (Fedora: sudo dnf install nss gtk3 mesa-libgbm alsa-lib)" >&2
  fi
  if [ -z "${GAUNTLER_NO_OPEN:-}" ]; then
    if [ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
      say "No graphical session here: open the app later from the applications menu, or with: $DEST/gauntler"
    else
      # Detached from this terminal (setsid + nohup), so closing the terminal does not close the app
      LOG="$HOME/.gauntler/app-start.log"; mkdir -p "$HOME/.gauntler"
      if command -v setsid >/dev/null 2>&1; then nohup setsid "$DEST/gauntler" </dev/null >"$LOG" 2>&1 &
      else nohup "$DEST/gauntler" </dev/null >"$LOG" 2>&1 &
      fi
      PID=$!
      sleep 3
      if kill -0 "$PID" 2>/dev/null || pgrep -f "$DEST/gauntler-app" >/dev/null 2>&1; then
        ok "App opened: on first launch it installs ClamAV and bsdtar by itself."
      else
        printf '\033[1;33m!\033[0m %s\n' "The app did not start. Last messages ($LOG):" >&2
        tail -n 15 "$LOG" >&2 || true
        LIBS=$(missing); [ -z "$LIBS" ] || printf '  %s\n' "Missing system libraries: $LIBS" >&2
      fi
    fi
  fi
fi

echo
if [ "${CMD_OK:-1}" = 1 ]; then ok "Done. In a new terminal window type: gauntler"
else fail "Installation incomplete: see the messages above."
fi
