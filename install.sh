#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────
#  LlamaQ Installer — Bootstrapper Script
#  
#  Usage:
#    curl -sSL https://raw.githubusercontent.com/Apollo-Approach/LLamaQ/main/install.sh | bash
#
#  Or run locally:
#    chmod +x install.sh && ./install.sh
# ─────────────────────────────────────────────────────────────────────

set -euo pipefail

# ── Configuration ────────────────────────────────────────────────────
REPO="Apollo-Approach/LLamaQ"
INSTALL_DIR="/usr/local/bin"
BINARY_NAME="llamaq"

# ── Colors (Pip-Boy style) ───────────────────────────────────────────
GREEN='\033[0;32m'
AMBER='\033[0;33m'
RED='\033[0;31m'
DIM='\033[2m'
BOLD='\033[1m'
NC='\033[0m' # No Color

pip_green() { echo -e "${GREEN}${BOLD}$1${NC}"; }
pip_amber() { echo -e "${AMBER}$1${NC}"; }
pip_red()   { echo -e "${RED}${BOLD}$1${NC}"; }
pip_dim()   { echo -e "${DIM}$1${NC}"; }

# ── Banner ───────────────────────────────────────────────────────────
echo ""
pip_green "    ╔═══════════════════════════════════════════════╗"
pip_green "    ║         LlamaQ Installer v1.0                 ║"
pip_green "    ║         Hardened Ollama Security Gateway       ║"
pip_green "    ╚═══════════════════════════════════════════════╝"
echo ""

# ── Step 1: Detect Platform ─────────────────────────────────────────
pip_amber "  [1/5] Detecting platform..."

OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m)

case "$ARCH" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *)
        pip_red "  ERROR: Unsupported architecture: $ARCH"
        exit 1
        ;;
esac

case "$OS" in
    linux)  PLATFORM="linux" ;;
    darwin) PLATFORM="darwin" ;;
    *)
        pip_red "  ERROR: Unsupported OS: $OS"
        exit 1
        ;;
esac

ARTIFACT="llamaq-${PLATFORM}-${ARCH}"
pip_dim "         Platform: ${PLATFORM}/${ARCH}"

# ── Step 2: Check Prerequisites ─────────────────────────────────────
pip_amber "  [2/5] Checking prerequisites..."

# Check for curl or wget
if command -v curl &> /dev/null; then
    DOWNLOADER="curl"
elif command -v wget &> /dev/null; then
    DOWNLOADER="wget"
else
    pip_red "  ERROR: Neither curl nor wget found. Install one and retry."
    exit 1
fi
pip_dim "         Downloader: $DOWNLOADER"

# Check for Ollama
if command -v ollama &> /dev/null; then
    OLLAMA_VERSION=$(ollama --version 2>/dev/null || echo "unknown")
    pip_green "    [OK] Ollama found: $OLLAMA_VERSION"
    
    # Check if Ollama is on default port (needs rebinding)
    if ss -tlnp 2>/dev/null | grep -q ":11434 " || netstat -tlnp 2>/dev/null | grep -q ":11434 "; then
        pip_amber "    [!!] Ollama is currently listening on :11434"
        pip_amber "         LlamaQ needs this port. You'll need to rebind Ollama."
        pip_dim "         Set OLLAMA_HOST=127.0.0.1:11435 in your Ollama config."
    fi
else
    pip_amber "    [--] Ollama not found on this system."
    pip_dim "         Install Ollama first: https://ollama.com/download"
    echo ""
    read -p "         Continue anyway? (y/N): " CONTINUE
    if [[ "$CONTINUE" != "y" && "$CONTINUE" != "Y" ]]; then
        pip_dim "  Aborted."
        exit 0
    fi
fi

# ── Step 3: Download Binary ─────────────────────────────────────────
pip_amber "  [3/5] Downloading LlamaQ..."

# Get latest release URL from GitHub
LATEST_URL="https://api.github.com/repos/${REPO}/releases/latest"

if [ "$DOWNLOADER" = "curl" ]; then
    DOWNLOAD_URL=$(curl -sSL "$LATEST_URL" | grep "browser_download_url.*${ARTIFACT}" | head -1 | cut -d '"' -f 4)
else
    DOWNLOAD_URL=$(wget -qO- "$LATEST_URL" | grep "browser_download_url.*${ARTIFACT}" | head -1 | cut -d '"' -f 4)
fi

if [ -z "$DOWNLOAD_URL" ]; then
    # Fallback: try direct binary from main branch
    DOWNLOAD_URL="https://github.com/${REPO}/releases/latest/download/${ARTIFACT}"
    pip_dim "         Using fallback URL: $DOWNLOAD_URL"
fi

TMP_DIR=$(mktemp -d)
TMP_FILE="${TMP_DIR}/${BINARY_NAME}"

pip_dim "         Source: $DOWNLOAD_URL"

if [ "$DOWNLOADER" = "curl" ]; then
    curl -sSL -o "$TMP_FILE" "$DOWNLOAD_URL" || {
        pip_red "  ERROR: Download failed."
        pip_dim "         If this is a local install, copy the binary manually:"
        pip_dim "         sudo cp llamaq-linux ${INSTALL_DIR}/${BINARY_NAME}"
        rm -rf "$TMP_DIR"
        exit 1
    }
else
    wget -q -O "$TMP_FILE" "$DOWNLOAD_URL" || {
        pip_red "  ERROR: Download failed."
        rm -rf "$TMP_DIR"
        exit 1
    }
fi

chmod +x "$TMP_FILE"
pip_green "    [OK] Downloaded successfully"

# ── Step 4: Install Binary ──────────────────────────────────────────
pip_amber "  [4/5] Installing to ${INSTALL_DIR}..."

if [ -w "$INSTALL_DIR" ]; then
    mv "$TMP_FILE" "${INSTALL_DIR}/${BINARY_NAME}"
else
    sudo mv "$TMP_FILE" "${INSTALL_DIR}/${BINARY_NAME}"
fi

rm -rf "$TMP_DIR"

# Verify installation
if command -v "$BINARY_NAME" &> /dev/null; then
    INSTALLED_VERSION=$("$BINARY_NAME" version 2>/dev/null || echo "installed")
    pip_green "    [OK] LlamaQ installed: $INSTALLED_VERSION"
else
    pip_red "  ERROR: Installation verification failed."
    pip_dim "         Check that ${INSTALL_DIR} is in your PATH."
    exit 1
fi

# ── Step 5: Install systemd service (optional) ──────────────────────
pip_amber "  [5/5] System service setup..."

if command -v systemctl &> /dev/null; then
    echo ""
    read -p "         Install LlamaQ as a systemd service? (y/N): " INSTALL_SERVICE
    
    if [[ "$INSTALL_SERVICE" = "y" || "$INSTALL_SERVICE" = "Y" ]]; then
        SYSTEMD_UNIT="[Unit]
Description=LlamaQ - Hardened Ollama Security Gateway
After=network.target ollama.service
Wants=ollama.service

[Service]
Type=simple
Environment="HOME=/root"
ExecStart=${INSTALL_DIR}/${BINARY_NAME} serve
Restart=always
RestartSec=3
ProtectSystem=full
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target"

        echo "$SYSTEMD_UNIT" | sudo tee /etc/systemd/system/llamaq.service > /dev/null
        sudo systemctl daemon-reload
        pip_green "    [OK] Systemd service installed"
        pip_dim "         Enable with: sudo systemctl enable --now llamaq"
    else
        pip_dim "         Skipped."
    fi
else
    pip_dim "         systemd not detected — skipping service installation."
fi

# ── Done ─────────────────────────────────────────────────────────────
echo ""
pip_green "  ╔═══════════════════════════════════════════════╗"
pip_green "  ║         INSTALLATION COMPLETE                  ║"
pip_green "  ╚═══════════════════════════════════════════════╝"
echo ""
pip_amber "  Next: Run the interactive setup wizard:"
echo ""
pip_green "    llamaq setup"
echo ""
pip_dim "  This will configure your deployment mode, TLS certificates,"
pip_dim "  and optional Telegram notifications."
echo ""
