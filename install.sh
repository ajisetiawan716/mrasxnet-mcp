#!/bin/sh
set -eu

# ==============================================================================
# Universal Auto-Installer for OpenWrt & Linux MCP Server
# Supports: OpenWrt (procd) & Debian/Ubuntu/Linux (systemd)
# Usage:
#   sh install.sh                  (Interactive install)
#   sh install.sh --update         (Update binary only, keep /etc/mcp-server.env)
#   sh install.sh --uninstall      (Remove service, binary, and optionally env)
# ==============================================================================

GITHUB_REPO="${GITHUB_REPO:-ajisetiawan716/mrasxnet-mcp}"
RELEASE_TAG="${RELEASE_TAG:-latest}"
ENV_FILE="/etc/mcp-server.env"
MODE="install"

for arg in "$@"; do
    case "$arg" in
        --update) MODE="update" ;;
        --uninstall) MODE="uninstall" ;;
        --non-interactive) NON_INTERACTIVE="1" ;;
    esac
done
NON_INTERACTIVE="${NON_INTERACTIVE:-0}"

# Deteksi OS & lokasi binary default
IS_OPENWRT=0
if [ -f /etc/openwrt_release ] || command -v procd >/dev/null 2>&1; then
    IS_OPENWRT=1
    BIN_DIR="${BIN_DIR:-/root/bin}"
else
    BIN_DIR="${BIN_DIR:-/usr/local/bin}"
fi
BIN_PATH="$BIN_DIR/mcp-server"

log_info()  { printf "\033[1;34m[INFO]\033[0m %s\n" "$1"; }
log_ok()    { printf "\033[1;32m[OK]\033[0m %s\n" "$1"; }
log_warn()  { printf "\033[1;33m[WARN]\033[0m %s\n" "$1"; }
log_err()   { printf "\033[1;31m[ERROR]\033[0m %s\n" "$1" >&2; }

if [ "$(id -u)" -ne 0 ]; then
    log_err "Jalankan installer ini sebagai root (sudo sh install.sh)."
    exit 1
fi

detect_arch() {
    machine="$(uname -m)"
    case "$machine" in
        aarch64|arm64) echo "linux-arm64" ;;
        x86_64|amd64)  echo "linux-amd64" ;;
        armv7l|armv7)  echo "linux-armv7" ;;
        mipsel|mipsle) echo "linux-mipsle" ;;
        mips)          echo "linux-mips" ;;
        *)
            log_err "Arsitektur CPU tidak didukung: $machine"
            exit 1
            ;;
    esac
}

download_file() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dest" "$url"
    else
        log_err "Tidak ditemukan curl maupun wget. Pasang salah satu terlebih dahulu."
        exit 1
    fi
}

generate_secret() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 24
    else
        head -c 24 /dev/urandom | hexdump -v -e '/1 "%02x"'
    fi
}

service_stop() {
    if [ "$IS_OPENWRT" -eq 1 ]; then
        [ -x /etc/init.d/mcp-server ] && /etc/init.d/mcp-server stop >/dev/null 2>&1 || true
    elif command -v systemctl >/dev/null 2>&1; then
        systemctl stop mcp-server >/dev/null 2>&1 || true
    fi
}

service_start() {
    if [ "$IS_OPENWRT" -eq 1 ]; then
        /etc/init.d/mcp-server enable
        /etc/init.d/mcp-server start
    elif command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload
        systemctl enable mcp-server
        systemctl restart mcp-server
    else
        log_warn "Init system tidak dikenal. Jalankan manual: set -a; . $ENV_FILE; set +a; $BIN_PATH"
    fi
}

# ==============================================================================
# MODE UNINSTALL
# ==============================================================================
if [ "$MODE" = "uninstall" ]; then
    log_info "Menghentikan dan menghapus service mcp-server..."
    service_stop
    if [ "$IS_OPENWRT" -eq 1 ] && [ -f /etc/init.d/mcp-server ]; then
        /etc/init.d/mcp-server disable >/dev/null 2>&1 || true
        rm -f /etc/init.d/mcp-server
    elif command -v systemctl >/dev/null 2>&1 && [ -f /etc/systemd/system/mcp-server.service ]; then
        systemctl disable mcp-server >/dev/null 2>&1 || true
        rm -f /etc/systemd/system/mcp-server.service
        systemctl daemon-reload
    fi
    rm -f "$BIN_PATH"
    log_ok "Binary dan service berhasil dihapus. File $ENV_FILE tetap disimpan (hapus manual jika perlu)."
    exit 0
fi

# ==============================================================================
# DOWNLOAD BINARY SESUAI ARSITEKTUR
# ==============================================================================
ARCH="$(detect_arch)"
mkdir -p "$BIN_DIR"
TMP_BIN="/tmp/mcp-server.download.$$"

PRIMARY_URL="https://github.com/${GITHUB_REPO}/releases/download/${RELEASE_TAG}/mcp-server-${ARCH}"
FALLBACK_URL="https://github.com/${GITHUB_REPO}/releases/download/${RELEASE_TAG}/mcp-server"

log_info "Mendeteksi arsitektur: $ARCH (Repo: $GITHUB_REPO)"
log_info "Mengunduh binary dari GitHub Releases..."

if ! download_file "$PRIMARY_URL" "$TMP_BIN" 2>/dev/null; then
    log_warn "Asset mcp-server-${ARCH} tidak ditemukan, mencoba fallback asset mcp-server..."
    if ! download_file "$FALLBACK_URL" "$TMP_BIN"; then
        rm -f "$TMP_BIN"
        log_err "Gagal mengunduh binary dari GitHub Releases. Pastikan release '${RELEASE_TAG}' sudah dipublikasikan."
        exit 1
    fi
fi

service_stop
mv "$TMP_BIN" "$BIN_PATH"
chmod +x "$BIN_PATH"
log_ok "Binary terpasang di $BIN_PATH"

if [ "$MODE" = "update" ] && [ -f "$ENV_FILE" ]; then
    log_info "Mode update: mempertahankan konfigurasi $ENV_FILE yang sudah ada."
    service_start
    sleep 1
    log_ok "Update selesai! Health check: $(curl -fsS http://127.0.0.1:8787/health 2>/dev/null || echo 'Cek log service')"
    exit 0
fi

# ==============================================================================
# KONFIGURASI INTERAKTIF / ENV (/etc/mcp-server.env)
# ==============================================================================
prompt_var() {
    var_name="$1"
    prompt_text="$2"
    default_val="$3"
    eval current_val="\${$var_name:-}"

    if [ -n "$current_val" ]; then
        printf "%s" "$current_val"
        return
    fi

    if [ "$NON_INTERACTIVE" = "1" ]; then
        printf "%s" "$default_val"
        return
    fi

    printf "%s [%s]: " "$prompt_text" "$default_val" >&2
    read -r user_input </dev/tty || user_input=""
    if [ -z "$user_input" ]; then
        printf "%s" "$default_val"
    else
        printf "%s" "$user_input"
    fi
}

if [ -f "$ENV_FILE" ] && [ "$NON_INTERACTIVE" != "1" ]; then
    printf "File %s sudah ada. Timpa konfigurasi? (y/N): " "$ENV_FILE"
    read -r overwrite_ans </dev/tty || overwrite_ans="n"
    case "$overwrite_ans" in
        y|Y) ;;
        *)
            log_info "Mempertahankan $ENV_FILE yang lama dan memulai ulang service..."
            service_start
            exit 0
            ;;
    esac
fi

DEFAULT_KEY="$(generate_secret)"
SERVER_NAME="$(prompt_var MCP_SERVER_NAME "Nama MCP Server" "openwrt-mcp-server")"
LISTEN_ADDR="$(prompt_var MCP_LISTEN_ADDR "Listen Address (gunakan 127.0.0.1:8787 jika via Tunnel)" "127.0.0.1:8787")"
ALLOWED_DIRS_VAL="$(prompt_var ALLOWED_DIRS "Direktori workspace yang diizinkan (pisahkan koma)" "/opt/workspace")"
FIRST_DIR="$(printf "%s" "$ALLOWED_DIRS_VAL" | cut -d',' -f1)"
DEFAULT_WORKDIR_VAL="$(prompt_var DEFAULT_WORKDIR "Direktori kerja default" "$FIRST_DIR")"
API_KEY_VAL="$(prompt_var MCP_API_KEY "MCP API Key (Bearer Token)" "$DEFAULT_KEY")"
TG_TOKEN_VAL="$(prompt_var TELEGRAM_BOT_TOKEN "Telegram Bot Token untuk approval (kosongkan jika mode read-only)" "")"
TG_CHAT_VAL="$(prompt_var TELEGRAM_CHAT_ID "Telegram Chat ID numerik pemilik" "0")"
EXTRA_SCRIPTS_VAL="$(prompt_var EXTRA_SAFE_SCRIPTS "Path skrip aman tambahan (opsional, pisahkan koma)" "")"

mkdir -p "$FIRST_DIR"

cat > "$ENV_FILE" <<EOF
MCP_SERVER_NAME="${SERVER_NAME}"
MCP_LISTEN_ADDR="${LISTEN_ADDR}"
MCP_API_KEY="${API_KEY_VAL}"
ALLOWED_DIRS="${ALLOWED_DIRS_VAL}"
DEFAULT_WORKDIR="${DEFAULT_WORKDIR_VAL}"
TELEGRAM_BOT_TOKEN="${TG_TOKEN_VAL}"
TELEGRAM_CHAT_ID="${TG_CHAT_VAL}"
EXTRA_SAFE_BINS=""
EXTRA_SAFE_SCRIPTS="${EXTRA_SCRIPTS_VAL}"
SMOKE_TEST_CMD=""
APPROVAL_TIMEOUT_SEC="60"
COMMAND_TIMEOUT_SEC="45"
MAX_OUTPUT_CHARS="7500"
EOF
chmod 600 "$ENV_FILE"
log_ok "Konfigurasi disimpan aman di $ENV_FILE (chmod 600)"

# ==============================================================================
# REGISTRASI SYSTEM SERVICE (PROCD / SYSTEMD)
# ==============================================================================
if [ "$IS_OPENWRT" -eq 1 ]; then
    cat > /etc/init.d/mcp-server <<EOF
#!/bin/sh /etc/rc.common

START=95
STOP=10
USE_PROCD=1

start_service() {
    procd_open_instance
    procd_set_param command /bin/sh -c "set -a; . ${ENV_FILE}; set +a; exec ${BIN_PATH}"
    procd_set_param respawn \${respawn_threshold:-3600} \${respawn_timeout:-5} \${respawn_retry:-5}
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}
EOF
    chmod +x /etc/init.d/mcp-server
    log_ok "Service OpenWrt procd dibuat di /etc/init.d/mcp-server"
elif command -v systemctl >/dev/null 2>&1; then
    cat > /etc/systemd/system/mcp-server.service <<EOF
[Unit]
Description=Self-Hosted Go MCP Server (${SERVER_NAME})
After=network.target

[Service]
Type=simple
EnvironmentFile=${ENV_FILE}
ExecStart=${BIN_PATH}
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
    log_ok "Service systemd dibuat di /etc/systemd/system/mcp-server.service"
fi

service_start
sleep 1

printf "\n====================================================================\n"
log_ok "INSTALASI MCP SERVER SELESAI!"
printf "====================================================================\n"
printf "Endpoint Lokal : http://%s/mcp\n" "$LISTEN_ADDR"
printf "Bearer API Key : %s\n" "$API_KEY_VAL"
printf "File Config    : %s\n\n" "$ENV_FILE"
printf "Contoh Konfigurasi JSON Client MCP (LobeChat / Cursor / Gemini CLI):\n"
cat <<EOF
{
  "mcpServers": {
    "${SERVER_NAME}": {
      "type": "streamable-http",
      "url": "https://mcp.domain-anda.com/mcp",
      "headers": {
        "Authorization": "Bearer ${API_KEY_VAL}"
      }
    }
  }
}
EOF
printf "====================================================================\n"
