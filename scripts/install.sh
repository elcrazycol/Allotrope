#!/usr/bin/env bash
# Allotrope (ATP/1) one-command server installer for Debian/Ubuntu VPS.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/elcrazycol/Allotrope/main/scripts/install.sh | sudo bash
# or unattended:
#   curl -fsSL .../install.sh | sudo bash -s -- --domain status.example.com --email you@example.com --name "My server" --yes
#
# Installs: identity, Let's Encrypt cert (if domain given; TCP/80 needed once),
# NAT/ip_forward, atp-tls (TCP/443, TLS/WS), atp-media (UDP/443, DTLS-SRTP),
# enables systemd autostart and prints a subscription key (ATP1-...).

set -Eeuo pipefail

REPO="elcrazycol/Allotrope"
BRANCH="${ATP_BRANCH:-main}"
RAW_BASE="https://raw.githubusercontent.com/${REPO}/${BRANCH}"
RELEASE_BASE="https://github.com/${REPO}/releases/latest/download"
BIN="/usr/local/bin/atp"
ETC="/etc/allotrope"
WIKI_URL="https://elcrazycol.github.io/Allotrope/"
RELEASES_URL="https://github.com/${REPO}/releases/latest"

DOMAIN="${ATP_DOMAIN:-}"
EMAIL="${ATP_EMAIL:-}"
SERVER_NAME="${ATP_NAME:-}"
PUBLIC_IP="${ATP_PUBLIC_IP:-}"
NO_TLS="${ATP_NO_TLS:-0}"
YES="${ATP_NONINTERACTIVE:-0}"
FORCE_DNS="${ATP_FORCE_DNS:-0}"

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'; C_DIM=$'\033[2m'
  C_BLUE=$'\033[38;5;75m'; C_GREEN=$'\033[38;5;42m'; C_RED=$'\033[38;5;203m'; C_YELLOW=$'\033[38;5;214m'
else
  C_RESET=""; C_BOLD=""; C_DIM=""; C_BLUE=""; C_GREEN=""; C_RED=""; C_YELLOW=""
fi
info() { printf '%s==>%s %s\n' "$C_BLUE" "$C_RESET" "$*"; }
ok()   { printf '%s  ok%s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn() { printf '%s  ! !%s %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2; }
die()  { printf '%s ERROR:%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; exit 1; }

usage() {
  cat <<'USAGE'
Allotrope server installer

Options:
  --domain <name>      Domain whose A/AAAA record points to this VPS (TLS/WS carrier + decoy).
                       Omit (or pass --no-tls) to install Media-only (DTLS-SRTP over UDP/443).
  --email <address>    Email for Let's Encrypt expiry notices (needed only with --domain).
  --name <name>        Server name shown in clients/subscription (default: Allotrope).
  --no-tls             Install only the Media (UDP/443) carrier; no domain/certbot needed.
  --yes                Non-interactive mode (all required values must be passed).
  --force-dns          Do not abort if the domain does not resolve to this server's public IP.
  -h, --help           Show this help.

Environment equivalents: ATP_DOMAIN, ATP_EMAIL, ATP_NAME, ATP_NO_TLS=1,
ATP_NONINTERACTIVE=1, ATP_FORCE_DNS=1, ATP_PUBLIC_IP.

The installer is safe to re-run: it keeps the existing identity seed and
Let's Encrypt certificate and updates the binary/systemd units/scripts.
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --email) EMAIL="${2:-}"; shift 2 ;;
    --name) SERVER_NAME="${2:-}"; shift 2 ;;
    --no-tls) NO_TLS=1; shift ;;
    --yes|-y|--non-interactive) YES=1; shift ;;
    --force-dns) FORCE_DNS=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "Unknown option: $1 (use --help)" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "Run as root:  curl -fsSL ${RAW_BASE}/scripts/install.sh | sudo bash"
[ "$(uname -s)" = "Linux" ] || die "This installer is for Linux (Debian/Ubuntu) servers."
command -v apt-get >/dev/null || die "Only apt-based distributions (Debian 12/13, Ubuntu 22.04/24.04) are supported."
command -v systemctl >/dev/null || die "systemd is required (KVM VPS)."

# Load defaults from a previous run (idempotent re-install).
CFG_DOMAIN=""; CFG_EMAIL=""; CFG_NAME=""; HAD_CONFIG=0
if [ -f "$ETC/install.env" ]; then
  # shellcheck disable=SC1090
  . "$ETC/install.env" || true
  HAD_CONFIG=1
fi
[ -n "$DOMAIN" ] || DOMAIN="${CFG_DOMAIN:-}"
[ -n "$EMAIL" ] || EMAIL="${CFG_EMAIL:-}"
[ -n "$SERVER_NAME" ] || SERVER_NAME="${CFG_NAME:-}"

ask() {
  local prompt="$1" default="${2:-}" value=""
  if [ "$YES" = "1" ] || [ ! -r /dev/tty ]; then
    printf '%s' "$default"
    return 0
  fi
  if [ -n "$default" ]; then
    read -r -p "$prompt [$default]: " value < /dev/tty || true
    printf '%s' "${value:-$default}"
  else
    read -r -p "$prompt: " value < /dev/tty || true
    printf '%s' "$value"
  fi
}

confirm() {
  local prompt="$1" answer=""
  if [ "$YES" = "1" ]; then return 0; fi
  if [ ! -r /dev/tty ]; then return 1; fi
  read -r -p "$prompt [y/N]: " answer < /dev/tty || true
  case "${answer:-}" in y|Y|yes|YES|д|Д|да|Да) return 0 ;; *) return 1 ;; esac
}

if [ "$YES" != "1" ]; then
  printf '\n%sAllotrope installer%s — self-hosted VPN exit (Debian/Ubuntu, KVM)\n\n' "$C_BOLD" "$C_RESET"
  if [ -z "$DOMAIN" ] && [ "$NO_TLS" != "1" ]; then
    printf '%sTLS/WS carrier (recommended):%s A-record of your domain must point to this server IP.\n' "$C_BOLD" "$C_RESET"
    printf '%sLeave the domain empty to install Media-only (UDP/443, no domain needed).%s\n' "$C_DIM" "$C_RESET"
    DOMAIN="$(ask 'Domain (e.g. status.example.com; empty = media only)' "$DOMAIN")"
  fi
else
  if [ -z "$DOMAIN" ] && [ "$NO_TLS" != "1" ]; then
    if [ "$HAD_CONFIG" = "1" ]; then
      # Previous install was Media-only (no domain saved).
      NO_TLS=1
    else
      die "--yes requires --domain <name> (or --no-tls for Media-only)"
    fi
  fi
fi

DOMAIN="$(printf '%s' "$DOMAIN" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
if [ -n "$DOMAIN" ] && ! printf '%s' "$DOMAIN" | grep -Eq '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$'; then
  die "Invalid domain: $DOMAIN"
fi
if [ -z "$DOMAIN" ]; then NO_TLS=1; fi
if [ "$NO_TLS" = "1" ]; then DOMAIN=""; fi

if [ -z "$SERVER_NAME" ]; then
  SERVER_NAME="$(ask 'Server name (for the multi-server list)' 'Allotrope')"
fi
[ -n "$SERVER_NAME" ] || SERVER_NAME="Allotrope"

if [ -n "$DOMAIN" ] && [ -z "$EMAIL" ]; then
  EMAIL="admin@${DOMAIN}"
  EMAIL="$(ask "Email for Let's Encrypt notices" "$EMAIL")"
fi

# Public IP (for DNS check and media-only subscription host).
# Minimal images may lack curl if the script was not fetched with it.
if ! command -v curl >/dev/null 2>&1; then
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends ca-certificates curl >/dev/null
fi
if [ -z "$PUBLIC_IP" ]; then
  PUBLIC_IP="$(curl -4 -fsS --max-time 8 https://api.ipify.org 2>/dev/null || true)"
  if ! printf '%s' "$PUBLIC_IP" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$'; then
    PUBLIC_IP="$(curl -4 -fsS --max-time 8 https://ifconfig.me/ip 2>/dev/null || true)"
  fi
fi
printf '%s' "$PUBLIC_IP" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' || PUBLIC_IP=""

if [ -n "$DOMAIN" ]; then
  DNS_IP="$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk 'NR==1 {print $1}' || true)"
  if [ -n "$PUBLIC_IP" ]; then
    if [ -z "$DNS_IP" ]; then
      warn "Domain $DOMAIN does not resolve yet (create an A record -> $PUBLIC_IP)."
      if [ "$FORCE_DNS" != "1" ]; then
        if [ "$YES" = "1" ] || ! confirm "Continue anyway? Let's Encrypt will likely fail."; then
          die "Create an A record for $DOMAIN -> $PUBLIC_IP and re-run (or use --force-dns)."
        fi
      fi
    elif [ "$DNS_IP" != "$PUBLIC_IP" ]; then
      warn "Domain $DOMAIN resolves to $DNS_IP, but this server's public IP is $PUBLIC_IP."
      warn "If you use Cloudflare proxy (orange cloud), switch it to DNS-only for certificate issuance."
      if [ "$FORCE_DNS" != "1" ]; then
        if [ "$YES" = "1" ] || ! confirm "Continue anyway? Let's Encrypt will likely fail."; then
          die "Point the A record to $PUBLIC_IP (DNS-only) and re-run (or use --force-dns)."
        fi
      fi
    else
      ok "DNS: $DOMAIN -> $PUBLIC_IP"
    fi
  fi
fi

# Preflight: TUN.
if [ ! -e /dev/net/tun ]; then
  modprobe tun 2>/dev/null || true
fi
[ -e /dev/net/tun ] || die "/dev/net/tun is missing. Use a KVM VPS (OpenVZ/LXC usually have no TUN)."

install_atomic() {
  local src="$1" dest="$2" tmp
  mkdir -p "$(dirname "$dest")"
  tmp="${dest}.new.$$"
  install -m 0755 "$src" "$tmp"
  # Atomic rename: safe even while the currently running `atp update` binary
  # is being replaced.
  mv -f "$tmp" "$dest"
}

export DEBIAN_FRONTEND=noninteractive
info "Installing base packages (apt)..."
apt-get update -qq
PKGS=(ca-certificates curl iproute2 iptables openssl procps sqlite3)
if [ -n "$DOMAIN" ]; then PKGS+=(certbot); fi
apt-get install -y -qq --no-install-recommends "${PKGS[@]}" >/dev/null
ok "Base packages installed"

# ---------------------------------------------------------------------------
# Binary: prebuilt Linux release if available, otherwise compile from source.
# ---------------------------------------------------------------------------
install_binary() {
  local arch asset tmp
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) asset="atp-linux-x86_64" ;;
    *) asset="" ;;
  esac
  if [ -n "$asset" ]; then
    tmp="$(mktemp)"
    info "Downloading prebuilt binary ($asset)..."
    if curl -fsSL --retry 2 --connect-timeout 15 "$RELEASE_BASE/$asset" -o "$tmp" \
       && chmod +x "$tmp" && "$tmp" --version >/dev/null 2>&1; then
      install_atomic "$tmp" "$BIN"
      rm -f "$tmp"
      ok "Installed $("$BIN" --version) to $BIN"
      return 0
    fi
    rm -f "$tmp"
    warn "Prebuilt binary unavailable for this system; building from source (may take a few minutes)..."
  else
    info "No prebuilt binary for $arch; building from source (may take a few minutes)..."
  fi

  info "Installing build tools..."
  apt-get install -y -qq --no-install-recommends build-essential pkg-config git >/dev/null

  if ! command -v cargo >/dev/null 2>&1 && [ ! -x /root/.cargo/bin/cargo ]; then
    info "Installing Rust toolchain (rustup, minimal profile)..."
    # rustup-init must be executable; /tmp may be mounted noexec on hardened hosts.
    export TMPDIR="${TMPDIR:-/var/tmp}"
    mkdir -p "$TMPDIR"
    curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal >/dev/null
  fi
  export PATH="/root/.cargo/bin:$PATH"

  # 1 GB VPS needs swap to link the release build.
  local mem_kb swap_kb
  mem_kb="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
  swap_kb="$(awk '/^SwapTotal:/ {print $2}' /proc/meminfo)"
  if [ "${mem_kb:-0}" -lt 1600000 ] && [ "${swap_kb:-0}" -lt 1000000 ] && [ ! -f /swapfile ]; then
    info "Creating 2 GB swap file for the build..."
    fallocate -l 2G /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=2048 status=none
    chmod 600 /swapfile
    mkswap /swapfile >/dev/null
    swapon /swapfile
    grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
  fi

  mkdir -p /opt/allotrope
  if [ -d /opt/allotrope/src/.git ]; then
    info "Updating source (${REPO}@${BRANCH})..."
    git -C /opt/allotrope/src fetch --quiet --depth 1 origin "$BRANCH"
    git -C /opt/allotrope/src checkout --quiet -B "$BRANCH" "origin/$BRANCH"
    git -C /opt/allotrope/src reset --quiet --hard "origin/$BRANCH"
  else
    info "Downloading source (${REPO}@${BRANCH})..."
    git clone --quiet --depth 1 --branch "$BRANCH" "https://github.com/${REPO}.git" /opt/allotrope/src
  fi
  info "Building atp (release, this is the slow part)..."
  (cd /opt/allotrope/src && CARGO_BUILD_JOBS=1 cargo build --release --locked -p atp-cli --bin atp)
  install_atomic /opt/allotrope/src/target/release/atp "$BIN"
  ok "Installed $("$BIN" --version) to $BIN"
}
install_binary

# Best-effort local firewall (cloud provider firewall still has to allow ports).
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow 443/tcp >/dev/null 2>&1 || true
  ufw allow 443/udp >/dev/null 2>&1 || true
  [ -z "$DOMAIN" ] || ufw allow 80/tcp >/dev/null 2>&1 || true
  ufw allow 8443/tcp >/dev/null 2>&1 || true
  ok "Opened 443/tcp, 443/udp (and 80/tcp) in ufw"
fi

# ---------------------------------------------------------------------------
# Identity (preserved on re-run).
# ---------------------------------------------------------------------------
info "Preparing server identity..."
mkdir -p "$ETC"
chmod 700 "$ETC"
if [ ! -s "$ETC/key.txt" ]; then
  "$BIN" keygen > "$ETC/key.txt"
  chmod 600 "$ETC/key.txt"
  ok "Generated new server identity"
else
  ok "Keeping existing server identity ($ETC/key.txt)"
fi
SEED="$(grep '^seed=' "$ETC/key.txt" | head -n1 | cut -d= -f2-)"
PUB="$(grep '^pubkey=' "$ETC/key.txt" | head -n1 | cut -d= -f2-)"
[ -n "$SEED" ] && [ -n "$PUB" ] || die "Cannot read seed/pubkey from $ETC/key.txt"
printf 'SEED=%s\n' "$SEED" > "$ETC/seed.env"
chmod 600 "$ETC/seed.env"

# ---------------------------------------------------------------------------
# Let's Encrypt certificate (only when TLS/WS is enabled).
# ---------------------------------------------------------------------------
CERT_DIR=""
if [ -n "$DOMAIN" ]; then
  CERT_DIR="/etc/letsencrypt/live/$DOMAIN"
  if [ ! -s "$CERT_DIR/fullchain.pem" ] || [ ! -s "$CERT_DIR/privkey.pem" ]; then
    info "Requesting Let's Encrypt certificate for $DOMAIN (standalone, port 80)..."
    if ss -ltn 2>/dev/null | grep -Eq '[:.]80[[:space:]]'; then
      die "TCP port 80 is already in use by another service. Stop it for certificate issuance (or use --no-tls), then re-run."
    fi
    if ! certbot certonly --standalone -d "$DOMAIN" --non-interactive --agree-tos \
         -m "$EMAIL" --keep-until-expiring --cert-name "$DOMAIN"; then
      die "certbot failed. Check that $DOMAIN A-record -> ${PUBLIC_IP:-this VPS}, port 80/tcp is open (cloud firewall too), and re-run."
    fi
    ok "Certificate issued: $CERT_DIR"
  else
    ok "Using existing certificate: $CERT_DIR"
  fi
  mkdir -p /etc/letsencrypt/renewal-hooks/deploy
  cat > /etc/letsencrypt/renewal-hooks/deploy/restart-atp-tls.sh <<'HOOK'
#!/bin/sh
systemctl restart atp-tls.service 2>/dev/null || true
HOOK
  chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/restart-atp-tls.sh
else
  ok "No domain -> TLS/WS carrier skipped; installing Media (UDP/443) only"
fi

# ---------------------------------------------------------------------------
# NAT + forwarding.
# ---------------------------------------------------------------------------
info "Writing NAT script and systemd units..."
PANEL_AUTH="--users-db /etc/allotrope/users.db"
PANEL_UI="--profile-key-file /etc/allotrope/subscription.txt --panel-bind 127.0.0.1:8088 --panel-token-file /etc/allotrope/panel.token --central-db /etc/allotrope/central.db"
AGENT_UI="--agent-bind 0.0.0.0:8443 --agent-token-file /etc/allotrope/agent.token"
if [ -z "$DOMAIN" ]; then
  MEDIA_UI="$PANEL_UI"
  TLS_UI=""
else
  MEDIA_UI=""
  TLS_UI="$PANEL_UI $AGENT_UI"
fi
cat > /usr/local/sbin/atp-nat.sh <<'NAT'
#!/bin/sh
# IPv4 forwarding + MASQUERADE for Allotrope TUN subnets (TLS 10.7.0.0/24, media 10.8.0.0/24).
set -eu
WAN="$(ip -4 route show default | awk '{print $5; exit}')"
[ -n "$WAN" ] || { echo "atp-nat: no default route" >&2; exit 1; }
sysctl -w net.ipv4.ip_forward=1 >/dev/null

add_rule() {
  table="$1"; shift
  iptables -t "$table" -C "$@" 2>/dev/null || iptables -t "$table" -A "$@"
}
for net in 10.7.0.0/24 10.8.0.0/24; do
  add_rule nat POSTROUTING -s "$net" -o "$WAN" -j MASQUERADE
  add_rule filter FORWARD -s "$net" -j ACCEPT
  add_rule filter FORWARD -d "$net" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  add_rule mangle FORWARD -s "$net" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
done
NAT
chmod 0755 /usr/local/sbin/atp-nat.sh
echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/99-atp.conf
sysctl -q -p /etc/sysctl.d/99-atp.conf || true

cat > /etc/systemd/system/atp-nat.service <<'UNIT'
[Unit]
Description=Allotrope IPv4 forwarding + NAT for tunnel subnets
After=network-online.target
Wants=network-online.target
Before=atp-tls.service atp-media.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/atp-nat.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT

cat > /etc/systemd/system/atp-media.service <<UNIT
[Unit]
Description=Allotrope DTLS-SRTP media exit (UDP 443)
After=network-online.target atp-nat.service
Wants=network-online.target atp-nat.service

[Service]
Type=simple
EnvironmentFile=/etc/allotrope/seed.env
ExecStart=/usr/local/bin/atp server --carrier media --bind 0.0.0.0:443 --seed \${SEED} --tun-address 10.8.0.1 --tun-peer 10.8.0.2 --tun-netmask 255.255.255.0 --tun-mtu 1280 --l3-fec 4+1 --media-profile voice $PANEL_AUTH $MEDIA_UI
Restart=always
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT

TLS_DOMAIN=""
if [ -n "$DOMAIN" ]; then
  TLS_DOMAIN="$DOMAIN"
  cat > /etc/systemd/system/atp-tls.service <<UNIT
[Unit]
Description=Allotrope TLS/WS exit (TCP 443)
After=network-online.target atp-nat.service
Wants=network-online.target atp-nat.service

[Service]
Type=simple
EnvironmentFile=/etc/allotrope/seed.env
ExecStart=/usr/local/bin/atp server --carrier tls --bind 0.0.0.0:443 --seed \${SEED} --cert ${CERT_DIR}/fullchain.pem --key ${CERT_DIR}/privkey.pem --ws-path /api/events --tun-address 10.7.0.1 --tun-peer 10.7.0.2 --tun-netmask 255.255.255.0 --tun-mtu 1280 --l3-fec 4+1 $PANEL_AUTH $TLS_UI
Restart=always
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT
else
  systemctl disable --now atp-tls.service >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/atp-tls.service
fi

# ---------------------------------------------------------------------------
# Subscription key (ATP1-...) and saved install defaults.
# ---------------------------------------------------------------------------
HOST="${DOMAIN:-$PUBLIC_IP}"
[ -n "$HOST" ] || HOST="$(hostname -f 2>/dev/null || hostname)"
KEY_ARGS=(--host "$HOST" --pubkey "$PUB" --name "$SERVER_NAME")
if [ -z "$TLS_DOMAIN" ]; then KEY_ARGS+=(--carrier media); fi
USERS_DB="$ETC/users.db"
if [ -s "$USERS_DB" ] && [ -s "$ETC/subscription.txt" ]; then
  # Keep the tokenized owner key from the previous install as template.
  SUBSCRIPTION="$(cat "$ETC/subscription.txt")"
else
  SUBSCRIPTION="$("$BIN" profile-key "${KEY_ARGS[@]}")"
  printf '%s\n' "$SUBSCRIPTION" > "$ETC/subscription.txt"
  chmod 600 "$ETC/subscription.txt"
fi

# Multi-user DB + owner key + admin panel token (idempotent).
PANEL_TOKEN_FILE="$ETC/panel.token"
if [ ! -s "$PANEL_TOKEN_FILE" ]; then
  (umask 077; openssl rand -hex 24 > "$PANEL_TOKEN_FILE")
  chmod 600 "$PANEL_TOKEN_FILE"
fi
AGENT_TOKEN_FILE="$ETC/agent.token"
if [ ! -s "$AGENT_TOKEN_FILE" ]; then
  (umask 077; openssl rand -hex 24 > "$AGENT_TOKEN_FILE")
  chmod 600 "$AGENT_TOKEN_FILE"
fi
if [ -z "$TLS_DOMAIN" ]; then
  INIT_CARRIER="media"; INIT_TUN="10.8.0.1"
else
  INIT_CARRIER="tls"; INIT_TUN="10.7.0.1"
fi
SUBSCRIPTION="$("$BIN" panel-init --users-db "$USERS_DB" --seed "$SEED" --carrier "$INIT_CARRIER" --tun-address "$INIT_TUN" --profile-key-file "$ETC/subscription.txt" --output "$ETC/subscription.txt" --name owner --max-devices 16)"
chmod 600 "$USERS_DB" "$ETC/subscription.txt" 2>/dev/null || true

{
  printf 'CFG_DOMAIN=%q\n' "$DOMAIN"
  printf 'CFG_EMAIL=%q\n' "$EMAIL"
  printf 'CFG_NAME=%q\n' "$SERVER_NAME"
} > "$ETC/install.env"
chmod 600 "$ETC/install.env"

# ---------------------------------------------------------------------------
# Daily backups of users/central DBs (SQLite online backup) + subscription cfg.
# ---------------------------------------------------------------------------
cat > /usr/local/sbin/atp-backup.sh <<'BACKUP'
#!/bin/sh
# Daily root-only backups of Allotrope SQLite DBs and subscription config.
set -eu
umask 077
SRC=/etc/allotrope
DST=/var/backups/allotrope
mkdir -p "$DST"
chmod 700 "$DST"
TS="$(date +%Y%m%d-%H%M%S)"
for name in users central; do
  db="$SRC/$name.db"
  [ -f "$db" ] || continue
  sqlite3 "$db" ".timeout 5000" ".backup '$DST/${name}-${TS}.db'"
  chmod 600 "$DST/${name}-${TS}.db"
done
for name in subscription.txt install.env; do
  [ -f "$SRC/$name" ] && cp -p "$SRC/$name" "$DST/${name%.*}-${TS}.${name##*.}"
done
find "$DST" -type f -mtime +30 -delete 2>/dev/null || true
BACKUP
chmod 0755 /usr/local/sbin/atp-backup.sh
cat > /etc/systemd/system/atp-backup.service <<'UNIT'
[Unit]
Description=Allotrope daily database backup
After=atp-nat.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/atp-backup.sh
UNIT
cat > /etc/systemd/system/atp-backup.timer <<'UNIT'
[Unit]
Description=Daily Allotrope backup

[Timer]
OnCalendar=*-*-* 03:30:00
Persistent=true
RandomizedDelaySec=300

[Install]
WantedBy=timers.target
UNIT

# ---------------------------------------------------------------------------
# Start everything.
# ---------------------------------------------------------------------------
systemctl daemon-reload
systemctl enable atp-nat.service >/dev/null 2>&1 || true
systemctl restart atp-nat.service
systemctl enable --now atp-backup.timer >/dev/null 2>&1 || true
systemctl enable atp-media.service >/dev/null 2>&1 || true
systemctl restart atp-media.service
if [ -n "$TLS_DOMAIN" ]; then
  systemctl enable atp-tls.service >/dev/null 2>&1 || true
  systemctl restart atp-tls.service
fi
sleep 1.5

FAILED=0
for svc in atp-nat atp-media ${TLS_DOMAIN:+atp-tls}; do
  if systemctl is-active --quiet "$svc"; then
    ok "$svc is active"
  else
    warn "$svc is NOT active:"
    journalctl -u "$svc" -n 25 --no-pager >&2 || true
    FAILED=1
  fi
done
[ "$FAILED" = "0" ] || die "One or more services failed to start (see logs above)."

if [ -n "$TLS_DOMAIN" ]; then
  for _ in 1 2 3 4 5; do
    if curl -fsS --max-time 4 --resolve "$TLS_DOMAIN:443:127.0.0.1" "https://$TLS_DOMAIN/" 2>/dev/null | grep -q "Kestrel Metrics"; then
      ok "Decoy HTTPS site responds on $TLS_DOMAIN:443"
      break
    fi
    sleep 1
  done
fi

IP_SHOWN="${PUBLIC_IP:-$(hostname -I 2>/dev/null | awk '{print $1}')}"
printf '\n%s============================================================%s\n' "$C_GREEN" "$C_RESET"
printf '%s  Allotrope server is ready!%s\n' "$C_BOLD" "$C_RESET"
printf '%s============================================================%s\n' "$C_GREEN" "$C_RESET"
printf '  Name:     %s\n' "$SERVER_NAME"
printf '  Address:  %s\n' "$HOST"
[ -z "$IP_SHOWN" ] || printf '  Server IP:%s\n' " $IP_SHOWN"
printf '  Carriers: %s\n' "$([ -n "$TLS_DOMAIN" ] && echo 'TLS/WS TCP 443 + Media UDP 443' || echo 'Media UDP 443 (no TLS/domain)')"
printf '  Public key: %s\n\n' "$PUB"
printf '%s  Subscription key (paste it into the Android/macOS client):%s\n' "$C_BOLD" "$C_RESET"
printf '\n%s\n\n' "$SUBSCRIPTION"
printf '  Saved to: %s\n' "$ETC/subscription.txt"
printf '  Show again:  sudo cat %s\n' "$ETC/subscription.txt"
printf '  Panel:       http://127.0.0.1:8088 (SSH tunnel: ssh -L 8088:127.0.0.1:8088 root@<server>)\n'
printf '  Panel token: sudo cat %s\n' "$PANEL_TOKEN_FILE"
printf '  Agent token: sudo cat %s (agent on https://<domain>:8443 for central panel)\n\n' "$AGENT_TOKEN_FILE"
printf '  Clients & guide: %s\n' "$WIKI_URL"
printf '  Releases:        %s\n' "$RELEASES_URL"
printf '  Logs:            journalctl -u atp-tls -u atp-media -f  (do not run services with --verbose)\n'
printf '  Backups:         /var/backups/allotrope (daily 03:30, 30 days; restore by copying DB back)\n'
printf '  Re-run this installer any time to update (identity + certificate are kept).\n\n'
