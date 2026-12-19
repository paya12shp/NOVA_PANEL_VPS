#!/usr/bin/env bash
# =============================================================================
#  Nova Panel installer
#  Usage:   sudo bash install.sh            (install / upgrade)
#           sudo bash install.sh uninstall  (remove everything)
#  Optional env: NOVA_PORT  NOVA_PATH  NOVA_USER  NOVA_PASS  NOVA_HOST  NOVA_HTTPS=1
# =============================================================================
set -u

NOVA_HOME="${NOVA_HOME:-/opt/nova-panel}"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="$NOVA_HOME/app"
VENV="$NOVA_HOME/venv"
SERVICE="nova-panel"

C0=$'\e[0m'; C1=$'\e[38;5;141m'; C2=$'\e[38;5;51m'; CG=$'\e[38;5;84m'; CR=$'\e[38;5;203m'; CY=$'\e[38;5;221m'; CB=$'\e[1m'
say()  { echo -e "${C2}[nova]${C0} $*"; }
ok()   { echo -e "${CG}  ✔${C0} $*"; }
warn() { echo -e "${CY}  !${C0} $*"; }
die()  { echo -e "${CR}  ✘ $*${C0}" >&2; exit 1; }

banner() {
  echo -e "${C1}${CB}"
  echo "  _   _  _____     __    ____   _    _   _ _____ _     "
  echo " | \ | |/ _ \ \   / /\  |  _ \ / \  | \ | | ____| |    "
  echo " |  \| | | | \ \ / /  \ | |_) / _ \ |  \| |  _| | |    "
  echo " | |\  | |_| |\ V / /\ \|  __/ ___ \| |\  | |___| |___ "
  echo " |_| \_|\___/  \_/_/  \_\_| /_/   \_\_| \_|_____|_____|"
  echo -e "${C0}"
}

[ "$(id -u)" -eq 0 ] || die "Run as root:  sudo bash install.sh"

# ------------------------------------------------------------------ uninstall
if [ "${1:-}" = "uninstall" ]; then
  say "Removing Nova Panel ..."
  systemctl disable --now "$SERVICE" nova-xray 2>/dev/null
  for u in $(systemctl list-units 'nova-ovpn@*' --all --plain --no-legend 2>/dev/null | awk '{print $1}'); do
    systemctl disable --now "$u" 2>/dev/null
  done
  systemctl disable --now "wg-quick@nova-wg" 2>/dev/null
  rm -f /etc/systemd/system/nova-panel.service /etc/systemd/system/nova-xray.service /etc/systemd/system/nova-ovpn@.service
  rm -f /etc/wireguard/nova-wg.conf /usr/local/bin/nova
  systemctl daemon-reload 2>/dev/null
  read -r -p "Delete ALL data (database, certificates) in $NOVA_HOME ? [y/N] " a
  if [ "${a:-n}" = "y" ] || [ "${a:-n}" = "Y" ]; then rm -rf "$NOVA_HOME"; ok "data removed"; else rm -rf "$APP_DIR" "$VENV"; ok "data kept in $NOVA_HOME/data"; fi
  ok "Nova Panel removed"
  exit 0
fi

banner
[ -f "$SRC_DIR/nova.py" ] || die "nova.py not found next to install.sh"
[ -d "$SRC_DIR/templates" ] && [ -d "$SRC_DIR/static" ] || die "templates/ or static/ folder is missing"
command -v systemctl >/dev/null 2>&1 || warn "systemd not found: services will not auto-start"

# ------------------------------------------------------------------ packages
say "Installing system packages ..."
PM=""
if   command -v apt-get >/dev/null 2>&1; then PM=apt
elif command -v dnf     >/dev/null 2>&1; then PM=dnf
elif command -v yum     >/dev/null 2>&1; then PM=yum
elif command -v apk     >/dev/null 2>&1; then PM=apk
elif command -v pacman  >/dev/null 2>&1; then PM=pacman
else die "unsupported distribution (need apt, dnf, yum, apk or pacman)"; fi

case "$PM" in
  apt)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y -qq >/dev/null 2>&1
    apt-get install -y -qq python3 python3-venv python3-pip openssl curl unzip ca-certificates iproute2 iptables kmod \
      wireguard-tools openvpn >/dev/null 2>&1 || {
        warn "bulk install failed, retrying one by one"
        for p in python3 python3-venv python3-pip openssl curl unzip ca-certificates iproute2 iptables kmod wireguard-tools openvpn; do
          apt-get install -y -qq "$p" >/dev/null 2>&1 || warn "could not install $p"
        done; } ;;
  dnf|yum)
    [ "$PM" = yum ] && yum install -y epel-release >/dev/null 2>&1
    $PM install -y python3 python3-pip openssl curl unzip ca-certificates iproute iptables kmod >/dev/null 2>&1
    $PM install -y wireguard-tools openvpn >/dev/null 2>&1 || warn "wireguard-tools/openvpn will be retried by the panel" ;;
  apk)
    apk add --no-cache python3 py3-pip openssl curl unzip ca-certificates iproute2 iptables wireguard-tools openvpn >/dev/null 2>&1 ;;
  pacman)
    pacman -Sy --noconfirm python python-pip openssl curl unzip iproute2 iptables wireguard-tools openvpn >/dev/null 2>&1 ;;
esac
command -v python3 >/dev/null 2>&1 || die "python3 is not available"
command -v openssl >/dev/null 2>&1 || die "openssl is not available"
ok "system packages ready"

# ------------------------------------------------------------------ app files
say "Copying panel files to $NOVA_HOME ..."
mkdir -p "$APP_DIR" "$NOVA_HOME/data" "$NOVA_HOME/runtime" "$NOVA_HOME/cores"
cp -f  "$SRC_DIR/nova.py" "$APP_DIR/nova.py"
rm -rf "$APP_DIR/templates" "$APP_DIR/static.new"
cp -rf "$SRC_DIR/templates" "$APP_DIR/templates"
mkdir -p "$APP_DIR/static"
cp -rf "$SRC_DIR/static/." "$APP_DIR/static/"
chmod 700 "$NOVA_HOME/data"
ok "files copied"

# ------------------------------------------------------------------ python env
say "Preparing Python environment ..."
PY="$VENV/bin/python"
if [ ! -x "$PY" ]; then
  python3 -m venv "$VENV" >/dev/null 2>&1 || { rm -rf "$VENV"; python3 -m venv --without-pip "$VENV" >/dev/null 2>&1; }
fi
PIPOK=0
if [ -x "$PY" ]; then
  "$PY" -m pip --version >/dev/null 2>&1 || "$PY" -m ensurepip >/dev/null 2>&1
  if "$PY" -m pip install -q --disable-pip-version-check flask cheroot segno >/dev/null 2>&1; then PIPOK=1; fi
fi
if [ "$PIPOK" -ne 1 ]; then
  warn "venv install failed, using system python"
  PY="$(command -v python3)"
  pip3 install -q --break-system-packages flask cheroot segno >/dev/null 2>&1 || pip3 install -q flask cheroot segno >/dev/null 2>&1 \
    || die "could not install Flask (pip install flask cheroot segno)"
fi
"$PY" -c "import flask, cheroot, segno" 2>/dev/null || die "python modules missing after install"
ok "python ready ($("$PY" -c 'import sys;print(sys.version.split()[0])'))"

# ------------------------------------------------------------------ init db
say "Initialising database ..."
export NOVA_HOME
INIT_ARGS=(--init --seed --user "${NOVA_USER:-admin}")
[ -n "${NOVA_PORT:-}" ] && INIT_ARGS+=(--port "$NOVA_PORT")
[ -n "${NOVA_PATH:-}" ] && INIT_ARGS+=(--path "$NOVA_PATH")
[ -n "${NOVA_PASS:-}" ] && INIT_ARGS+=(--password "$NOVA_PASS")
[ -n "${NOVA_HOST:-}" ] && INIT_ARGS+=(--host "$NOVA_HOST")
[ "${NOVA_HTTPS:-0}" = "1" ] && INIT_ARGS+=(--https)
INIT_OUT="$("$PY" "$APP_DIR/nova.py" "${INIT_ARGS[@]}" 2>&1)" || { echo "$INIT_OUT"; die "database initialisation failed"; }
PASS="$(echo "$INIT_OUT" | sed -n 's/^PANEL_PASS=//p')"
ok "database ready"

# ------------------------------------------------------------------ cores
say "Downloading VPN cores (Xray-core, WireGuard, OpenVPN) ..."
"$PY" "$APP_DIR/nova.py" --cores 2>&1 | sed 's/^/    /' || true
[ -x "$NOVA_HOME/cores/xray/xray" ] && ok "Xray-core installed" || warn "Xray-core not downloaded (GitHub unreachable?) - set a GitHub proxy in Settings and press Install"
command -v wg      >/dev/null 2>&1 && ok "WireGuard installed" || warn "WireGuard tools missing - install from the Cores page"
command -v openvpn >/dev/null 2>&1 && ok "OpenVPN installed"   || warn "OpenVPN missing - install from the Cores page"

# ------------------------------------------------------------------ kernel / sysctl
cat > /etc/sysctl.d/99-nova.conf <<'EOF'
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=1
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
EOF
sysctl --system >/dev/null 2>&1
modprobe tun 2>/dev/null; modprobe wireguard 2>/dev/null
echo -e "tun\nwireguard" > /etc/modules-load.d/nova.conf 2>/dev/null

# ------------------------------------------------------------------ systemd
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  say "Creating service ..."
  cat > /etc/systemd/system/$SERVICE.service <<EOF
[Unit]
Description=Nova Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=NOVA_HOME=$NOVA_HOME
Environment=PYTHONUNBUFFERED=1
WorkingDirectory=$APP_DIR
ExecStart=$PY $APP_DIR/nova.py --serve
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable "$SERVICE" >/dev/null 2>&1
  systemctl restart "$SERVICE"
else
  warn "no systemd: start manually with  NOVA_HOME=$NOVA_HOME $PY $APP_DIR/nova.py --serve"
fi

# ------------------------------------------------------------------ CLI helper
cat > /usr/local/bin/nova <<EOF
#!/usr/bin/env bash
export NOVA_HOME="$NOVA_HOME"
case "\${1:-}" in
  info)      exec "$PY" "$APP_DIR/nova.py" --info ;;
  reset)     exec "$PY" "$APP_DIR/nova.py" --reset-admin "\${2:-admin}" ;;
  restart)   exec systemctl restart $SERVICE ;;
  stop)      exec systemctl stop $SERVICE ;;
  start)     exec systemctl start $SERVICE ;;
  status)    exec systemctl status $SERVICE --no-pager ;;
  log|logs)  exec journalctl -u $SERVICE -f -n 80 ;;
  uninstall) exec bash "$SRC_DIR/install.sh" uninstall ;;
  *) echo "usage: nova {info|reset [user]|start|stop|restart|status|log|uninstall}" ;;
esac
EOF
chmod +x /usr/local/bin/nova

# ------------------------------------------------------------------ firewall + health check
PORT="$(echo "$INIT_OUT" | sed -n 's/^PANEL_URL=.*:\([0-9]*\)\/.*/\1/p')"
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then ufw allow "$PORT/tcp" >/dev/null 2>&1; fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then firewall-cmd --permanent --add-port="$PORT/tcp" >/dev/null 2>&1; firewall-cmd --reload >/dev/null 2>&1; fi

say "Waiting for the panel to start ..."
URL_PATH="$(echo "$INIT_OUT" | sed -n 's/^PANEL_URL=https\?:\/\/[^/]*\(\/.*\)$/\1/p')"
SCHEME="http"; [ "${NOVA_HTTPS:-0}" = "1" ] && SCHEME="https"
UP=0
for _ in $(seq 1 30); do
  code="$(curl -sk -o /dev/null -w '%{http_code}' "$SCHEME://127.0.0.1:$PORT$URL_PATH" 2>/dev/null)"
  [ "$code" = "200" ] && { UP=1; break; }
  sleep 1
done
[ "$UP" -eq 1 ] && ok "panel is running" || warn "panel did not answer yet - check:  nova log"

# ------------------------------------------------------------------ result
IP="${NOVA_HOST:-}"
[ -z "$IP" ] && IP="$(curl -s4 --max-time 6 https://api.ipify.org 2>/dev/null)"
[ -z "$IP" ] && IP="$(curl -s4 --max-time 6 https://ifconfig.me 2>/dev/null)"
[ -z "$IP" ] && IP="SERVER_IP"
FULL="$(echo "$INIT_OUT" | sed -n 's/^PANEL_URL=//p' | sed "s/SERVER_IP/$IP/")"
USERNAME="$(echo "$INIT_OUT" | sed -n 's/^PANEL_USER=//p')"
echo
echo -e "${C1}${CB}  ╔══════════════════════════════════════════════════════════╗${C0}"
echo -e "${C1}${CB}  ║              Nova Panel installed successfully            ║${C0}"
echo -e "${C1}${CB}  ╚══════════════════════════════════════════════════════════╝${C0}"
echo -e "   ${CB}Panel URL :${C0} ${C2}${FULL}${C0}"
echo -e "   ${CB}Username  :${C0} ${USERNAME}"
if [ -n "$PASS" ]; then
  echo -e "   ${CB}Password  :${C0} ${CG}${PASS}${C0}"
else
  echo -e "   ${CB}Password  :${C0} (unchanged - use 'nova reset' for a new one)"
fi
echo
echo -e "   Commands: ${CB}nova info | nova reset | nova restart | nova log | nova uninstall${C0}"
echo -e "   ${CY}Open the panel port and your inbound ports in the cloud firewall of your provider.${C0}"
echo
