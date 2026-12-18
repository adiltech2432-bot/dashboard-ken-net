#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root: sudo bash install.sh" >&2
  exit 1
fi

DEST="/opt/kennet-web-dashboard"
CORE="/opt/kennet-panel"
SITE="/etc/nginx/sites-available/kennet-panel"
UNIT="/etc/systemd/system/kennet-web-dashboard.service"
HAPROXY="/etc/haproxy/haproxy.cfg"
if [[ ! -f "${CORE}/services_manager.py" ]]; then
  echo "KEN-NET terminal panel not found at ${CORE}. Install it before the web dashboard." >&2
  exit 1
fi
if [[ ! -f "${SITE}" ]]; then
  echo "Managed Nginx site not found at ${SITE}. Complete KEN-NET domain/TLS setup first." >&2
  exit 1
fi
if [[ ! -f "${HAPROXY}" ]]; then
  echo "Managed HAProxy configuration not found at ${HAPROXY}." >&2
  exit 1
fi

CONFIGURED_DOMAIN="$(PYTHONPATH="${CORE}${PYTHONPATH:+:${PYTHONPATH}}" python3 - <<'PY'
try:
    import services_manager
    print(services_manager.state().get("domain", ""))
except (ImportError, OSError, ValueError):
    print("")
PY
)"
if [[ -z "${CONFIGURED_DOMAIN}" ]]; then
  echo "KEN-NET has no configured primary domain. Complete its domain/TLS setup before installing the web dashboard." >&2
  exit 1
fi

read -r -p "Domain for the web dashboard [${CONFIGURED_DOMAIN}]: " DOMAIN
DOMAIN="${DOMAIN:-${CONFIGURED_DOMAIN}}"
if ! PYTHONPATH="${CORE}${PYTHONPATH:+:${PYTHONPATH}}" python3 - "${DOMAIN}" "${CONFIGURED_DOMAIN}" <<'PY'
import sys
import services_manager

requested, configured = sys.argv[1:]
if not services_manager.DOMAIN_RE.fullmatch(requested):
    raise SystemExit("Enter a valid domain name.")
if requested.casefold() != configured.casefold():
    raise SystemExit("The dashboard domain must match KEN-NET's primary domain. Change KEN-NET's domain and renew its TLS certificate first.")
PY
then
  exit 1
fi

CERT_DIR="/etc/letsencrypt/live/${DOMAIN}"
HAPROXY_CERT="/etc/haproxy/certs/${DOMAIN}.pem"
if [[ ! -s "${CERT_DIR}/fullchain.pem" || ! -s "${CERT_DIR}/privkey.pem" || ! -s "${HAPROXY_CERT}" ]]; then
  echo "TLS certificate files for ${DOMAIN} are incomplete. Finish KEN-NET certificate setup first." >&2
  exit 1
fi
if ! openssl x509 -in "${CERT_DIR}/fullchain.pem" -noout -checkhost "${DOMAIN}" -checkend 0 >/dev/null 2>&1; then
  echo "The TLS certificate for ${DOMAIN} is expired or does not cover this domain." >&2
  exit 1
fi

SOURCE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
install -d -o root -g root -m 0755 "${DEST}/static"
install -o root -g root -m 0644 "${SOURCE}/app.py" "${DEST}/app.py"
install -o root -g root -m 0644 "${SOURCE}/static/index.html" "${DEST}/static/index.html"
install -o root -g root -m 0644 "${SOURCE}/static/i18n.js" "${DEST}/static/i18n.js"
install -o root -g root -m 0644 "${SOURCE}/static/app.js" "${DEST}/static/app.js"
install -o root -g root -m 0644 "${SOURCE}/static/styles.css" "${DEST}/static/styles.css"
install -o root -g root -m 0644 "${SOURCE}/static/royal-theme.css" "${DEST}/static/royal-theme.css"
install -o root -g root -m 0644 "${SOURCE}/static/welcome-banner-depth.css" "${DEST}/static/welcome-banner-depth.css"
install -o root -g root -m 0644 "${SOURCE}/static/sidebar-royal.css" "${DEST}/static/sidebar-royal.css"
install -o root -g root -m 0644 "${SOURCE}/static/resources-card.css" "${DEST}/static/resources-card.css"
install -o root -g root -m 0644 "${SOURCE}/static/connections-chart.css" "${DEST}/static/connections-chart.css"
install -o root -g root -m 0644 "${SOURCE}/static/login-premium.css" "${DEST}/static/login-premium.css"
install -o root -g root -m 0644 "${SOURCE}/static/welcome-banner-reference.webp" "${DEST}/static/welcome-banner-reference.webp"
install -o root -g root -m 0644 "${SOURCE}/static/logo.svg" "${DEST}/static/logo.svg"
install -o root -g root -m 0644 "${SOURCE}/static/ken-net-logo.png" "${DEST}/static/ken-net-logo.png"
install -o root -g root -m 0644 "${SOURCE}/static/ken-net-symbol.webp" "${DEST}/static/ken-net-symbol.webp"
install -o root -g root -m 0644 "${SOURCE}/static/sidebar-brand.webp" "${DEST}/static/sidebar-brand.webp"
install -o root -g root -m 0644 "${SOURCE}/static/sidebar-icon-home.png" "${DEST}/static/sidebar-icon-home.png"
install -o root -g root -m 0644 "${SOURCE}/static/sidebar-icon-accounts.png" "${DEST}/static/sidebar-icon-accounts.png"
install -o root -g root -m 0644 "${SOURCE}/static/sidebar-icon-vpn-settings.png" "${DEST}/static/sidebar-icon-vpn-settings.png"
install -o root -g root -m 0644 "${SOURCE}/static/sidebar-system-shield.png" "${DEST}/static/sidebar-system-shield.png"
install -o root -g root -m 0644 "${SOURCE}/static/sidebar-online-indicator.png" "${DEST}/static/sidebar-online-indicator.png"
install -o root -g root -m 0644 "${SOURCE}/static/sidebar-vip-crown.png" "${DEST}/static/sidebar-vip-crown.png"
install -o root -g root -m 0644 "${SOURCE}/static/world-map.svg" "${DEST}/static/world-map.svg"
install -d -o root -g root -m 0700 /etc/kennet-web-dashboard /var/lib/kennet-web-dashboard

if [[ ! -f /etc/kennet-web-dashboard/auth.json ]]; then
  echo "=== Secure web dashboard administrator password ==="
  KENNET_WEB_CONFIG=/etc/kennet-web-dashboard/auth.json python3 "${DEST}/app.py" setup
else
  echo "Existing dashboard login retained. Change it with: sudo KENNET_WEB_CONFIG=/etc/kennet-web-dashboard/auth.json python3 ${DEST}/app.py setup"
fi

cat >"${UNIT}" <<EOF
[Unit]
Description=KEN-NET authenticated web dashboard
After=network.target nginx.service
Wants=nginx.service

[Service]
Type=simple
User=root
Group=root
WorkingDirectory=${DEST}
Environment=KENNET_CORE_PATH=${CORE}
Environment=KENNET_WEB_CONFIG=/etc/kennet-web-dashboard/auth.json
Environment=KENNET_WEB_DATA=/var/lib/kennet-web-dashboard
Environment=KENNET_WEB_HOST=127.0.0.1
Environment=KENNET_WEB_PORT=8765
Environment=KENNET_WEB_COOKIE_SECURE=1
Environment=KENNET_WEB_MAX_WORKERS=64
ExecStart=/usr/bin/python3 ${DEST}/app.py
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=tmpfs
BindPaths=/home
ReadWritePaths=/home
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "${UNIT}"

install -o root -g root -m 0750 "${SOURCE}/backup.sh" /usr/local/sbin/kennet-web-dashboard-backup
install -o root -g root -m 0644 "${SOURCE}/kennet-web-dashboard-backup.service" /etc/systemd/system/kennet-web-dashboard-backup.service
install -o root -g root -m 0644 "${SOURCE}/kennet-web-dashboard-backup.timer" /etc/systemd/system/kennet-web-dashboard-backup.timer

BACKUP="${SITE}.bak.$(date +%Y%m%d%H%M%S)"
HAPROXY_BACKUP="${HAPROXY}.bak.dashboard.$(date +%Y%m%d%H%M%S)"
cp -a "${SITE}" "${BACKUP}"
cp -a "${HAPROXY}" "${HAPROXY_BACKUP}"
python3 - "${SITE}" <<'PY'
from pathlib import Path
import re
import sys

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
marker = "    location / { return 404; }"
matches = list(re.finditer(re.escape(marker), text))
if not matches:
    raise SystemExit("Cannot safely find the managed Nginx fallback location; no dashboard route was added.")
proxy = '''    location = /dashboard { return 301 https://$host/dashboard/; }
    location ^~ /dashboard/ {
        proxy_pass http://127.0.0.1:8765/;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $kennet_client_ip;
        proxy_set_header X-Forwarded-For $kennet_client_ip;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 30s;
        proxy_send_timeout 30s;
        proxy_buffering off;
    }
'''
for match in reversed(matches):
    server_start = text.rfind("server {", 0, match.start())
    if server_start < 0:
        raise SystemExit("Cannot identify the Nginx server block for the dashboard route.")
    if "location ^~ /dashboard/" not in text[server_start:match.start()]:
        text = text[:match.start()] + proxy + text[match.start():]
path.write_text(text, encoding="utf-8")
PY

python3 - "${HAPROXY}" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
begin = "# BEGIN KEN-NET MANAGED FRONTENDS"
end = "# END KEN-NET MANAGED FRONTENDS"
if begin not in text or end not in text:
    raise SystemExit("Managed KEN-NET HAProxy block not found; refusing to alter unrelated configuration.")
start = text.index(begin)
finish = text.index(end, start) + len(end)
managed = text[start:finish]
acl = "    acl dashboard_tls_h2 req.ssl_alpn -m sub h2\n"
route = "    use_backend kennet_nginx_tls if dashboard_tls_h2\n"
if "acl dashboard_tls_h2 " not in managed:
    anchor = "    use_backend kennet_openvpn_tcp if ovpn_v2 or ovpn_v1\n"
    if anchor not in managed or "    server nginx_tls 127.0.0.1:8443 check send-proxy-v2" not in managed:
        raise SystemExit("Expected KEN-NET TLS and Nginx TLS routes were not found; no HAProxy change was made.")
    managed = managed.replace(anchor, anchor + acl + route, 1)
    text = text[:start] + managed + text[finish:]
    path.write_text(text, encoding="utf-8")
PY

if ! nginx -t || ! haproxy -c -f "${HAPROXY}"; then
  cp -a "${BACKUP}" "${SITE}"
  cp -a "${HAPROXY_BACKUP}" "${HAPROXY}"
  echo "Nginx or HAProxy validation failed; the original configurations were restored." >&2
  exit 1
fi

systemctl daemon-reload
systemctl enable --now kennet-web-dashboard.service
systemctl enable --now kennet-web-dashboard-backup.timer
systemctl restart kennet-web-dashboard.service
if ! systemctl reload haproxy.service; then
  cp -a "${BACKUP}" "${SITE}"
  cp -a "${HAPROXY_BACKUP}" "${HAPROXY}"
  systemctl reload haproxy.service || true
  echo "HAProxy reload failed; the original configurations were restored." >&2
  exit 1
fi
if ! systemctl reload nginx.service; then
  cp -a "${BACKUP}" "${SITE}"
  cp -a "${HAPROXY_BACKUP}" "${HAPROXY}"
  systemctl reload haproxy.service || true
  echo "Nginx reload failed; the original configurations were restored." >&2
  exit 1
fi

echo "KEN-NET Web Dashboard installed."
echo "Open: https://${DOMAIN}/dashboard/"
echo "Service status: systemctl status kennet-web-dashboard"
echo "Audit and metrics data: /var/lib/kennet-web-dashboard (root-only)"
