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
if [[ ! -f "${CORE}/services_manager.py" ]]; then
  echo "KEN-NET terminal panel not found at ${CORE}. Install it before the web dashboard." >&2
  exit 1
fi
if [[ ! -f "${SITE}" ]]; then
  echo "Managed Nginx site not found at ${SITE}. Complete KEN-NET domain/TLS setup first." >&2
  exit 1
fi

SOURCE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
install -d -o root -g root -m 0755 "${DEST}/static"
install -o root -g root -m 0644 "${SOURCE}/app.py" "${DEST}/app.py"
install -o root -g root -m 0644 "${SOURCE}/static/index.html" "${DEST}/static/index.html"
install -o root -g root -m 0644 "${SOURCE}/static/app.js" "${DEST}/static/app.js"
install -o root -g root -m 0644 "${SOURCE}/static/styles.css" "${DEST}/static/styles.css"
install -o root -g root -m 0644 "${SOURCE}/static/logo.svg" "${DEST}/static/logo.svg"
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
ExecStart=/usr/bin/python3 ${DEST}/app.py
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "${UNIT}"

BACKUP="${SITE}.bak.$(date +%Y%m%d%H%M%S)"
cp -a "${SITE}" "${BACKUP}"
python3 - "${SITE}" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
if "location ^~ /dashboard/" not in text:
    marker = "    location / { return 404; }"
    if marker not in text:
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
    text = text.replace(marker, proxy + marker)
    path.write_text(text, encoding="utf-8")
PY

if ! nginx -t; then
  cp -a "${BACKUP}" "${SITE}"
  echo "Nginx validation failed; the original site config was restored." >&2
  exit 1
fi
systemctl daemon-reload
systemctl enable --now kennet-web-dashboard.service
systemctl reload nginx.service

DOMAIN="$(PYTHONPATH="${CORE}${PYTHONPATH:+:${PYTHONPATH}}" python3 - <<'PY'
try:
    import services_manager
    print(services_manager.state().get("domain", ""))
except (ImportError, OSError, ValueError):
    print("")
PY
)"
echo "KEN-NET Web Dashboard installed."
if [[ -n "${DOMAIN}" ]]; then
  echo "Open: https://${DOMAIN}/dashboard/"
else
  echo "Domain was not found in KEN-NET settings. Configure the server domain, then open https://<your-domain>/dashboard/"
fi
echo "Service status: systemctl status kennet-web-dashboard"
echo "Audit and metrics data: /var/lib/kennet-web-dashboard (root-only)"
