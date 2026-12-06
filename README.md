# KEN-NET Web Dashboard

An independent Arabic-language web interface for managing an installed KEN-NET server. It uses KEN-NET's existing account managers and runs behind its domain, TLS certificate, HAProxy, and Nginx configuration. It does not expose a new public port.

## Features

- Responsive RTL dashboard with account totals, live connections, expiration alerts, server resources, and service health.
- Download and upload totals for 24-hour, 7-day, and 30-day periods. Samples are collected once per minute and retained for up to 30 days. Historical data before installation is unavailable.
- Server details and service status, with confirmed restart actions limited to an allowlist.
- Server settings include confirmed server reboot, a disabled-by-default daily reboot schedule in the VPS timezone, DNS-validated domain/TLS setup, SSH banner editing with `sshd` validation and rollback, restart of active managed services, and per-service restart controls.
- Create, view, renew, and delete SSH, UDP Custom, Xray (VLESS/VMess/Trojan/Shadowsocks), OpenVPN, WireGuard, and DNSTT accounts.
- Account connection details and client profiles, available only to an authenticated administrator and excluded from request logs.
- Local event log for sign-ins and administrative actions.

## Requirements

- Ubuntu 24.04 LTS, x86_64.
- KEN-NET installed at `/opt/kennet-panel` with its primary domain and TLS certificate configured.
- Managed Nginx site at `/etc/nginx/sites-available/kennet-panel` and managed HAProxy configuration at `/etc/haproxy/haproxy.cfg`.
- DNS for the primary domain points to the server, and HTTPS/TCP 443 is reachable from the internet.

## Install on the server

Clone this repository and run the installer:

```bash
git clone https://github.com/adiltech2432-bot/dashboard-ken-net.git
cd dashboard-ken-net
sudo bash install.sh
```

The installer asks which domain to use for the dashboard. Enter the KEN-NET primary domain (the default is shown). A different domain is rejected; change KEN-NET's primary domain and obtain its TLS certificate first. The installer verifies that the certificate is valid for the selected domain and checks Nginx and HAProxy configurations before reloading them.

On first installation, the setup prompts for a unique administrator password between 14 and 256 characters and asks you to confirm it. Passwords are stored as scrypt hashes in `/etc/kennet-web-dashboard/auth.json`, readable only by root. Re-running the installer preserves existing dashboard credentials.

Open the URL printed by the installer:

```text
https://<primary-domain>/dashboard/
```

Check the service and its logs:

```bash
sudo systemctl status kennet-web-dashboard --no-pager
sudo journalctl -u kennet-web-dashboard -n 50 --no-pager
```

To change the administrator password:

```bash
sudo KENNET_WEB_CONFIG=/etc/kennet-web-dashboard/auth.json python3 /opt/kennet-web-dashboard/app.py setup
```

## Data and security notes

- Connection counts are based on available service telemetry: authenticated SSH TCP sessions, active Xray IPs from StatsService, OpenVPN status rows, and WireGuard peers with a handshake in the previous three minutes. These measures do not always equal the number of physical devices.
- Traffic collection starts when the dashboard is installed. The first sample appears after collection begins; earlier traffic cannot be recovered.
- The dashboard service listens only on `127.0.0.1:8765` and requires root privileges to manage KEN-NET services. External access is through HTTPS, HAProxy, and Nginx. Do not expose port 8765 directly to the internet.
- The installer routes TLS connections advertising HTTP/2 to KEN-NET's Nginx TLS listener and keeps other connections on their existing routes. It validates both Nginx and HAProxy before reloading.
- The application makes no external service calls and loads no fonts or libraries from a CDN.

## Local development

```bash
python -m unittest discover -s tests -v
python -m py_compile app.py
node --check static/app.js
```

The development server binds to loopback. For local login, set `KENNET_WEB_CONFIG` to a temporary path and call `configure_password` from `app.py`. Do not expose the development server publicly without HTTPS and a strong administrator password.
