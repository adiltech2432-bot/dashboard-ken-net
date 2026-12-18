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
- Request worker limit (64 by default), bounded account snapshots, 20-row account pages, a minimal `/dashboard/healthz` probe, and cache headers for public static assets.
- Daily root-only archives of dashboard history data, retained for 30 days.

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
curl -fsS https://<primary-domain>/dashboard/healthz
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
- The interface loads no fonts or libraries from a CDN. The existing domain-setup flow uses KEN-NET's DNS/public-IP checks with bounded network timeouts; protocol connection paths were not changed.
- Browser API reads time out after 15 seconds and retry up to three times after network/timeouts or gateway 502/503/504 responses. Mutations time out after 45 seconds and are never automatically retried, avoiding duplicate account or server actions.
- This application has no relational database: KEN-NET account records are managed by the existing protocol managers and stored in their existing files. SQL indexes, SQL connection pooling, and SQL query projection do not apply. Account search still scans the manager snapshot; the API returns at most 20 selected display fields per page. Moving account state into another database would risk changing KEN-NET's existing protocol behavior.
- Account/session snapshots are cached for up to 10 seconds and the dashboard overview for up to 15 seconds. Changes made through the dashboard invalidate those caches. Historical traffic is still sampled once per minute and is not reduced by this request cache.
- WireGuard sessions are read with one `wg show <interface> dump` per interface rather than starting one subprocess per peer. Other protocol/session reporting paths are unchanged.
- `/dashboard/healthz` is a deliberately minimal, unauthenticated uptime probe. It only reports process/storage readiness and does not reveal host or account details.
- Static assets are served from this server with a one-hour browser cache and stale-while-revalidate. The three largest frequently displayed images now use WebP (about 1.96 MB combined before, 0.30 MB after). No CDN is configured: this private control panel has no user file upload, and a third-party CDN would add an external dependency and expose admin asset requests.
- The daily backup timer archives only dashboard history (`metrics.jsonl`, `events.jsonl`, and `account_last_seen.json`) into `/var/backups/kennet-web-dashboard`, mode 0700/0600, with 30-day retention. There is no database, and these local archives do not protect against loss of the VPS. Store a copy off-server for disaster recovery. They do not back up KEN-NET protocol/account configuration.
- Managed service restart work already runs asynchronously. The project has no email, report-generation, or AI API integration to move into a job queue or cache. Repeated AI responses therefore have no applicable endpoint.
- Sentry requires an operator-owned DSN and a configured SDK/package. No DSN is present, so errors continue to be recorded in the service journal; a Sentry account cannot be wired or verified without that destination.
- The worker cap limits thread growth, not total capacity. Above the cap, requests receive HTTP 503 with `Retry-After: 2`, allowing the reverse proxy/client to retry instead of exhausting memory with unbounded threads.

### Daily backup and restore drill

Confirm that the daily job is enabled and inspect its last run:

```bash
sudo systemctl list-timers kennet-web-dashboard-backup.timer
sudo systemctl start kennet-web-dashboard-backup.service
sudo ls -l /var/backups/kennet-web-dashboard
```

Test restore without touching the running dashboard:

```bash
sudo install -d -m 0700 /root/kennet-dashboard-restore-test
sudo tar -tzf /var/backups/kennet-web-dashboard/dashboard-YYYYMMDDTHHMMSSZ.tar.gz
sudo tar -xzf /var/backups/kennet-web-dashboard/dashboard-YYYYMMDDTHHMMSSZ.tar.gz -C /root/kennet-dashboard-restore-test
sudo find /root/kennet-dashboard-restore-test -maxdepth 1 -type f -printf '%f %s bytes\n'
```

Replace the timestamp with an existing archive. A production history restore should first copy the current files elsewhere, stop `kennet-web-dashboard`, extract to `/var/lib/kennet-web-dashboard`, enforce root ownership and mode 0600, then start the service and check `/dashboard/healthz`.

### Isolated 500-client load probe

`load_test.py` sends only GET requests to `/dashboard/healthz`; it does not log in or mutate accounts. Run it against staging or loopback first:

```bash
python3 load_test.py https://<staging-domain>/dashboard/healthz --users 500
```

The report includes HTTP status counts and median/p95/p99/max latency. HTTP 503 responses represent controlled backpressure at the configured worker limit, not successful service capacity. This probe tests HTTP admission and health response only; it is not a benchmark of account creation, session enumeration, or protocol throughput.

## Local development

```bash
python -m unittest discover -s tests -v
python -m py_compile app.py
node --check static/app.js
```

The development server binds to loopback. For local login, set `KENNET_WEB_CONFIG` to a temporary path and call `configure_password` from `app.py`. Do not expose the development server publicly without HTTPS and a strong administrator password.
