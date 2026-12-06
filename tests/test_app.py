from __future__ import annotations

import http.cookiejar
import json
import os
import re
import sys
import tempfile
import threading
import unittest
import types
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, Request, build_opener
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app


class PrefixedHandler(app.DashboardHandler):
    """Model the Nginx /dashboard/ prefix-stripping reverse proxy."""
    def _strip_prefix(self):
        if self.path.startswith("/dashboard/"):
            self.path = self.path[len("/dashboard"):]

    def do_GET(self):
        self._strip_prefix()
        super().do_GET()

    def do_POST(self):
        self._strip_prefix()
        super().do_POST()

    def do_DELETE(self):
        self._strip_prefix()
        super().do_DELETE()


class DashboardSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        base = Path(self.temp.name)
        self.config = base / "auth.json"
        self.data = base / "data"
        self.events = self.data / "events.jsonl"
        self.metrics = self.data / "metrics.jsonl"
        self.config_path = app.CONFIG_PATH
        self.data_path = app.DATA_DIR
        self.events_path = app.EVENTS_PATH
        self.metrics_path = app.METRICS_PATH
        self.secure_cookie = app.COOKIE_SECURE
        app.CONFIG_PATH, app.DATA_DIR = self.config, self.data
        app.EVENTS_PATH, app.METRICS_PATH = self.events, self.metrics
        app.COOKIE_SECURE = False
        app._sessions.clear()
        app._login_attempts.clear()
        app._settings_jobs.clear()
        app.configure_password("test-password-for-dashboard", config_path=self.config)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), PrefixedHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_port}/dashboard"
        self.cookies = http.cookiejar.CookieJar()
        self.client = build_opener(HTTPCookieProcessor(self.cookies))

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        app.CONFIG_PATH, app.DATA_DIR = self.config_path, self.data_path
        app.EVENTS_PATH, app.METRICS_PATH = self.events_path, self.metrics_path
        app.COOKIE_SECURE = self.secure_cookie
        app._sessions.clear()
        app._login_attempts.clear()
        self.temp.cleanup()

    def test_installer_routes_h2_to_tls_nginx_backend(self):
        script = (Path(__file__).resolve().parents[1] / "install.sh").read_text(encoding="utf-8")
        self.assertIn("acl dashboard_tls_h2 req.ssl_alpn -m sub h2", script)
        self.assertIn("use_backend kennet_nginx_tls if dashboard_tls_h2", script)
        self.assertIn("haproxy -c -f", script)

    def test_installer_adds_dashboard_route_to_each_nginx_listener(self):
        script = (Path(__file__).resolve().parents[1] / "install.sh").read_text(encoding="utf-8")
        self.assertIn("matches = list(re.finditer(re.escape(marker), text))", script)
        self.assertIn('server_start = text.rfind("server {", 0, match.start())', script)
        self.assertIn('"location ^~ /dashboard/" not in text[server_start:match.start()]', script)

    def test_live_metrics_polling_stops_when_session_expires(self):
        source = (Path(__file__).resolve().parents[1] / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn("state.csrf='';$('#app').hidden=true", source)
        self.assertIn("if(!state.csrf||$('#app').hidden)return;state.liveTimer", source)
        self.assertIn("if(state.csrf&&!$('#app').hidden)scheduleLiveRefresh(1000)", source)

    def test_installer_prompts_for_primary_domain_and_checks_tls_certificate(self):
        script = (Path(__file__).resolve().parents[1] / "install.sh").read_text(encoding="utf-8")
        self.assertIn('read -r -p "Domain for the web dashboard [${CONFIGURED_DOMAIN}]: " DOMAIN', script)
        self.assertIn('requested.casefold() != configured.casefold()', script)
        self.assertIn('openssl x509 -in "${CERT_DIR}/fullchain.pem" -noout -checkhost "${DOMAIN}" -checkend 0', script)
        self.assertIn('echo "Open: https://${DOMAIN}/dashboard/"', script)

    def test_install_and_admin_password_setup_messages_are_english(self):
        install_script = (Path(__file__).resolve().parents[1] / "install.sh").read_text(encoding="utf-8")
        setup_start = app.__file__
        source = Path(setup_start).read_text(encoding="utf-8")
        setup_cli = source.split("def setup_cli() -> int:", 1)[1].split("if __name__ == \"__main__\":", 1)[0]
        self.assertNotRegex(install_script, r"[\u0600-\u06FF]")
        self.assertNotRegex(setup_cli, r"[\u0600-\u06FF]")
        self.assertIn("Administrator password:", setup_cli)
        self.assertIn("Confirm administrator password:", setup_cli)

    def request(self, path, *, method="GET", body=None, csrf=""):
        data = None if body is None else json.dumps(body).encode()
        headers = {}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if csrf:
            headers["X-CSRF-Token"] = csrf
        request = Request(self.base_url + path, data=data, headers=headers, method=method)
        return self.client.open(request, timeout=4)

    def login(self):
        response = self.request("/api/login", method="POST", body={"password": "test-password-for-dashboard"})
        self.assertEqual(response.status, 200)
        session = self.request("/api/session").read()
        return json.loads(session)["csrf"]

    def test_password_is_hashed_and_verified(self):
        stored = json.loads(self.config.read_text())
        self.assertNotIn("test-password-for-dashboard", self.config.read_text())
        self.assertTrue(app._verify_password("test-password-for-dashboard"))
        self.assertFalse(app._verify_password("wrong-password-value"))
        self.assertEqual(stored["version"], 1)

    def test_write_requires_session_and_csrf_token(self):
        response = None
        try:
            response = self.request("/api/services/restart", method="POST", body={"unit": "ssh", "confirm": True})
        except HTTPError as exc:
            response = exc
        self.assertEqual(response.code, 401)

        csrf = self.login()
        try:
            response = self.request("/api/services/restart", method="POST", body={"unit": "ssh", "confirm": True})
        except HTTPError as exc:
            response = exc
        self.assertEqual(response.code, 403)
        self.assertTrue(csrf)

    def test_login_is_rate_limited(self):
        for _ in range(5):
            try:
                self.request("/api/login", method="POST", body={"password": "incorrect-password"})
            except HTTPError:
                pass
        try:
            self.request("/api/login", method="POST", body={"password": "incorrect-password"})
        except HTTPError as exc:
            self.assertEqual(exc.code, 429)
        else:
            self.fail("sixth login attempt should be rate limited")

    def test_dashboard_static_route_is_available_without_auth(self):
        response = self.request("/")
        self.assertEqual(response.status, 200)
        self.assertIn('dir="rtl"', response.read().decode())
        theme = self.request("/royal-theme.css")
        self.assertEqual(theme.status, 200)
        self.assertIn("KEN-NET Royal Model 3", theme.read().decode())
        banner_css = self.request("/welcome-banner-depth.css")
        self.assertEqual(banner_css.status, 200)
        self.assertIn("aspect-ratio:3.6484/1", banner_css.read().decode())
        banner_image = self.request("/welcome-banner-reference.png")
        self.assertEqual(banner_image.status, 200)
        self.assertTrue(banner_image.headers.get_content_type().startswith("image/png"))

    def test_server_settings_page_contains_requested_management_actions(self):
        html = self.request("/").read().decode()
        script = Path(app.STATIC / "app.js").read_text(encoding="utf-8")
        for action in ("reboot", "daily", "domain", "banner", "restart"):
            self.assertIn(f"['{action}'", script)
        self.assertIn('id="settings-actions"', html)
        self.assertIn('id="server-details"', html)
        self.assertIn('id="settings-services"', html)
        self.assertIn("watchRestartJob(result.job_id)", script)
        self.assertIn("أُعيد تشغيلها وتعمل", script)
        self.assertIn("restart-result-row.failure", (Path(app.STATIC) / "royal-theme.css").read_text(encoding="utf-8"))

    def test_daily_reboot_rejects_invalid_time_with_authenticated_csrf(self):
        csrf = self.login()
        try:
            self.request("/api/settings/daily-reboot", method="POST",
                         body={"enabled": True, "time": "25:00"}, csrf=csrf)
        except HTTPError as exc:
            self.assertEqual(exc.code, 400)
        else:
            self.fail("invalid reboot time must be rejected")

    def test_server_reboot_requires_explicit_confirmation(self):
        csrf = self.login()
        with patch.object(app.subprocess, "run") as run:
            try:
                self.request("/api/server/reboot", method="POST",
                             body={"confirm": False}, csrf=csrf)
            except HTTPError as exc:
                self.assertEqual(exc.code, 400)
            else:
                self.fail("server reboot must require confirmation")
        run.assert_not_called()

    def test_managed_service_restart_is_scheduled_after_http_response(self):
        import settings_manager
        from types import SimpleNamespace

        csrf = self.login()
        worker_started = threading.Event()
        with patch.object(settings_manager, "RESTART_UNITS", ("haproxy.service", "nginx.service")), \
             patch.object(app.subprocess, "run", return_value=SimpleNamespace(returncode=0)), \
             patch.object(app, "_run_managed_restart_job", side_effect=lambda *_: worker_started.set()) as worker:
            response = self.request("/api/services/restart-managed", method="POST",
                                    body={"confirm": True}, csrf=csrf)
        result = json.loads(response.read())
        self.assertEqual(result["scheduled"], ["haproxy.service", "nginx.service"])
        self.assertEqual(result["scheduled_in_seconds"], 5)
        self.assertTrue(result["job_id"])
        self.assertTrue(worker_started.wait(2))
        worker.assert_called_once_with(result["job_id"], ["haproxy.service", "nginx.service"])

    def test_managed_service_restart_skips_when_none_are_active(self):
        import settings_manager
        from types import SimpleNamespace

        csrf = self.login()
        with patch.object(settings_manager, "RESTART_UNITS", ("stopped.service",)), \
             patch.object(app.subprocess, "run", return_value=SimpleNamespace(returncode=3)) as run:
            response = self.request("/api/services/restart-managed", method="POST",
                                    body={"confirm": True}, csrf=csrf)
        self.assertEqual(json.loads(response.read())["scheduled"], [])
        self.assertEqual(run.call_count, 1)

    def test_managed_restart_job_reports_successful_and_failed_services(self):
        from subprocess import CalledProcessError
        from types import SimpleNamespace

        app._settings_jobs["test-restart-job"] = {"job_id": "test-restart-job", "status": "scheduled",
                                                   "scheduled": ["nginx.service", "xray.service"]}
        with patch.object(app.time, "sleep"), \
             patch.object(app.subprocess, "run", side_effect=[
                 SimpleNamespace(returncode=0),
                 CalledProcessError(1, ["systemctl", "restart", "xray.service"], stderr="unit failed"),
             ]), patch.object(app, "_audit"):
            app._run_managed_restart_job("test-restart-job", ["nginx.service", "xray.service"])
        job = app._settings_jobs["test-restart-job"]
        self.assertEqual(job["status"], "partial")
        self.assertEqual(job["restarted"], ["nginx.service"])
        self.assertEqual(job["failures"], [{"unit": "xray.service", "error": "unit failed"}])

    def test_daily_reboot_schedule_writes_server_timezone_and_can_be_disabled(self):
        import settings_manager
        timer_path = Path(self.temp.name) / "kennet-auto-reboot.timer"
        service_path = Path(self.temp.name) / "kennet-auto-reboot.service"
        with patch.object(settings_manager, "AUTO_REBOOT_TIMER", timer_path), \
             patch.object(settings_manager, "AUTO_REBOOT_SERVICE", service_path), \
             patch.object(settings_manager, "_server_timezone", return_value="Africa/Casablanca"), \
             patch.object(app.subprocess, "run", return_value=app.subprocess.CompletedProcess([], 0, "", "")) as run:
            app._configure_daily_reboot(True, "03:45")
            self.assertIn("OnCalendar=*-*-* 03:45:00 Africa/Casablanca", timer_path.read_text(encoding="utf-8"))
            self.assertIn("ExecStart=/usr/bin/systemctl reboot", service_path.read_text(encoding="utf-8"))
            app._configure_daily_reboot(False)
            self.assertFalse(timer_path.exists())
            self.assertFalse(service_path.exists())
            self.assertEqual(run.call_count, 4)

    def test_overview_render_targets_exist_in_dashboard_markup(self):
        root = Path(__file__).resolve().parents[1] / "static"
        html = (root / "index.html").read_text(encoding="utf-8")
        script = (root / "app.js").read_text(encoding="utf-8")
        overview = script.split("async function loadOverview(){", 1)[1].split("function serviceIcon", 1)[0]
        markup_ids = set(re.findall(r'\bid="([^"]+)"', html))
        referenced_ids = set(re.findall(r"\$\('#([A-Za-z0-9_-]+)'\)", overview))
        self.assertEqual(referenced_ids - markup_ids, set(), "Overview JavaScript refers to elements missing from index.html")

    def test_live_metrics_endpoint_requires_auth_and_returns_current_snapshot(self):
        with patch.object(app, "_live_metrics", return_value={"system": {"rx_rate": 128.0, "tx_rate": 64.0}}):
            try:
                self.request("/api/live")
            except HTTPError as exc:
                self.assertEqual(exc.code, 401)
            else:
                self.fail("live metrics must require an authenticated session")
            self.login()
            result = json.loads(self.request("/api/live").read())
        self.assertEqual(result["system"]["rx_rate"], 128.0)
        self.assertEqual(result["system"]["tx_rate"], 64.0)
    def test_openvpn_creation_uses_its_manager(self):
        record = {"protocol": "openvpn", "cert_cn": "vpn-test", "profile_dir": str(Path(self.temp.name)),
                  "expires_at": "2026-12-31", "trial": False}
        manager = types.SimpleNamespace(add_account=lambda username, days, trial=False, trial_minutes=None: record,
                                        connected_sessions=lambda: [], PROFILES={})
        services = types.SimpleNamespace(
            state=lambda: {"domain": "example.test", "accounts": {"vpn_test": record}},
            active_connections=lambda protocol: {},
            account_details=lambda protocol, username: {"username": username, **record},
            expiry_reached=lambda value: False,
        )
        with patch.dict(sys.modules, {"openvpn_manager": manager}), patch.object(app, "_modules", return_value=(services, object())):
            created = app._create_account({"protocol": "openvpn", "username": "vpn_test", "days": 30})
        self.assertEqual(created["account"]["protocol"], "openvpn")
        self.assertEqual(created["created"]["cert_cn"], "vpn-test")

    def test_traffic_chart_samples_report_transferred_bytes(self):
        now = app.dt.datetime.now(app.dt.timezone.utc)
        earlier = now - app.dt.timedelta(seconds=60)
        samples = [
            {"time": earlier.isoformat(), "rx_total": 1000, "tx_total": 2000, "rx_rate": 0, "tx_rate": 0},
            {"time": now.isoformat(), "rx_total": 5096, "tx_total": 4048, "rx_rate": 68, "tx_rate": 34},
        ]
        self.data.mkdir(parents=True, exist_ok=True)
        self.metrics.write_text("\n".join(json.dumps(row) for row in samples) + "\n", encoding="utf-8")
        result = app._metrics("24h")
        self.assertEqual(result["samples"][-1]["rx_bytes"], 4096)
        self.assertEqual(result["samples"][-1]["tx_bytes"], 2048)


if __name__ == "__main__":
    unittest.main()
