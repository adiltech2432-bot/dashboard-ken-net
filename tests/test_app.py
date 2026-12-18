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
import time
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

    def do_HEAD(self):
        self._strip_prefix()
        super().do_HEAD()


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
        self.last_metrics_compact = app._last_metrics_compact
        self.secure_cookie = app.COOKIE_SECURE
        app.CONFIG_PATH, app.DATA_DIR = self.config, self.data
        app.EVENTS_PATH, app.METRICS_PATH = self.events, self.metrics
        app._last_metrics_compact = 0.0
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
        app._last_metrics_compact = self.last_metrics_compact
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

    def test_dashboard_refresh_is_throttled_to_30_seconds(self):
        source = (Path(__file__).resolve().parents[1] / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn("state.csrf='';state.ready=false;$('#app').hidden=true", source)
        self.assertIn("setInterval(()=>refreshCurrent(),30000)", source)
        self.assertIn("safeRead?15000:45000", source)
        self.assertIn("error.name==='AbortError'&&!timedOut", source)
        self.assertNotIn("scheduleLiveRefresh", source)
        self.assertIn("if(document.hidden)return;if(state.csrf&&!$('#app').hidden)", source)
        self.assertIn("async function refreshCurrent(manual=false){try{if(state.page==='overview'){await loadOverview();await loadTraffic()}", source)

    def test_dashboard_data_cards_have_tablet_overflow_rules(self):
        styles = (Path(__file__).resolve().parents[1] / "static" / "styles.css").read_text(encoding="utf-8")
        script = (Path(__file__).resolve().parents[1] / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn("@media(max-width:1150px) and (min-width:851px)", styles)
        self.assertIn("#page-overview .metric-grid{grid-template-columns:repeat(2,minmax(0,1fr))!important}", styles)
        self.assertIn("#page-overview .traffic-live{grid-template-columns:repeat(2,minmax(0,1fr))!important", styles)
        self.assertIn("left=82,right=14", script)
        self.assertIn("groupInset=Math.min(5,groupWidth*.16)", script)
        self.assertIn("const bucketMbps = (row,key) => Number(row[key]||0)*8/(Math.max(1,Number(row.sample_count||0)*state.trafficSampleInterval)*1_000_000)", script)
        self.assertIn("const chartMetric = (row,key,range) => range==='24h'?bucketMbps(row,key):Number(row[key]||0)", script)
        self.assertIn("$('#traffic-down-peak').textContent=fmtMbps(peak('rx_peak_mbps'))", script)
        self.assertIn("$('#traffic-up-peak').textContent=fmtMbps(peak('tx_peak_mbps'))", script)
        self.assertIn("const tick=rows.map((row,index)=>", script)
        self.assertIn("data-traffic-index=\"${index}\"", script)
        self.assertIn("function showTrafficTooltip(index,anchor)", script)
        self.assertIn("id=\"traffic-tooltip\"", (Path(__file__).resolve().parents[1] / "static" / "index.html").read_text(encoding="utf-8"))
        self.assertIn('preserveAspectRatio="none"', (Path(__file__).resolve().parents[1] / "static" / "index.html").read_text(encoding="utf-8"))
        self.assertIn('direction="ltr"', (Path(__file__).resolve().parents[1] / "static" / "index.html").read_text(encoding="utf-8"))
        self.assertIn(".traffic-tooltip{position:absolute", styles)

    def test_connected_card_counts_sessions_not_accounts(self):
        active = [{"connections": 3}, {"connections": 0}, {"connections": None}, {"connections": 2}]
        self.assertEqual(app._connected_session_count(active), 5)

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
        self.assertIn("no-store", response.headers.get("Cache-Control", ""))
        self.assertIn('dir="rtl"', response.read().decode())
        theme = self.request("/royal-theme.css")
        self.assertEqual(theme.status, 200)
        self.assertIn("max-age=3600", theme.headers.get("Cache-Control", ""))
        self.assertIn("KEN-NET Royal Model 3", theme.read().decode())
        banner_css = self.request("/welcome-banner-depth.css")
        self.assertEqual(banner_css.status, 200)
        self.assertIn("aspect-ratio:3.6484/1", banner_css.read().decode())
        compressed_banner = self.request("/welcome-banner-reference.webp")
        self.assertEqual(compressed_banner.status, 200)
        self.assertEqual(compressed_banner.headers.get_content_type(), "image/webp")
        compressed_symbol = self.request("/ken-net-symbol.webp")
        self.assertEqual(compressed_symbol.status, 200)
        self.assertEqual(compressed_symbol.headers.get_content_type(), "image/webp")
        head = self.request("/welcome-banner-reference.webp", method="HEAD")
        self.assertEqual(head.status, 200)
        self.assertEqual(head.read(), b"")
        self.assertEqual(head.headers.get_content_type(), "image/webp")
        for asset in (
            "/sidebar-royal.css", "/sidebar-brand.webp", "/sidebar-icon-home.png",
            "/sidebar-icon-accounts.png", "/sidebar-icon-vpn-settings.png",
            "/sidebar-system-shield.png", "/sidebar-online-indicator.png", "/sidebar-vip-crown.png",
        ):
            with self.subTest(asset=asset):
                response = self.request(asset)
                self.assertEqual(response.status, 200)
        sidebar_css = self.request("/sidebar-royal.css").read().decode()
        self.assertIn("width:calc(100% - 250px)", sidebar_css)
        self.assertIn("width:calc(100% - 224px)", sidebar_css)

    def test_health_probe_is_public_minimal_and_checks_data_directory(self):
        self.data.mkdir(parents=True)
        response = self.request("/healthz")
        self.assertEqual(response.status, 200)
        self.assertEqual(json.loads(response.read()), {"status": "ok"})

    def test_account_page_caps_page_size_at_twenty_and_projects_list_fields(self):
        accounts = [{"username": f"user_{index:03d}", "protocol": "ssh", "protocol_label": "SSH",
                     "status": "ACTIVE", "connections": 0, "days_remaining": 30, "disabled": False,
                     "secret": "should-not-be-returned"} for index in range(25)]
        result = app._account_page(accounts, {"page_size": ["100"]})
        self.assertEqual(result["page_size"], 20)
        self.assertEqual(len(result["accounts"]), 20)
        self.assertNotIn("disabled", result["accounts"][0])
        self.assertNotIn("secret", result["accounts"][0])

    def test_wireguard_status_uses_one_interface_snapshot_for_many_peers(self):
        class FakeServices:
            @staticmethod
            def state():
                return {"accounts": {}}

            @staticmethod
            def active_connections(_protocol):
                return {}

        class FakeWireGuard:
            @staticmethod
            def list_peers():
                return {f"peer_{i:03d}": {"interface": "wg0", "public_key": f"key{i}",
                                            "expires_at": "2099-01-01"} for i in range(20)}

        class FakeDNSTT:
            @staticmethod
            def list_accounts():
                return {}

        class FakeOpenVPN:
            @staticmethod
            def connected_sessions():
                return {}

        dump = "private\tpublic\t51820\toff\n" + "".join(
            f"key{i}\t(none)\t(none)\t0.0.0.0/0\t{int(time.time())}\t0\t0\toff\n" for i in range(20))
        completed = __import__("subprocess").CompletedProcess([], 0, dump, "")
        fake_modules = {"wireguard_manager": FakeWireGuard, "dnstt_manager": FakeDNSTT,
                        "openvpn_manager": FakeOpenVPN}
        with patch.object(app, "_modules", return_value=(FakeServices(), None)), \
                patch.dict(sys.modules, fake_modules), \
                patch.object(app.subprocess, "run", return_value=completed) as run:
            records = app._load_all_accounts()
        self.assertEqual(len(records), 20)
        self.assertEqual(run.call_count, 1)
        self.assertTrue(all(record["connections"] == 1 for record in records))
        html = self.request("/").read().decode()
        self.assertIn("sidebar-royal.css?v=20261208-1", html)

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
        self.assertAlmostEqual(result["samples"][-1]["rx_peak_mbps"], 68 * 8 / 1_000_000)
        self.assertAlmostEqual(result["samples"][-1]["tx_peak_mbps"], 34 * 8 / 1_000_000)

    def test_metrics_samples_append_and_compact_on_schedule(self):
        now = app.dt.datetime.now(app.dt.timezone.utc).isoformat()
        sample = {"time": now, "rx_total": 1, "tx_total": 2, "rx_rate": 0, "tx_rate": 0}
        with patch.object(app.time, "monotonic", side_effect=[100.0, 101.0]), \
             patch.object(app, "METRICS_COMPACT_INTERVAL", 3600):
            app._persist_sample(sample)
            first_compaction = app._last_metrics_compact
            app._persist_sample({**sample, "rx_total": 3})
        rows = [json.loads(line) for line in self.metrics.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[-1]["rx_total"], 3)
        self.assertEqual(first_compaction, 100.0)
        self.assertEqual(app._last_metrics_compact, first_compaction)

    def test_metrics_response_keeps_hourly_buckets_and_transfer_totals(self):
        now = app.dt.datetime.now(app.dt.timezone.utc)
        samples = []
        for index in range(2000):
            timestamp = now - app.dt.timedelta(seconds=(1999 - index) * 20)
            samples.append({"time": timestamp.isoformat(), "rx_total": index,
                            "tx_total": index * 2, "rx_rate": 0, "tx_rate": 0})
        self.data.mkdir(parents=True, exist_ok=True)
        self.metrics.write_text("\n".join(json.dumps(row) for row in samples) + "\n", encoding="utf-8")
        result = app._metrics("24h")
        self.assertEqual(len(result["samples"]), 24)
        self.assertEqual(result["bucket_interval_seconds"], 3600)
        self.assertEqual(sum(row["rx_bytes"] for row in result["samples"]), 1999)
        self.assertEqual(sum(row["tx_bytes"] for row in result["samples"]), 3998)

    def test_metrics_uses_hourly_and_daily_buckets_for_selected_range(self):
        now = app.dt.datetime.now(app.dt.timezone.utc).replace(microsecond=0)
        samples = []
        for index in range(721):
            timestamp = now - app.dt.timedelta(hours=720 - index)
            samples.append({"time": timestamp.isoformat(), "rx_total": index * 100,
                            "tx_total": index * 200, "rx_rate": 100 / 60, "tx_rate": 200 / 60})
        self.data.mkdir(parents=True, exist_ok=True)
        self.metrics.write_text("\n".join(json.dumps(row) for row in samples) + "\n", encoding="utf-8")
        with patch.object(app.time, "time", return_value=now.timestamp()):
            for name, expected_count, expected_interval in (("24h", 24, 3600), ("7d", 7, 86400), ("30d", 30, 86400)):
                result = app._metrics(name)
                self.assertEqual(len(result["samples"]), expected_count)
                self.assertEqual(result["bucket_interval_seconds"], expected_interval)
                self.assertTrue(all(row["available"] for row in result["samples"]))
                self.assertGreater(sum(row["rx_bytes"] for row in result["samples"]), 0)
                self.assertGreater(sum(row["tx_bytes"] for row in result["samples"]), 0)

    def test_metrics_file_is_parsed_once_until_it_changes(self):
        now = app.dt.datetime.now(app.dt.timezone.utc)
        rows = [{"time": (now - app.dt.timedelta(minutes=offset)).isoformat(),
                 "rx_total": offset, "tx_total": offset * 2, "rx_rate": 0, "tx_rate": 0}
                for offset in (2, 1, 0)]
        self.data.mkdir(parents=True, exist_ok=True)
        self.metrics.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
        original_loads = json.loads
        with patch.object(app.json, "loads", wraps=original_loads) as loads:
            app._metrics("24h")
            first_count = loads.call_count
            app._metrics("7d")
            self.assertEqual(loads.call_count, first_count)
            with self.metrics.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps({"time": (now + app.dt.timedelta(minutes=1)).isoformat(),
                                         "rx_total": 4, "tx_total": 8, "rx_rate": 0, "tx_rate": 0}) + "\n")
            app._metrics("30d")
            self.assertGreater(loads.call_count, first_count)

    def test_account_list_pagination_filters_without_changing_protocol_data(self):
        accounts = [{"username": f"user_{index:03d}", "protocol": "ssh" if index % 2 == 0 else "trojan",
                     "protocol_label": "SSH" if index % 2 == 0 else "Trojan",
                     "status": "ACTIVE", "connections": 0, "days_remaining": 30}
                    for index in range(120)]
        result = app._account_page(accounts, {"protocol": ["ssh"], "page": ["2"], "page_size": ["10"]})
        self.assertEqual(result["total"], 120)
        self.assertEqual(result["matched_total"], 60)
        self.assertEqual(result["page"], 2)
        self.assertEqual(len(result["accounts"]), 10)
        self.assertTrue(all(item["protocol"] == "ssh" for item in result["accounts"]))
        self.assertEqual(result["protocol_counts"], {"all": 120, "ssh": 60, "vless": 0, "vmess": 0,
                                                     "trojan": 60, "shadowsocks": 0, "openvpn": 0,
                                                     "udp": 0, "wireguard": 0, "dnstt": 0})

    def test_account_list_search_and_status_filters_are_applied_server_side(self):
        accounts = [
            {"username": "online_ssh", "protocol": "ssh", "protocol_label": "SSH", "status": "ACTIVE",
             "connections": 2, "days_remaining": 1},
            {"username": "offline_ssh", "protocol": "ssh", "protocol_label": "SSH", "status": "ACTIVE",
             "connections": 0, "days_remaining": 30},
            {"username": "expired_vless", "protocol": "vless", "protocol_label": "VLESS", "status": "EXPIRED",
             "connections": None, "days_remaining": 0},
        ]
        result = app._account_page(accounts, {"q": ["ssh"], "status": ["online"]})
        self.assertEqual([item["username"] for item in result["accounts"]], ["online_ssh"])
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["matched_total"], 1)

    def test_accounts_api_returns_bounded_page_and_protocol_counts(self):
        accounts = [{"username": f"user_{index:03d}", "protocol": "ssh" if index % 2 == 0 else "trojan",
                     "protocol_label": "SSH" if index % 2 == 0 else "Trojan",
                     "status": "ACTIVE", "connections": 0, "days_remaining": 30}
                    for index in range(9)]
        with patch.object(app, "_all_accounts", return_value=accounts):
            self.login()
            result = json.loads(self.request("/api/accounts?page=2&page_size=3&protocol=ssh").read())
        self.assertEqual(result["total"], 9)
        self.assertEqual(result["matched_total"], 5)
        self.assertEqual(result["page"], 2)
        self.assertEqual(len(result["accounts"]), 2)
        self.assertEqual(result["protocol_counts"]["ssh"], 5)

    def test_event_action_translations_cover_dashboard_audit_events(self):
        source = (Path(__file__).resolve().parents[1] / "static" / "i18n.js").read_text(encoding="utf-8")
        for action in ("تسجيل دخول", "محاولة دخول", "إنشاء حساب", "تجديد حساب", "حذف حساب",
                       "إعادة تشغيل خدمة", "إعادة تشغيل الخدمات المدارة", "تغيير نطاق الخادم"):
            self.assertIn(f"'{action}':", source)


if __name__ == "__main__":
    unittest.main()
