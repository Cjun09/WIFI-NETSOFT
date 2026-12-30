import base64
import hashlib
import re
import sqlite3
import tempfile
import time
import unittest
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from app import _expire_sessions, create_app, decode_fas_payload
import bandwidth_helper
from bandwidth_helper import _parse_rates, update_opennds_config


class PortalTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.ndsctl_patch = patch("app.subprocess.run")
        self.ndsctl_run = self.ndsctl_patch.start()
        self.ndsctl_run.return_value = SimpleNamespace(
            returncode=0,
            stdout="{}",
            stderr="",
        )
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret",
                "FAS_KEY": "test-fas-key",
                "ADMIN_USERNAME": "admin",
                "ADMIN_PASSWORD": "test-admin-password",
                "ADMIN_CIDRS": "127.0.0.1/32",
                "DATABASE": str(Path(self.temp_dir.name) / "test.sqlite3"),
                "ALLOW_TEST_COINS": True,
                "COIN_READER_ENABLED": False,
                "START_WORKER": False,
            }
        )
        self.client = self.app.test_client()
        self.login_admin(self.client)

    def tearDown(self):
        self.ndsctl_patch.stop()
        self.temp_dir.cleanup()

    def login_admin(
        self,
        client,
        username="admin",
        password="test-admin-password",
    ):
        page = client.get("/admin/login")
        self.assertEqual(page.status_code, 200)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
        response = client.post(
            "/admin/login",
            data={"csrf": csrf, "username": username, "password": password},
        )
        self.assertEqual(response.status_code, 302)
        return response

    @staticmethod
    def fas_query(
        client_ip="10.42.0.20",
        client_mac="02:00:00:00:00:20",
        hid="0123456789abcdef0123456789abcdef",
    ):
        payload = (
            f"clientip={client_ip}, clientmac={client_mac}, hid={hid}, gatewayaddress=10.42.0.1, "
            "authdir=opennds_auth, originurl=http://example.org/"
        )
        return base64.b64encode(payload.encode()).decode()

    def start_payment(self):
        response = self.client.get("/", query_string={"fas": self.fas_query()})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'src="/static/611qz-default-banner.jpg"', response.data)
        self.assertIn(b"Get connected", response.data)
        self.assertIn(b"12 minutes", response.data)
        self.assertIn(b"2 hours", response.data)
        self.assertIn(b"5 hours", response.data)
        self.assertIn(b'href="/admin"', response.data)
        self.assertIn(b'id="voucher-form"', response.data)
        self.assertIn(b'id="connect-now"', response.data)
        if self.app.config["COIN_READER_ENABLED"]:
            self.assertIn(b'id="insert-coin"', response.data)
            self.assertIn(b'id="connect-now"', response.data)
            self.assertIn(b"add coins while the timer is open", response.data)
        else:
            self.assertNotIn(b'id="insert-coin"', response.data)
            self.assertIn(b"Physical coin reader is disabled", response.data)
        csrf = re.search(rb'const csrf = "([^"]+)"', response.data)
        self.assertIsNotNone(csrf)
        self.payment_csrf = csrf.group(1).decode()
        match = re.search(rb'const paymentId = "([^"]+)"', response.data)
        self.assertIsNotNone(match)
        return match.group(1).decode()

    def generate_vouchers(self, minutes=30, quantity=1):
        admin = self.client.get("/admin")
        csrf = re.search(rb'name="csrf" value="([^"]+)"', admin.data).group(1).decode()
        response = self.client.post(
            "/admin/vouchers",
            data={"csrf": csrf, "minutes": str(minutes), "quantity": str(quantity)},
        )
        self.assertEqual(response.status_code, 200)
        codes = re.findall(
            rb'<code class="voucher-code">([0-9]{6})</code>', response.data
        )
        return [code.decode() for code in codes], response

    def credit_payment(self, payment_id, denomination="1"):
        admin = self.client.get("/admin")
        csrf = re.search(rb'name="csrf" value="([^"]+)"', admin.data).group(1).decode()
        response = self.client.post(
            "/admin/test-coin",
            data={"csrf": csrf, "denomination": denomination},
        )
        self.assertEqual(response.status_code, 302)
        return self.client.get(f"/api/payment/{payment_id}").get_json()

    def test_decodes_opennds_fas_payload(self):
        fields = decode_fas_payload(self.fas_query())
        self.assertEqual(fields["clientmac"], "02:00:00:00:00:20")
        self.assertEqual(fields["gatewayaddress"], "10.42.0.1")

    def test_opennds_config_updates_per_client_limits_only(self):
        config = (
            "config opennds\n"
            "    option uploadrate '100'\n"
            "config other\n"
            "    option uploadrate '200'\n"
        )
        updated = update_opennds_config(config, 512, 1024)
        self.assertIn("option uploadrate '512'", updated)
        self.assertIn("option downloadrate '1024'", updated)
        self.assertIn("config other\n    option uploadrate '200'", updated)
        self.assertEqual(_parse_rates(["512", "1024"]), (512, 1024))
        with self.assertRaises(ValueError):
            _parse_rates(["1", "1024"])

    def test_bandwidth_helper_restores_config_when_opennds_restart_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "opennds"
            original = "config opennds\n    option gatewayinterface 'lan0'\n"
            config_path.write_text(original, encoding="utf-8")
            start_count = [0]
            clock = [0.0]

            def run_opennds_command(command, **kwargs):
                if command == ["systemctl", "stop", "opennds.service"]:
                    return SimpleNamespace(returncode=0, stderr="")
                if command == [
                    "systemctl",
                    "is-active",
                    "--quiet",
                    "opennds.service",
                ]:
                    return SimpleNamespace(returncode=3, stderr="")
                if command == ["systemctl", "start", "opennds.service"]:
                    start_count[0] += 1
                    return SimpleNamespace(
                        returncode=1 if start_count[0] == 1 else 0,
                        stderr="start failed" if start_count[0] == 1 else "",
                    )
                if command == ["/usr/bin/ndsctl", "status"]:
                    return SimpleNamespace(
                        returncode=1 if start_count[0] == 1 else 0,
                        stderr="not ready" if start_count[0] == 1 else "",
                    )
                raise AssertionError("Unexpected command: {}".format(command))

            with patch.object(bandwidth_helper, "CONFIG_PATH", str(config_path)):
                with patch(
                    "bandwidth_helper.subprocess.run",
                    side_effect=run_opennds_command,
                ), patch.object(
                    bandwidth_helper,
                    "time",
                    SimpleNamespace(
                        monotonic=lambda: clock[0],
                        sleep=lambda seconds: clock.__setitem__(
                            0, clock[0] + seconds
                        ),
                    ),
                ):
                    result = bandwidth_helper.main(["768", "2048"])
            self.assertEqual(result, 1)
            self.assertEqual(config_path.read_text(encoding="utf-8"), original)

    def test_bandwidth_helper_removes_stale_opennds_socket(self):
        with tempfile.TemporaryDirectory() as directory:
            socket_path = Path(directory) / "ndsctl.sock"
            socket_path.touch()
            status_count = [0]

            def run_opennds_command(command, **kwargs):
                if command == ["systemctl", "stop", "opennds.service"]:
                    return SimpleNamespace(returncode=0, stderr="")
                if command == [
                    "systemctl",
                    "is-active",
                    "--quiet",
                    "opennds.service",
                ]:
                    return SimpleNamespace(returncode=3, stderr="")
                if command == ["/usr/bin/ndsctl", "status"]:
                    status_count[0] += 1
                    return SimpleNamespace(
                        returncode=1 if status_count[0] == 1 else 0,
                        stderr="connection refused" if status_count[0] == 1 else "",
                    )
                if command == ["systemctl", "start", "opennds.service"]:
                    return SimpleNamespace(returncode=0, stderr="")
                raise AssertionError("Unexpected command: {}".format(command))

            with patch.object(
                bandwidth_helper, "OPENNDS_SOCKET_PATH", str(socket_path)
            ), patch(
                "bandwidth_helper.subprocess.run",
                side_effect=run_opennds_command,
            ):
                bandwidth_helper._restart_opennds()

            self.assertFalse(socket_path.exists())

    def test_admin_hardware_notice_tracks_coin_reader_setting(self):
        disabled = self.client.get("/admin")
        self.assertIn(b"Physical coin GPIO is not enabled yet", disabled.data)

        self.app.config["COIN_READER_ENABLED"] = True
        enabled = self.client.get("/admin")
        self.assertIn(b"Physical coin GPIO is configured as enabled", enabled.data)
        self.assertNotIn(b"Physical coin GPIO is not enabled yet", enabled.data)

    def test_admin_theme_selection_applies_globally(self):
        admin = self.client.get("/admin")
        self.assertIn(b'data-theme="black"', admin.data)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', admin.data).group(1).decode()

        invalid = self.client.post(
            "/admin/theme",
            data={"csrf": csrf, "theme": "rainbow"},
        )
        self.assertEqual(invalid.status_code, 400)

        for theme in ("white", "rgb", "black"):
            updated = self.client.post(
                "/admin/theme",
                data={"csrf": csrf, "theme": theme},
            )
            self.assertEqual(updated.status_code, 302)
            admin = self.client.get("/admin")
            self.assertIn(
                'data-theme="{}"'.format(theme).encode(),
                admin.data,
            )

        updated = self.client.post(
            "/admin/theme",
            data={"csrf": csrf, "theme": "white"},
        )
        self.assertEqual(updated.status_code, 302)
        anonymous = self.app.test_client()
        login_page = anonymous.get("/admin/login")
        self.assertIn(b'data-theme="white"', login_page.data)

        portal = self.client.get("/", query_string={"fas": self.fas_query()})
        self.assertIn(b'data-theme="white"', portal.data)
        self.assertIn(b'href="/static/theme.css"', portal.data)
        csrf_match = re.search(rb'const csrf = "([^"]+)"', portal.data)
        payment_id = re.search(rb'const paymentId = "([^"]+)"', portal.data)
        self.assertIsNotNone(csrf_match)
        self.assertIsNotNone(payment_id)
        payment_csrf = csrf_match.group(1).decode()
        payment_id = payment_id.group(1).decode()

        codes, voucher_page = self.generate_vouchers()
        self.assertIn(b'data-theme="white"', voucher_page.data)
        redeemed = self.client.post(
            f"/api/payment/{payment_id}/voucher",
            data={"csrf": payment_csrf, "code": codes[0]},
        )
        self.assertEqual(redeemed.status_code, 200)
        connected = self.client.post(
            f"/api/payment/{payment_id}/connect",
            headers={"X-CSRF-Token": payment_csrf},
        )
        self.assertEqual(connected.status_code, 200)
        dashboard = self.client.get(f"/client/{payment_id}")
        self.assertIn(b'data-theme="white"', dashboard.data)

        theme_css = self.client.get("/static/theme.css")
        self.assertEqual(theme_css.status_code, 200)
        self.assertIn(b'html[data-theme="rgb"]', theme_css.data)
        theme_css.close()

    def test_admin_generates_six_digit_vouchers_and_stores_only_digests(self):
        admin = self.client.get("/admin")
        self.assertIn(b"Voucher generator", admin.data)
        with patch("app.secrets.randbelow", side_effect=[7, 7, 8]):
            codes, response = self.generate_vouchers(minutes=30, quantity=2)

        self.assertEqual(codes, ["000007", "000008"])
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        db = sqlite3.connect(self.app.config["DATABASE"])
        try:
            columns = {row[1] for row in db.execute("PRAGMA table_info(vouchers)")}
            digests = [row[0] for row in db.execute("SELECT code_hash FROM vouchers")]
        finally:
            db.close()
        self.assertNotIn("code", columns)
        self.assertEqual(len(digests), 2)
        self.assertTrue(all(re.fullmatch(r"[0-9a-f]{64}", digest) for digest in digests))

    def test_voucher_duration_accepts_up_to_ninety_days(self):
        admin = self.client.get("/admin")
        self.assertIn(b'max="129600"', admin.data)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', admin.data).group(1).decode()

        codes, _ = self.generate_vouchers(minutes=129600)
        self.assertEqual(len(codes), 1)
        db = sqlite3.connect(self.app.config["DATABASE"])
        try:
            credit_seconds = db.execute(
                "SELECT credit_seconds FROM vouchers"
            ).fetchone()[0]
        finally:
            db.close()
        self.assertEqual(credit_seconds, 90 * 24 * 60 * 60)

        over_limit = self.client.post(
            "/admin/vouchers",
            data={"csrf": csrf, "minutes": "129601", "quantity": "1"},
        )
        self.assertEqual(over_limit.status_code, 400)
        self.assertIn(b"90 days (129600 minutes)", over_limit.data)

    def test_vouchers_add_time_to_waiting_credited_and_paused_sessions(self):
        payment_id = self.start_payment()
        codes, _ = self.generate_vouchers(minutes=10, quantity=3)
        self.assertEqual(len(codes), 3)

        missing_csrf = self.client.post(
            f"/api/payment/{payment_id}/voucher",
            data={"code": codes[0]},
        )
        self.assertEqual(missing_csrf.status_code, 400)
        waiting_redeem = self.client.post(
            f"/api/payment/{payment_id}/voucher",
            data={"csrf": self.payment_csrf, "code": codes[0]},
        )
        self.assertEqual(waiting_redeem.status_code, 200)
        self.assertEqual(waiting_redeem.get_json()["added_seconds"], 600)
        self.assertEqual(waiting_redeem.get_json()["credit_seconds"], 600)
        self.assertEqual(waiting_redeem.get_json()["status"], "waiting")

        connected = self.client.post(
            f"/api/payment/{payment_id}/connect",
            headers={"X-CSRF-Token": self.payment_csrf},
        )
        self.assertEqual(connected.status_code, 200)
        self.assertEqual(connected.get_json()["remaining_seconds"], 600)

        dashboard = self.client.get(f"/client/{payment_id}")
        self.assertIn(b"Six-digit voucher code", dashboard.data)
        dashboard_csrf = re.search(
            rb'const csrf = "([^"]+)"', dashboard.data
        ).group(1).decode()
        credited_redeem = self.client.post(
            f"/api/payment/{payment_id}/voucher",
            data={"csrf": dashboard_csrf, "code": codes[1]},
        )
        self.assertEqual(credited_redeem.status_code, 200)
        self.assertGreaterEqual(credited_redeem.get_json()["remaining_seconds"], 1190)

        paused = self.client.post(
            f"/api/payment/{payment_id}/pause",
            headers={"X-CSRF-Token": dashboard_csrf},
        )
        self.assertEqual(paused.status_code, 200)
        paused_redeem = self.client.post(
            f"/api/payment/{payment_id}/voucher",
            data={"csrf": dashboard_csrf, "code": codes[2]},
        )
        self.assertEqual(paused_redeem.status_code, 200)
        self.assertGreaterEqual(
            paused_redeem.get_json()["remaining_seconds"],
            paused.get_json()["remaining_seconds"] + 590,
        )

        status = self.client.get(f"/api/payment/{payment_id}").get_json()
        self.assertEqual(status["status"], "paused")
        self.assertEqual(status["credit_seconds"], 1800)
        self.assertEqual(status["coin_count"], 0)
        db = sqlite3.connect(self.app.config["DATABASE"])
        try:
            coin_credit_count = db.execute(
                "SELECT COUNT(*) FROM coin_credits"
            ).fetchone()[0]
            redeemed_count = db.execute(
                "SELECT COUNT(*) FROM vouchers WHERE redeemed_at IS NOT NULL"
            ).fetchone()[0]
        finally:
            db.close()
        self.assertEqual(coin_credit_count, 0)
        self.assertEqual(redeemed_count, 3)

    def test_redeemed_voucher_cannot_be_reused_and_attempts_are_limited(self):
        payment_id = self.start_payment()
        codes, _ = self.generate_vouchers()
        valid = self.client.post(
            f"/api/payment/{payment_id}/voucher",
            data={"csrf": self.payment_csrf, "code": codes[0]},
        )
        self.assertEqual(valid.status_code, 200)
        reused = self.client.post(
            f"/api/payment/{payment_id}/voucher",
            data={"csrf": self.payment_csrf, "code": codes[0]},
        )
        self.assertEqual(reused.status_code, 400)
        self.assertEqual(
            reused.get_json()["error"],
            "Voucher is invalid or has already been used.",
        )

        for _ in range(4):
            invalid = self.client.post(
                f"/api/payment/{payment_id}/voucher",
                data={"csrf": self.payment_csrf, "code": "999999"},
            )
            self.assertEqual(invalid.status_code, 400)
        limited = self.client.post(
            f"/api/payment/{payment_id}/voucher",
            data={"csrf": self.payment_csrf, "code": "999999"},
        )
        self.assertEqual(limited.status_code, 429)

    def test_admin_panel_requires_password(self):
        client = self.app.test_client()
        response = client.get("/admin")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/admin/login?message=Please+sign+in+again.")
        page = client.get(response.headers["Location"])
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'name="username"', page.data)
        self.assertIn(b'name="password"', page.data)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
        denied = client.post(
            "/admin/login",
            data={"csrf": csrf, "username": "admin", "password": "wrong-password"},
        )
        self.assertEqual(denied.status_code, 401)
        self.assertEqual(client.get("/admin").status_code, 302)

    def test_admin_session_expires_after_15_minutes(self):
        client = self.app.test_client()
        login_started_at = int(time.time())
        self.login_admin(client)
        login_finished_at = int(time.time())
        with client.session_transaction() as admin_session:
            expires_at = admin_session["admin_authenticated_until"]
            self.assertGreaterEqual(expires_at - login_started_at, 900)
            self.assertLessEqual(expires_at - login_finished_at, 900)

        self.assertEqual(client.get("/admin").status_code, 200)
        with client.session_transaction() as admin_session:
            self.assertEqual(admin_session["admin_authenticated_until"], expires_at)

        with client.session_transaction() as admin_session:
            admin_session["admin_authenticated_until"] = int(time.time()) - 1
        response = client.get("/admin")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/admin/login", response.headers["Location"])

    def test_admin_logout_requires_sign_in_again(self):
        client = self.app.test_client()
        self.login_admin(client)
        admin = client.get("/admin")
        csrf = re.search(rb'name="csrf" value="([^"]+)"', admin.data).group(1).decode()
        response = client.post("/admin/logout", data={"csrf": csrf})
        self.assertEqual(response.status_code, 302)
        self.assertIn("logged+out", response.headers["Location"])
        self.assertEqual(client.get("/admin").status_code, 302)

        login_page = client.get("/admin/login")
        self.assertEqual(login_page.status_code, 200)
        csrf = re.search(
            rb'name="csrf" value="([^"]+)"', login_page.data
        ).group(1).decode()
        login_response = client.post(
            "/admin/login",
            data={
                "csrf": csrf,
                "username": "admin",
                "password": "test-admin-password",
            },
        )
        self.assertEqual(login_response.status_code, 302)
        admin = client.get("/admin")
        self.assertEqual(admin.status_code, 200)
        self.assertIn(b"Admin signed out", admin.data)

    def test_existing_database_migrates_coin_count_column(self):
        database = Path(self.temp_dir.name) / "legacy.sqlite3"
        db = sqlite3.connect(database)
        try:
            db.execute(
                """CREATE TABLE payments (
                   id TEXT PRIMARY KEY, client_mac TEXT NOT NULL, client_ip TEXT NOT NULL,
                   hid TEXT NOT NULL, gateway TEXT NOT NULL, authdir TEXT NOT NULL,
                   origin TEXT NOT NULL, status TEXT NOT NULL,
                   credit_seconds INTEGER NOT NULL DEFAULT 0,
                   expires_at INTEGER NOT NULL DEFAULT 0,
                   remaining_seconds INTEGER NOT NULL DEFAULT 0,
                   coin_armed_until INTEGER NOT NULL DEFAULT 0,
                   lease_until INTEGER NOT NULL, created_at INTEGER NOT NULL)"""
            )
            db.commit()
        finally:
            db.close()
        create_app(
            {
                "TESTING": True,
                "DATABASE": str(database),
                "START_WORKER": False,
            }
        )
        db = sqlite3.connect(database)
        try:
            columns = {row[1] for row in db.execute("PRAGMA table_info(payments)")}
        finally:
            db.close()
        self.assertIn("coin_count", columns)
        self.assertIn("connection_logged", columns)

    def test_coin_credit_produces_opennds_auth_url(self):
        payment_id = self.start_payment()
        admin = self.client.get("/admin")
        self.assertEqual(admin.status_code, 200)
        self.assertIn(b"Admin settings", admin.data)
        self.assertIn(b'src="/static/611qz-default-banner.jpg"', admin.data)
        self.assertIn(b"Portal banner", admin.data)
        self.assertIn(b"Upload banner", admin.data)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', admin.data).group(1).decode()
        response = self.client.post(
            "/admin/test-coin",
            data={"csrf": csrf, "denomination": "1"},
        )
        self.assertEqual(response.status_code, 302)

        status = self.client.get(f"/api/payment/{payment_id}").get_json()
        expected_token = hashlib.sha256(
            ("0123456789abcdef0123456789abcdef" + "test-fas-key").encode()
        ).hexdigest()
        self.assertEqual(status["status"], "credited")
        self.assertEqual(status["credit_seconds"], 720)
        self.assertEqual(status["coin_count"], 1)
        self.assertIn(f"tok={expected_token}", status["auth_url"])
        self.assertTrue(status["auth_url"].startswith("http://10.42.0.1:2050/opennds_auth/"))
        self.assertIn("opennds_auth", status["auth_url"])

    def test_internal_coin_events_rearm_waiting_payment_for_another_coin(self):
        self.app.config["COIN_READER_ENABLED"] = True
        payment_id = self.start_payment()
        with patch.dict("app.os.environ", {"PISOWIFI_COIN_EVENT_TOKEN": "event-secret"}):
            unarmed = self.client.post(
                "/internal/coin-pulse",
                json={"denomination": "5"},
                headers={"Authorization": "Bearer event-secret"},
            )
            self.assertEqual(unarmed.status_code, 409)
            armed = self.client.post(
                f"/api/payment/{payment_id}/arm",
                headers={"X-CSRF-Token": self.payment_csrf},
            )
            self.assertEqual(armed.status_code, 200)
            self.assertEqual(armed.get_json()["expires_in"], 30)
            accepted = self.client.post(
                "/internal/coin-pulse",
                json={"denomination": "5"},
                headers={"Authorization": "Bearer event-secret"},
            )
            self.assertEqual(accepted.status_code, 200)
            second = self.client.post(
                "/internal/coin-pulse",
                json={"denomination": "1"},
                headers={"Authorization": "Bearer event-secret"},
            )
            self.assertEqual(second.status_code, 200)
        status = self.client.get(f"/api/payment/{payment_id}").get_json()
        self.assertEqual(status["status"], "waiting")
        self.assertEqual(status["credit_seconds"], 7920)
        self.assertEqual(status["coin_count"], 2)
        self.assertGreaterEqual(status["coin_window_seconds"], 9)
        self.assertLessEqual(status["coin_window_seconds"], 10)

    def test_internal_coin_slot_state_tracks_armed_window_and_requires_token(self):
        self.app.config["COIN_READER_ENABLED"] = True
        payment_id = self.start_payment()
        with patch.dict("app.os.environ", {"PISOWIFI_COIN_EVENT_TOKEN": "event-secret"}):
            unauthorized = self.client.get("/internal/coin-slot-state")
            self.assertEqual(unauthorized.status_code, 403)

            headers = {"Authorization": "Bearer event-secret"}
            closed = self.client.get("/internal/coin-slot-state", headers=headers)
            self.assertEqual(closed.status_code, 200)
            self.assertFalse(closed.get_json()["open"])

            armed = self.client.post(
                f"/api/payment/{payment_id}/arm",
                headers={"X-CSRF-Token": self.payment_csrf},
            )
            self.assertEqual(armed.status_code, 200)
            opened = self.client.get("/internal/coin-slot-state", headers=headers)
            self.assertTrue(opened.get_json()["open"])

            db = sqlite3.connect(self.app.config["DATABASE"])
            try:
                db.execute(
                    "UPDATE payments SET coin_armed_until=? WHERE id=?",
                    (int(time.time()) - 1, payment_id),
                )
                db.commit()
            finally:
                db.close()
            expired = self.client.get("/internal/coin-slot-state", headers=headers)
            self.assertFalse(expired.get_json()["open"])

    def test_connect_now_requires_credit_and_finalizes_waiting_payment(self):
        self.app.config["COIN_READER_ENABLED"] = True
        payment_id = self.start_payment()
        no_credit = self.client.post(
            f"/api/payment/{payment_id}/connect",
            headers={"X-CSRF-Token": self.payment_csrf},
        )
        self.assertEqual(no_credit.status_code, 409)
        self.assertEqual(no_credit.get_json()["code"], "no_credit")

        armed = self.client.post(
            f"/api/payment/{payment_id}/arm",
            headers={"X-CSRF-Token": self.payment_csrf},
        )
        self.assertEqual(armed.status_code, 200)
        with patch.dict("app.os.environ", {"PISOWIFI_COIN_EVENT_TOKEN": "event-secret"}):
            pulse = self.client.post(
                "/internal/coin-pulse",
                json={"denomination": "1"},
                headers={"Authorization": "Bearer event-secret"},
            )
        self.assertEqual(pulse.status_code, 200)

        pending = self.client.get(f"/api/payment/{payment_id}").get_json()
        self.assertEqual(pending["status"], "waiting")
        self.assertEqual(pending["credit_seconds"], 720)
        self.assertEqual(pending["coin_count"], 1)

        connected = self.client.post(
            f"/api/payment/{payment_id}/connect",
            headers={"X-CSRF-Token": self.payment_csrf},
        )
        self.assertEqual(connected.status_code, 200)
        self.assertEqual(connected.get_json()["status"], "credited")
        self.assertEqual(connected.get_json()["remaining_seconds"], 720)
        self.assertIn("auth_url", connected.get_json())
        status = self.client.get(f"/api/payment/{payment_id}").get_json()
        self.assertEqual(status["status"], "credited")
        self.assertEqual(status["coin_window_seconds"], 0)

    def test_authenticated_dashboard_records_client_once(self):
        payment_id = self.start_payment()
        self.credit_payment(payment_id)

        dashboard = self.client.get(f"/client/{payment_id}")
        self.assertEqual(dashboard.status_code, 200)
        self.client.get(f"/client/{payment_id}")
        admin = self.client.get("/admin")
        self.assertIn(b"Connected users", admin.data)
        self.assertIn(b"1 connection records in this cycle", admin.data)
        self.assertIn(b"02:00:00:00:00:20", admin.data)

        db = sqlite3.connect(self.app.config["DATABASE"])
        try:
            rows = db.execute(
                """SELECT client_mac, client_ip, connected_at
                   FROM connection_history WHERE payment_id=?""",
                (payment_id,),
            ).fetchall()
        finally:
            db.close()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][:2], ("02:00:00:00:00:20", "10.42.0.20"))
        self.assertGreater(rows[0][2], 0)

    def test_connection_history_resets_at_300_and_keeps_triggering_user(self):
        payment_id = self.start_payment()
        self.credit_payment(payment_id)
        db = sqlite3.connect(self.app.config["DATABASE"])
        try:
            db.execute(
                "UPDATE payments SET connection_logged=1 WHERE id=?",
                (payment_id,),
            )
            db.executemany(
                """INSERT INTO connection_history
                   (payment_id, client_mac, client_ip, connected_at)
                   VALUES (?, ?, ?, ?)""",
                [
                    ("old-{}".format(index), "02:00:00:00:00:01", "10.42.0.1", index)
                    for index in range(299)
                ],
            )
            db.execute(
                "UPDATE payments SET connection_logged=0 WHERE id=?",
                (payment_id,),
            )
            db.commit()
        finally:
            db.close()

        self.client.get(f"/client/{payment_id}")

        db = sqlite3.connect(self.app.config["DATABASE"])
        try:
            rows = db.execute(
                "SELECT payment_id FROM connection_history"
            ).fetchall()
        finally:
            db.close()
        self.assertEqual(rows, [(payment_id,)])

    def test_next_user_gets_slot_after_cooldown_without_ending_previous_session(self):
        self.app.config["COIN_READER_ENABLED"] = True
        first_payment_id = self.start_payment()
        armed = self.client.post(
            f"/api/payment/{first_payment_id}/arm",
            headers={"X-CSRF-Token": self.payment_csrf},
        )
        self.assertEqual(armed.status_code, 200)
        with patch.dict("app.os.environ", {"PISOWIFI_COIN_EVENT_TOKEN": "event-secret"}):
            pulse = self.client.post(
                "/internal/coin-pulse",
                json={"denomination": "1"},
                headers={"Authorization": "Bearer event-secret"},
            )
        self.assertEqual(pulse.status_code, 200)
        connected = self.client.post(
            f"/api/payment/{first_payment_id}/connect",
            headers={"X-CSRF-Token": self.payment_csrf},
        )
        self.assertEqual(connected.status_code, 200)

        db = sqlite3.connect(self.app.config["DATABASE"])
        try:
            ready_after = float(
                db.execute(
                    "SELECT value FROM settings WHERE key='coin_slot_ready_after'"
                ).fetchone()[0]
            )
        finally:
            db.close()
        clock = [ready_after - 0.25]

        def advance_clock(seconds):
            clock[0] += seconds

        with patch("app.time.time", side_effect=lambda: clock[0]), patch(
            "app.time.sleep",
            side_effect=advance_clock,
        ) as sleep:
            next_response = self.client.get(
                "/",
                query_string={
                    "fas": self.fas_query(
                        client_ip="10.42.0.21",
                        client_mac="02:00:00:00:00:21",
                        hid="fedcba9876543210fedcba9876543210",
                    )
                },
            )
        sleep.assert_called_once()
        self.assertAlmostEqual(sleep.call_args.args[0], 0.25)
        self.assertEqual(next_response.status_code, 200)
        next_payment_id = re.search(
            rb'const paymentId = "([^"]+)"',
            next_response.data,
        ).group(1).decode()
        self.assertNotEqual(next_payment_id, first_payment_id)

        cooldown_remaining = ready_after - time.time()
        if cooldown_remaining > 0:
            time.sleep(cooldown_remaining)
        first_arm = self.client.post(
            f"/api/payment/{first_payment_id}/arm",
            headers={"X-CSRF-Token": self.payment_csrf},
        )
        self.assertEqual(first_arm.status_code, 409)
        self.assertEqual(first_arm.get_json()["code"], "coin_slot_busy")

        next_arm = self.client.post(
            f"/api/payment/{next_payment_id}/arm",
            headers={"X-CSRF-Token": self.payment_csrf},
        )
        self.assertEqual(next_arm.status_code, 200)
        with patch.dict("app.os.environ", {"PISOWIFI_COIN_EVENT_TOKEN": "event-secret"}):
            next_pulse = self.client.post(
                "/internal/coin-pulse",
                json={"denomination": "5"},
                headers={"Authorization": "Bearer event-secret"},
            )
        self.assertEqual(next_pulse.status_code, 200)
        next_connected = self.client.post(
            f"/api/payment/{next_payment_id}/connect",
            headers={"X-CSRF-Token": self.payment_csrf},
        )
        self.assertEqual(next_connected.status_code, 200)

        first_status = self.client.get(
            f"/api/payment/{first_payment_id}"
        ).get_json()
        next_status = self.client.get(
            f"/api/payment/{next_payment_id}"
        ).get_json()
        self.assertEqual(first_status["status"], "credited")
        self.assertEqual(next_status["status"], "credited")
        self.assertEqual(first_status["credit_seconds"], 720)
        self.assertEqual(next_status["credit_seconds"], 7200)
        self.ndsctl_run.assert_not_called()

    def test_expired_coin_window_does_not_credit_pulse(self):
        self.app.config["COIN_READER_ENABLED"] = True
        payment_id = self.start_payment()
        armed = self.client.post(
            f"/api/payment/{payment_id}/arm",
            headers={"X-CSRF-Token": self.payment_csrf},
        )
        self.assertEqual(armed.status_code, 200)
        self.assertEqual(armed.get_json()["expires_in"], 30)
        db = sqlite3.connect(self.app.config["DATABASE"])
        try:
            db.execute(
                "UPDATE payments SET coin_armed_until = ? WHERE id = ?",
                (int(time.time()) - 1, payment_id),
            )
            db.commit()
        finally:
            db.close()

        with patch.dict("app.os.environ", {"PISOWIFI_COIN_EVENT_TOKEN": "event-secret"}):
            expired = self.client.post(
                "/internal/coin-pulse",
                json={"denomination": "1"},
                headers={"Authorization": "Bearer event-secret"},
            )
        self.assertEqual(expired.status_code, 409)
        status = self.client.get(f"/api/payment/{payment_id}").get_json()
        self.assertEqual(status["credit_seconds"], 0)
        self.assertEqual(status["coin_window_seconds"], 0)

    def test_coin_arm_requires_csrf(self):
        self.app.config["COIN_READER_ENABLED"] = True
        payment_id = self.start_payment()
        response = self.client.post(f"/api/payment/{payment_id}/arm")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["code"], "csrf_failed")
        status = self.client.get(f"/api/payment/{payment_id}").get_json()
        self.assertEqual(status["coin_window_seconds"], 0)

    def test_expired_payment_returns_reconnect_message_when_arming(self):
        self.app.config["COIN_READER_ENABLED"] = True
        payment_id = self.start_payment()
        db = sqlite3.connect(self.app.config["DATABASE"])
        try:
            db.execute(
                "UPDATE payments SET lease_until = ? WHERE id = ?",
                (int(time.time()) - 1, payment_id),
            )
            db.commit()
        finally:
            db.close()
        response = self.client.post(
            f"/api/payment/{payment_id}/arm",
            headers={"X-CSRF-Token": self.payment_csrf},
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.get_json()["code"], "payment_expired")
        self.assertIn("Reconnect", response.get_json()["error"])

    def test_reloading_expired_fas_creates_a_fresh_payment_session(self):
        self.app.config["COIN_READER_ENABLED"] = True
        expired_payment_id = self.start_payment()
        db = sqlite3.connect(self.app.config["DATABASE"])
        try:
            db.execute(
                "UPDATE payments SET lease_until = ? WHERE id = ?",
                (int(time.time()) - 1, expired_payment_id),
            )
            db.commit()
        finally:
            db.close()

        response = self.client.get("/", query_string={"fas": self.fas_query()})
        self.assertEqual(response.status_code, 200)
        payment_id = re.search(rb'const paymentId = "([^"]+)"', response.data).group(1).decode()
        self.assertNotEqual(payment_id, expired_payment_id)
        self.assertEqual(
            self.client.get(f"/api/payment/{payment_id}").get_json()["status"],
            "waiting",
        )

    def test_reloading_after_credited_payment_expired_creates_fresh_session(self):
        self.app.config["COIN_READER_ENABLED"] = True
        expired_payment_id = self.start_payment()
        db = sqlite3.connect(self.app.config["DATABASE"])
        try:
            db.execute(
                """UPDATE payments SET status = 'credited', credit_seconds = ?,
                   expires_at = ? WHERE id = ?""",
                (3600, int(time.time()) - 1, expired_payment_id),
            )
            db.commit()
        finally:
            db.close()

        response = self.client.get("/", query_string={"fas": self.fas_query()})
        self.assertEqual(response.status_code, 200)
        payment_id = re.search(rb'const paymentId = "([^"]+)"', response.data).group(1).decode()
        self.assertNotEqual(payment_id, expired_payment_id)
        self.assertEqual(
            self.client.get(f"/api/payment/{payment_id}").get_json()["status"],
            "waiting",
        )

    def test_reloading_waiting_payment_preserves_accepted_credit_and_refreshes_hid(self):
        payment_id = self.start_payment()
        original_payload = base64.b64decode(self.fas_query()).decode()
        updated_hid = "fedcba9876543210fedcba9876543210"
        updated_payload = original_payload.replace(
            "0123456789abcdef0123456789abcdef",
            updated_hid,
        )
        response = self.client.get(
            "/",
            query_string={
                "fas": base64.b64encode(updated_payload.encode()).decode(),
            },
        )
        self.assertEqual(response.status_code, 200)
        reused_payment_id = re.search(
            rb'const paymentId = "([^"]+)"',
            response.data,
        ).group(1).decode()
        self.assertEqual(reused_payment_id, payment_id)

        status = self.credit_payment(payment_id)
        expected_token = hashlib.sha256(
            (updated_hid + "test-fas-key").encode()
        ).hexdigest()
        self.assertIn(f"tok={expected_token}", status["auth_url"])

    def test_expiry_does_not_deauth_newer_active_payment_for_same_client(self):
        expired_payment_id = self.start_payment()
        now = int(time.time())
        db = sqlite3.connect(self.app.config["DATABASE"])
        try:
            db.execute(
                """UPDATE payments SET status='credited', credit_seconds=3600,
                   expires_at=? WHERE id=?""",
                (now - 1, expired_payment_id),
            )
            db.commit()
        finally:
            db.close()

        response = self.client.get("/", query_string={"fas": self.fas_query()})
        active_payment_id = re.search(
            rb'const paymentId = "([^"]+)"',
            response.data,
        ).group(1).decode()
        self.assertNotEqual(active_payment_id, expired_payment_id)

        db = sqlite3.connect(self.app.config["DATABASE"])
        try:
            db.execute(
                """UPDATE payments SET status='credited', credit_seconds=3600,
                   expires_at=? WHERE id=?""",
                (now + 3600, active_payment_id),
            )
            db.commit()
        finally:
            db.close()

        self.ndsctl_run.reset_mock()
        _expire_sessions(self.app.config["DATABASE"], self.ndsctl_run, now)
        self.ndsctl_run.assert_not_called()
        db = sqlite3.connect(self.app.config["DATABASE"])
        try:
            old_status = db.execute(
                "SELECT status FROM payments WHERE id=?",
                (expired_payment_id,),
            ).fetchone()[0]
            new_status = db.execute(
                "SELECT status FROM payments WHERE id=?",
                (active_payment_id,),
            ).fetchone()[0]
        finally:
            db.close()
        self.assertEqual(old_status, "expired")
        self.assertEqual(new_status, "credited")

    def test_selected_five_peso_test_coin_uses_configured_rate(self):
        payment_id = self.start_payment()
        admin = self.client.get("/admin")
        csrf = re.search(rb'name="csrf" value="([^"]+)"', admin.data).group(1).decode()
        response = self.client.post(
            "/admin/test-coin",
            data={"csrf": csrf, "denomination": "5"},
        )
        self.assertEqual(response.status_code, 302)
        status = self.client.get(f"/api/payment/{payment_id}").get_json()
        self.assertEqual(status["credit_seconds"], 7200)

    def test_customer_can_pause_resume_and_end_session(self):
        payment_id = self.start_payment()
        credited = self.credit_payment(payment_id)
        self.assertEqual(credited["status"], "credited")

        dashboard = self.client.get(f"/client/{payment_id}")
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b"My Wi-Fi session", dashboard.data)
        self.assertIn(b'src="/static/611qz-default-banner.jpg"', dashboard.data)
        self.assertIn(b'href="/admin"', dashboard.data)
        self.assertIn(
            b'href="https://www.facebook.com/611qz">Continue browsing</a>',
            dashboard.data,
        )
        csrf = re.search(rb'const csrf = "([^"]+)"', dashboard.data).group(1).decode()

        paused = self.client.post(
            f"/api/payment/{payment_id}/pause",
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(paused.status_code, 200)
        self.assertEqual(paused.get_json()["status"], "paused")
        self.assertGreater(paused.get_json()["remaining_seconds"], 0)

        resumed = self.client.post(
            f"/api/payment/{payment_id}/resume",
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(resumed.status_code, 200)
        self.assertEqual(resumed.get_json()["status"], "credited")

        ended = self.client.post(
            f"/api/payment/{payment_id}/end",
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(ended.status_code, 200)
        self.assertEqual(ended.get_json()["status"], "ended")
        status = self.client.get(f"/api/payment/{payment_id}").get_json()
        self.assertEqual(status["status"], "ended")
        self.assertEqual(
            [call.args[0][1] for call in self.ndsctl_run.call_args_list],
            ["deauth", "auth", "deauth"],
        )

    def test_coin_dialog_has_connect_button_and_total_credit_first(self):
        self.app.config["COIN_READER_ENABLED"] = True
        payment_id = self.start_payment()
        portal = self.client.get(
            "/",
            query_string={"fas": self.fas_query()},
        )
        self.assertIn(b'id="dialog-connect-now"', portal.data)
        self.assertLess(
            portal.data.index(b"Total credit"),
            portal.data.index(b"Credit received"),
        )

        self.credit_payment(payment_id)
        dashboard = self.client.get(f"/client/{payment_id}")
        self.assertIn(b'id="dialog-connect-now"', dashboard.data)
        self.assertLess(
            dashboard.data.index(b"Total credit"),
            dashboard.data.index(b"Credit received"),
        )

    def test_paused_session_reconnects_after_client_returns_to_ap(self):
        payment_id = self.start_payment()
        self.credit_payment(payment_id)
        dashboard = self.client.get(f"/client/{payment_id}")
        csrf = re.search(rb'const csrf = "([^"]+)"', dashboard.data).group(1).decode()
        paused = self.client.post(
            f"/api/payment/{payment_id}/pause",
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(paused.status_code, 200)

        updated_hid = "fedcba9876543210fedcba9876543210"
        reconnected = self.client.get(
            "/",
            query_string={
                "fas": self.fas_query(
                    client_ip="10.42.0.21",
                    hid=updated_hid,
                )
            },
        )
        self.assertEqual(reconnected.status_code, 200)
        self.assertIn(payment_id.encode(), reconnected.data)

        connected = self.client.post(
            f"/api/payment/{payment_id}/connect",
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(connected.status_code, 200)
        state = connected.get_json()
        self.assertEqual(state["status"], "credited")
        self.assertGreater(state["remaining_seconds"], 0)
        expected_token = hashlib.sha256(
            (updated_hid + "test-fas-key").encode()
        ).hexdigest()
        self.assertIn(f"tok={expected_token}", state["auth_url"])
        self.assertEqual(
            [call.args[0][1] for call in self.ndsctl_run.call_args_list],
            ["deauth"],
        )

    def test_admin_can_upload_and_restore_portal_banner(self):
        payment_id = self.start_payment()
        self.credit_payment(payment_id)
        admin = self.client.get("/admin")
        csrf = re.search(rb'name="csrf" value="([^"]+)"', admin.data).group(1).decode()
        image_data = (
            Path(__file__).parent.parent / "static" / "611qz-emblem.png"
        ).read_bytes()

        uploaded = self.client.post(
            "/admin/banner",
            data={
                "csrf": csrf,
                "banner": (BytesIO(image_data), "custom.png"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(uploaded.status_code, 302)

        custom_banner = self.client.get("/banner/custom-banner.png")
        self.assertEqual(custom_banner.status_code, 200)
        self.assertEqual(custom_banner.data, image_data)
        custom_banner.close()
        admin = self.client.get("/admin")
        self.assertIn(b'class="brand-banner has-custom-banner"', admin.data)
        self.assertIn(b'src="/banner/custom-banner.png"', admin.data)
        dashboard = self.client.get(f"/client/{payment_id}")
        self.assertIn(b'src="/banner/custom-banner.png"', dashboard.data)
        client_page = self.client.get(
            "/",
            environ_base={"REMOTE_ADDR": "10.42.0.20"},
        )
        self.assertIn(b'src="/banner/custom-banner.png"', client_page.data)

        restored = self.client.post(
            "/admin/banner/reset",
            data={"csrf": csrf},
        )
        self.assertEqual(restored.status_code, 302)
        dashboard = self.client.get(f"/client/{payment_id}")
        self.assertIn(b'src="/static/611qz-default-banner.jpg"', dashboard.data)
        client_page = self.client.get(
            "/",
            environ_base={"REMOTE_ADDR": "10.42.0.20"},
        )
        self.assertIn(b'src="/static/611qz-default-banner.jpg"', client_page.data)

    def test_admin_banner_upload_rejects_non_image_data(self):
        admin = self.client.get("/admin")
        csrf = re.search(rb'name="csrf" value="([^"]+)"', admin.data).group(1).decode()
        response = self.client.post(
            "/admin/banner",
            data={
                "csrf": csrf,
                "banner": (BytesIO(b"not a PNG"), "banner.png"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)
        admin = self.client.get("/admin")
        self.assertIn(b'src="/static/611qz-default-banner.jpg"', admin.data)

    def test_default_portal_banner_is_served(self):
        response = self.client.get("/static/611qz-default-banner.jpg")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "image/jpeg")
        self.assertTrue(response.data.startswith(b"\xff\xd8\xff"))
        response.close()

    def test_active_session_can_arm_a_coin_to_add_time(self):
        self.app.config["COIN_READER_ENABLED"] = True
        payment_id = self.start_payment()
        self.credit_payment(payment_id)
        dashboard = self.client.get(f"/client/{payment_id}")
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b'id="insert-coin"', dashboard.data)
        self.assertIn(b"Insert coin now", dashboard.data)
        self.assertIn(b"Credit received", dashboard.data)
        self.assertIn(b'class="dialog-credit-item received-credit"', dashboard.data)
        self.assertIn(b" Close</button>", dashboard.data)
        self.assertIn(b'id="coin-dialog-received">Waiting for coin', dashboard.data)
        self.assertIn(b"Total credit", dashboard.data)
        self.assertIn(b'id="coin-dialog-total">0 minutes', dashboard.data)
        csrf = re.search(rb'const csrf = "([^"]+)"', dashboard.data).group(1).decode()

        armed = self.client.post(
            f"/api/payment/{payment_id}/arm",
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(armed.status_code, 200)
        with patch.dict("app.os.environ", {"PISOWIFI_COIN_EVENT_TOKEN": "event-secret"}):
            pulse = self.client.post(
                "/internal/coin-pulse",
                json={"denomination": "1"},
                headers={"Authorization": "Bearer event-secret"},
            )
        self.assertEqual(pulse.status_code, 200)
        status = self.client.get(f"/api/payment/{payment_id}").get_json()
        self.assertEqual(status["credit_seconds"], 1440)
        self.assertEqual(status["coin_count"], 2)
        self.assertGreaterEqual(status["coin_window_seconds"], 9)
        self.assertLessEqual(status["coin_window_seconds"], 10)

        with patch.dict("app.os.environ", {"PISOWIFI_COIN_EVENT_TOKEN": "event-secret"}):
            second_pulse = self.client.post(
                "/internal/coin-pulse",
                json={"denomination": "1"},
                headers={"Authorization": "Bearer event-secret"},
            )
        self.assertEqual(second_pulse.status_code, 200)
        status = self.client.get(f"/api/payment/{payment_id}").get_json()
        self.assertEqual(status["credit_seconds"], 2160)
        self.assertEqual(status["coin_count"], 3)
        self.assertGreaterEqual(status["coin_window_seconds"], 9)
        self.assertLessEqual(status["coin_window_seconds"], 10)

    def test_paused_session_coin_extension_rearms_coin_window(self):
        self.app.config["COIN_READER_ENABLED"] = True
        payment_id = self.start_payment()
        self.credit_payment(payment_id)
        dashboard = self.client.get(f"/client/{payment_id}")
        csrf = re.search(rb'const csrf = "([^"]+)"', dashboard.data).group(1).decode()
        paused = self.client.post(
            f"/api/payment/{payment_id}/pause",
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(paused.status_code, 200)

        armed = self.client.post(
            f"/api/payment/{payment_id}/arm",
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(armed.status_code, 200)
        with patch.dict("app.os.environ", {"PISOWIFI_COIN_EVENT_TOKEN": "event-secret"}):
            pulse = self.client.post(
                "/internal/coin-pulse",
                json={"denomination": "1"},
                headers={"Authorization": "Bearer event-secret"},
            )
        self.assertEqual(pulse.status_code, 200)
        status = self.client.get(f"/api/payment/{payment_id}").get_json()
        self.assertEqual(status["status"], "paused")
        self.assertEqual(status["coin_count"], 2)
        self.assertGreaterEqual(status["coin_window_seconds"], 9)
        self.assertLessEqual(status["coin_window_seconds"], 10)

    def test_customer_controls_require_csrf(self):
        payment_id = self.start_payment()
        self.credit_payment(payment_id)
        response = self.client.post(f"/api/payment/{payment_id}/pause")
        self.assertEqual(response.status_code, 400)

    def test_client_dashboard_root_uses_client_ip(self):
        payment_id = self.start_payment()
        self.credit_payment(payment_id)
        response = self.client.get(
            "/",
            environ_base={"REMOTE_ADDR": "10.42.0.20"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(payment_id.encode(), response.data)
        self.assertIn(b"My Wi-Fi session", response.data)

    def test_customer_page_shows_active_coin_reader_state(self):
        self.app.config["COIN_READER_ENABLED"] = True
        response = self.client.get("/", query_string={"fas": self.fas_query()})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"add coins while the timer is open", response.data)
        self.assertIn(b'id="insert-coin"', response.data)
        self.assertIn(b'id="connect-now"', response.data)
        self.assertIn(b"Insert coin now", response.data)
        self.assertIn(b'class="dialog-credit-item received-credit"', response.data)
        self.assertIn(b" Close</button>", response.data)

    def test_direct_gateway_visit_triggers_opennds_fas(self):
        self.app.config["COIN_READER_ENABLED"] = True
        response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "http://neverssl.com/")

    def test_client_speed_uses_opennds_counter_deltas(self):
        payment_id = self.start_payment()
        self.credit_payment(payment_id)
        self.ndsctl_run.return_value.stdout = (
            '{"download_this_session":"100","upload_this_session":"20"}'
        )
        with patch("app.time.monotonic", return_value=1.0):
            first = self.client.get(f"/api/payment/{payment_id}?metrics=1").get_json()
        self.assertEqual(first["download_mbps"], 0.0)

        self.ndsctl_run.return_value.stdout = (
            '{"download_this_session":"200","upload_this_session":"40"}'
        )
        with patch("app.time.monotonic", return_value=3.0):
            second = self.client.get(f"/api/payment/{payment_id}?metrics=1").get_json()
        self.assertEqual(second["download_mbps"], 0.41)
        self.assertEqual(second["upload_mbps"], 0.082)

    def test_rejects_invalid_fas_payload(self):
        response = self.client.get("/", query_string={"fas": "not-base64"})
        self.assertEqual(response.status_code, 400)

    def test_rejects_out_of_range_admin_settings(self):
        admin = self.client.get("/admin")
        csrf = re.search(rb'name="csrf" value="([^"]+)"', admin.data).group(1).decode()
        response = self.client.post(
            "/admin/settings",
            data={
                "csrf": csrf,
                "minutes_per_1": "0",
                "minutes_per_5": "120",
                "minutes_per_10": "300",
                "payment_window_seconds": "180",
            },
        )
        self.assertEqual(response.status_code, 400)

    def test_admin_can_save_rates_for_client_display(self):
        admin = self.client.get("/admin")
        csrf = re.search(rb'name="csrf" value="([^"]+)"', admin.data).group(1).decode()
        response = self.client.post(
            "/admin/settings",
            data={
                "csrf": csrf,
                "minutes_per_1": "15",
                "minutes_per_5": "150",
                "minutes_per_10": "360",
                "payment_window_seconds": "180",
                "upload_rate_kbps": "768",
                "download_rate_kbps": "2048",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            self.ndsctl_run.call_args[0][0],
            ["/usr/local/bin/pisowifi-set-bandwidth", "768", "2048"],
        )
        client_page = self.client.get("/", query_string={"fas": self.fas_query()})
        self.assertIn(b"15 minutes", client_page.data)
        self.assertIn(b"2 hr 30 min", client_page.data)
        self.assertIn(b"6 hours", client_page.data)

    def test_admin_credit_totals_and_event_log(self):
        payment_id = self.start_payment()
        for denomination in ("1", "5", "10"):
            self.credit_payment(payment_id, denomination)

        connected = self.client.post(
            f"/api/payment/{payment_id}/connect",
            headers={"X-CSRF-Token": self.payment_csrf},
        )
        self.assertEqual(connected.status_code, 200)
        self.assertEqual(self.client.get(f"/client/{payment_id}").status_code, 200)

        admin = self.client.get("/admin")
        self.assertIn(b"PHP 16", admin.data)
        self.assertIn(b"Credits received", admin.data)
        self.assertIn(b"Machine event log", admin.data)
        self.assertIn(b"Credit received: PHP 1", admin.data)
        self.assertIn(b"Client connected to paid Wi-Fi session", admin.data)
        self.assertIn(b"Admin signed in", admin.data)

    def test_admin_event_log_can_page_through_all_saved_entries(self):
        database = self.app.config["DATABASE"]
        db = sqlite3.connect(database)
        try:
            db.executemany(
                """INSERT INTO machine_events
                   (occurred_at, event_type, message) VALUES (?, ?, ?)""",
                [(int(time.time()), "test_event", "Log sample {}".format(i)) for i in range(101)],
            )
            db.commit()
        finally:
            db.close()

        newest = self.client.get("/admin")
        self.assertIn(b"of 102", newest.data)
        self.assertIn(b"Log sample 100", newest.data)
        self.assertNotIn(b"Log sample 0", newest.data)
        self.assertIn(b"Older events", newest.data)

        older = self.client.get("/admin?events_page=2")
        self.assertIn(b"Log sample 0", older.data)
        self.assertNotIn(b"Log sample 100", older.data)

    def test_bandwidth_apply_failure_does_not_save_settings(self):
        admin = self.client.get("/admin")
        csrf = re.search(rb'name="csrf" value="([^"]+)"', admin.data).group(1).decode()
        self.ndsctl_run.return_value.returncode = 1
        self.ndsctl_run.return_value.stderr = "OpenNDS restart failed"
        response = self.client.post(
            "/admin/settings",
            data={
                "csrf": csrf,
                "minutes_per_1": "12",
                "minutes_per_5": "120",
                "minutes_per_10": "300",
                "payment_window_seconds": "180",
                "upload_rate_kbps": "768",
                "download_rate_kbps": "2048",
            },
        )
        self.assertEqual(response.status_code, 503)
        self.assertIn(b"512", self.client.get("/admin").data)

    def test_admin_allows_configured_ap_network(self):
        self.app.config["ADMIN_CIDRS"] = "127.0.0.1/32,10.0.0.0/24"
        response = self.client.get(
            "/admin",
            environ_base={"REMOTE_ADDR": "10.0.0.25"},
        )
        self.assertEqual(response.status_code, 200)

    def test_default_admin_must_change_password_before_using_settings(self):
        app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret",
                "ADMIN_USERNAME": "611qz",
                "ADMIN_PASSWORD": "611qz",
                "ADMIN_CIDRS": "127.0.0.1/32",
                "DATABASE": str(Path(self.temp_dir.name) / "default-admin.sqlite3"),
                "START_WORKER": False,
            }
        )
        client = app.test_client()
        self.login_admin(client, "611qz", "611qz")

        page = client.get("/admin")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Change default password", page.data)
        self.assertNotIn(b"Coin rates", page.data)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()

        blocked_settings = client.post(
            "/admin/settings",
            data={"csrf": csrf},
        )
        self.assertEqual(blocked_settings.status_code, 403)

        changed = client.post(
            "/admin/change-password",
            data={
                "csrf": csrf,
                "new_password": "new-password-12345",
                "confirm_password": "new-password-12345",
            },
        )
        self.assertEqual(changed.status_code, 302)
        self.assertEqual(client.get("/admin").status_code, 302)

        login_page = client.get("/admin/login")
        csrf = re.search(
            rb'name="csrf" value="([^"]+)"', login_page.data
        ).group(1).decode()
        login = client.post(
            "/admin/login",
            data={
                "csrf": csrf,
                "username": "611qz",
                "password": "new-password-12345",
            },
        )
        self.assertEqual(login.status_code, 302)
        page = client.get("/admin")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Coin rates", page.data)
        self.assertNotIn(b"Change default password", page.data)


if __name__ == "__main__":
    unittest.main()
