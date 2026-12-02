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

    def tearDown(self):
        self.ndsctl_patch.stop()
        self.temp_dir.cleanup()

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

    def credit_payment(self, payment_id, denomination="1"):
        admin = self.client.get(
            "/admin",
            headers={"Authorization": "Basic YWRtaW46dGVzdC1hZG1pbi1wYXNzd29yZA=="},
        )
        csrf = re.search(rb'name="csrf" value="([^"]+)"', admin.data).group(1).decode()
        response = self.client.post(
            "/admin/test-coin",
            data={"csrf": csrf, "denomination": denomination},
            headers={"Authorization": "Basic YWRtaW46dGVzdC1hZG1pbi1wYXNzd29yZA=="},
        )
        self.assertEqual(response.status_code, 302)
        return self.client.get(f"/api/payment/{payment_id}").get_json()

    def test_decodes_opennds_fas_payload(self):
        fields = decode_fas_payload(self.fas_query())
        self.assertEqual(fields["clientmac"], "02:00:00:00:00:20")
        self.assertEqual(fields["gatewayaddress"], "10.42.0.1")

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
        admin = self.client.get("/admin", headers={"Authorization": "Basic YWRtaW46dGVzdC1hZG1pbi1wYXNzd29yZA=="})
        self.assertEqual(admin.status_code, 200)
        self.assertIn(b"Admin settings", admin.data)
        self.assertIn(b'src="/static/611qz-default-banner.jpg"', admin.data)
        self.assertIn(b"Portal banner", admin.data)
        self.assertIn(b"Upload banner", admin.data)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', admin.data).group(1).decode()
        response = self.client.post(
            "/admin/test-coin",
            data={"csrf": csrf, "denomination": "1"},
            headers={"Authorization": "Basic YWRtaW46dGVzdC1hZG1pbi1wYXNzd29yZA=="},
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
        admin = self.client.get(
            "/admin",
            headers={"Authorization": "Basic YWRtaW46dGVzdC1hZG1pbi1wYXNzd29yZA=="},
        )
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
        admin = self.client.get("/admin", headers={"Authorization": "Basic YWRtaW46dGVzdC1hZG1pbi1wYXNzd29yZA=="})
        csrf = re.search(rb'name="csrf" value="([^"]+)"', admin.data).group(1).decode()
        response = self.client.post(
            "/admin/test-coin",
            data={"csrf": csrf, "denomination": "5"},
            headers={"Authorization": "Basic YWRtaW46dGVzdC1hZG1pbi1wYXNzd29yZA=="},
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
        admin_headers = {
            "Authorization": "Basic YWRtaW46dGVzdC1hZG1pbi1wYXNzd29yZA=="
        }
        admin = self.client.get("/admin", headers=admin_headers)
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
            headers=admin_headers,
            content_type="multipart/form-data",
        )
        self.assertEqual(uploaded.status_code, 302)

        custom_banner = self.client.get("/banner/custom-banner.png")
        self.assertEqual(custom_banner.status_code, 200)
        self.assertEqual(custom_banner.data, image_data)
        custom_banner.close()
        admin = self.client.get("/admin", headers=admin_headers)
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
            headers=admin_headers,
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
        admin_headers = {
            "Authorization": "Basic YWRtaW46dGVzdC1hZG1pbi1wYXNzd29yZA=="
        }
        admin = self.client.get("/admin", headers=admin_headers)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', admin.data).group(1).decode()
        response = self.client.post(
            "/admin/banner",
            data={
                "csrf": csrf,
                "banner": (BytesIO(b"not a PNG"), "banner.png"),
            },
            headers=admin_headers,
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)
        admin = self.client.get("/admin", headers=admin_headers)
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

    def test_customer_page_warns_when_no_payment_session_is_active(self):
        self.app.config["COIN_READER_ENABLED"] = True
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"No payment session is active.", response.data)
        self.assertNotIn(b"Coin reader active. Insert a coin", response.data)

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
        admin = self.client.get("/admin", headers={"Authorization": "Basic YWRtaW46dGVzdC1hZG1pbi1wYXNzd29yZA=="})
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
            headers={"Authorization": "Basic YWRtaW46dGVzdC1hZG1pbi1wYXNzd29yZA=="},
        )
        self.assertEqual(response.status_code, 400)

    def test_admin_can_save_rates_for_client_display(self):
        admin = self.client.get("/admin", headers={"Authorization": "Basic YWRtaW46dGVzdC1hZG1pbi1wYXNzd29yZA=="})
        csrf = re.search(rb'name="csrf" value="([^"]+)"', admin.data).group(1).decode()
        response = self.client.post(
            "/admin/settings",
            data={
                "csrf": csrf,
                "minutes_per_1": "15",
                "minutes_per_5": "150",
                "minutes_per_10": "360",
                "payment_window_seconds": "180",
            },
            headers={"Authorization": "Basic YWRtaW46dGVzdC1hZG1pbi1wYXNzd29yZA=="},
        )
        self.assertEqual(response.status_code, 302)
        client_page = self.client.get("/", query_string={"fas": self.fas_query()})
        self.assertIn(b"15 minutes", client_page.data)
        self.assertIn(b"2 hr 30 min", client_page.data)
        self.assertIn(b"6 hours", client_page.data)

    def test_admin_allows_configured_ap_network(self):
        self.app.config["ADMIN_CIDRS"] = "127.0.0.1/32,10.0.0.0/24"
        response = self.client.get(
            "/admin",
            headers={"Authorization": "Basic YWRtaW46dGVzdC1hZG1pbi1wYXNzd29yZA=="},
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
        default_auth = "Basic " + base64.b64encode(b"611qz:611qz").decode()
        headers = {"Authorization": default_auth}

        page = client.get("/admin", headers=headers)
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Change default password", page.data)
        self.assertNotIn(b"Coin rates", page.data)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()

        blocked_settings = client.post(
            "/admin/settings",
            data={"csrf": csrf},
            headers=headers,
        )
        self.assertEqual(blocked_settings.status_code, 403)

        changed = client.post(
            "/admin/change-password",
            data={
                "csrf": csrf,
                "new_password": "new-password-12345",
                "confirm_password": "new-password-12345",
            },
            headers=headers,
        )
        self.assertEqual(changed.status_code, 302)
        self.assertEqual(client.get("/admin", headers=headers).status_code, 401)

        new_auth = "Basic " + base64.b64encode(
            b"611qz:new-password-12345"
        ).decode()
        page = client.get("/admin", headers={"Authorization": new_auth})
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Coin rates", page.data)
        self.assertNotIn(b"Change default password", page.data)


if __name__ == "__main__":
    unittest.main()
