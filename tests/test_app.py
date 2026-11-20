import base64
import hashlib
import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from app import create_app, decode_fas_payload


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
    def fas_query():
        payload = (
            "clientip=10.42.0.20, clientmac=02:00:00:00:00:20, "
            "hid=0123456789abcdef0123456789abcdef, gatewayaddress=10.42.0.1, "
            "authdir=opennds_auth, originurl=http://example.org/"
        )
        return base64.b64encode(payload.encode()).decode()

    def start_payment(self):
        response = self.client.get("/", query_string={"fas": self.fas_query()})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Get connected", response.data)
        self.assertIn(b"12 minutes", response.data)
        self.assertIn(b"2 hours", response.data)
        self.assertIn(b"5 hours", response.data)
        self.assertIn(b'href="/admin"', response.data)
        self.assertIn(b'type="button">Insert coin</button>', response.data)
        self.assertIn(b"does not record payment", response.data)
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

    def test_coin_credit_produces_opennds_auth_url(self):
        payment_id = self.start_payment()
        admin = self.client.get("/admin", headers={"Authorization": "Basic YWRtaW46dGVzdC1hZG1pbi1wYXNzd29yZA=="})
        self.assertEqual(admin.status_code, 200)
        self.assertIn(b"Admin settings", admin.data)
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
        self.assertIn(f"tok={expected_token}", status["auth_url"])
        self.assertIn("opennds_auth", status["auth_url"])

    def test_internal_coin_event_credits_matching_payment(self):
        payment_id = self.start_payment()
        with patch.dict("app.os.environ", {"PISOWIFI_COIN_EVENT_TOKEN": "event-secret"}):
            response = self.client.post(
                "/internal/coin-pulse",
                json={"denomination": "5"},
                headers={"Authorization": "Bearer event-secret"},
            )
        self.assertEqual(response.status_code, 200)
        status = self.client.get(f"/api/payment/{payment_id}").get_json()
        self.assertEqual(status["credit_seconds"], 7200)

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
        self.assertIn(b'href="/admin"', dashboard.data)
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

    def test_customer_page_shows_active_coin_reader_state(self):
        self.app.config["COIN_READER_ENABLED"] = True
        response = self.client.get("/", query_string={"fas": self.fas_query()})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Coin reader active. Insert a coin in the physical slot.", response.data)
        self.assertNotIn(b'id="insert-coin"', response.data)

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


if __name__ == "__main__":
    unittest.main()
