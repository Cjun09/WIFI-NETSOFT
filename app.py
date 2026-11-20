import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import sqlite3
import subprocess
import threading
import time
from contextlib import contextmanager
from urllib.parse import quote, urlencode, urlsplit

from flask import Flask, abort, jsonify, make_response, redirect, render_template, request, session
from waitress import serve


LOG = logging.getLogger("pisowifi")
COIN_RATE_SETTINGS = {
    "1": "minutes_per_1",
    "5": "minutes_per_5",
    "10": "minutes_per_10",
}
DEFAULTS = {
    "minutes_per_1": "12",
    "minutes_per_5": "120",
    "minutes_per_10": "300",
    "payment_window_seconds": "180",
}


class OpenNDSControlError(RuntimeError):
    pass


def _format_minutes(value):
    minutes = int(value)
    hours, remaining_minutes = divmod(minutes, 60)
    if hours and remaining_minutes:
        return "{} hr {} min".format(hours, remaining_minutes)
    if hours == 1:
        return "1 hour"
    if hours:
        return "{} hours".format(hours)
    if minutes == 1:
        return "1 minute"
    return "{} minutes".format(minutes)


def decode_fas_payload(encoded):
    if not encoded or len(encoded) > 8192:
        raise ValueError("Missing or oversized OpenNDS FAS payload")
    normalized = encoded.replace(" ", "+")
    normalized += "=" * (-len(normalized) % 4)
    try:
        raw = base64.b64decode(normalized, validate=True)
        decoded = raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("Invalid OpenNDS FAS payload") from exc

    fields = {}
    for pair in decoded.split(", "):
        key, separator, value = pair.partition("=")
        if separator and key:
            fields[key] = value
    return fields


def _valid_gateway(value):
    candidate = urlsplit("//" + value)
    if candidate.username or candidate.password or not candidate.hostname or candidate.path or candidate.query or candidate.fragment:
        raise ValueError("Invalid gateway address")
    try:
        address = ipaddress.ip_address(candidate.hostname)
    except ValueError as exc:
        raise ValueError("Gateway address must be an IP address") from exc
    try:
        port = candidate.port
    except ValueError as exc:
        raise ValueError("Invalid gateway port") from exc
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Invalid gateway port")
    host = "[{}]".format(address) if address.version == 6 else str(address)
    return "{}:{}".format(host, port) if port is not None else host


def _validate_fas_fields(fields):
    hid = fields.get("hid", "")
    client_mac = fields.get("clientmac", "").lower()
    gateway = fields.get("gatewayaddress", "")
    authdir = fields.get("authdir", "opennds_auth").strip("/")
    origin = fields.get("originurl", "")

    if not re.fullmatch(r"[A-Fa-f0-9]{16,256}", hid):
        raise ValueError("FAS payload is missing a valid client hid")
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", client_mac):
        raise ValueError("FAS payload is missing a valid client MAC address")
    gateway = _valid_gateway(gateway)
    if (
        not re.fullmatch(r"[A-Za-z0-9_/-]{1,128}", authdir)
        or any(part in ("", ".", "..") for part in authdir.split("/"))
    ):
        raise ValueError("Invalid OpenNDS auth path")
    if origin:
        parts = urlsplit(origin)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            origin = ""
    return {
        "hid": hid,
        "client_mac": client_mac,
        "client_ip": fields.get("clientip", ""),
        "gateway": gateway,
        "authdir": authdir,
        "origin": origin,
    }


def _gateway_url(gateway):
    return "http://" + gateway


def _admin_allowed(remote_addr, cidrs):
    try:
        address = ipaddress.ip_address(remote_addr)
        return any(address in ipaddress.ip_network(cidr.strip(), strict=False) for cidr in cidrs.split(",") if cidr.strip())
    except ValueError:
        return False


def create_app(config=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("PISOWIFI_SECRET_KEY", ""),
        DATABASE=os.environ.get("PISOWIFI_DATABASE", "/var/lib/pisowifi/pisowifi.sqlite3"),
        FAS_KEY=os.environ.get("PISOWIFI_FAS_KEY", ""),
        ADMIN_PASSWORD=os.environ.get("PISOWIFI_ADMIN_PASSWORD", ""),
        ADMIN_CIDRS=os.environ.get(
            "PISOWIFI_ADMIN_CIDRS",
            "127.0.0.1/32,::1/128,192.168.0.0/24,10.0.0.0/24",
        ),
        ALLOW_TEST_COINS=os.environ.get("PISOWIFI_ALLOW_TEST_COINS", "0") == "1",
        COIN_READER_ENABLED=os.environ.get("PISOWIFI_COIN_READER_ENABLED", "0") == "1",
        NDSCTL=os.environ.get("PISOWIFI_NDSCTL", "/usr/local/bin/pisowifi-deauth"),
        PORT=int(os.environ.get("PISOWIFI_PORT", "2080")),
        START_WORKER=False,
    )
    if config:
        app.config.update(config)

    database = app.config["DATABASE"]
    os.makedirs(os.path.dirname(os.path.abspath(database)), exist_ok=True)

    @contextmanager
    def connect():
        db = sqlite3.connect(database, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def initialize():
        with connect() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS payments (
                    id TEXT PRIMARY KEY,
                    client_mac TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    hid TEXT NOT NULL,
                    gateway TEXT NOT NULL,
                    authdir TEXT NOT NULL,
                    origin TEXT NOT NULL,
                    status TEXT NOT NULL,
                    credit_seconds INTEGER NOT NULL DEFAULT 0,
                    expires_at INTEGER NOT NULL DEFAULT 0,
                    remaining_seconds INTEGER NOT NULL DEFAULT 0,
                    lease_until INTEGER NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS payments_active
                    ON payments(status, lease_until, created_at);
                """
            )
            payment_columns = {row["name"] for row in db.execute("PRAGMA table_info(payments)")}
            if "remaining_seconds" not in payment_columns:
                db.execute(
                    "ALTER TABLE payments ADD COLUMN remaining_seconds INTEGER NOT NULL DEFAULT 0"
                )
            for key, value in DEFAULTS.items():
                db.execute("INSERT OR IGNORE INTO settings(key, value) VALUES(?, ?)", (key, value))

    initialize()

    def setting(key):
        with connect() as db:
            row = db.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"]

    def coin_rates():
        return {
            denomination: _format_minutes(setting(key))
            for denomination, key in COIN_RATE_SETTINGS.items()
        }

    def run_ndsctl(action, client_mac):
        if action not in ("auth", "deauth", "json") or not re.fullmatch(
            r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", client_mac.lower()
        ):
            raise ValueError("Invalid OpenNDS client command")
        try:
            completed = subprocess.run(
                [app.config["NDSCTL"], action, client_mac],
                check=False,
                capture_output=True,
                text=True,
                timeout=5,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            LOG.error("OpenNDS %s command failed for %s: %s", action, client_mac, exc)
            raise OpenNDSControlError("OpenNDS control command failed") from exc
        if completed.returncode != 0:
            LOG.error(
                "OpenNDS %s command failed for %s (exit %s): %s",
                action,
                client_mac,
                completed.returncode,
                completed.stderr.strip(),
            )
            raise OpenNDSControlError("OpenNDS control command failed")
        return completed.stdout.strip()

    traffic_samples = {}
    traffic_samples_lock = threading.Lock()

    def client_speed(client_mac):
        try:
            client = json.loads(run_ndsctl("json", client_mac))
            if not isinstance(client, dict):
                raise ValueError("OpenNDS returned an invalid client record")
            downloaded = int(client.get("download_this_session", "0"))
            uploaded = int(client.get("upload_this_session", "0"))
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            LOG.error("Could not read OpenNDS traffic counters for %s: %s", client_mac, exc)
            raise OpenNDSControlError("OpenNDS returned invalid traffic data") from exc

        sampled_at = time.monotonic()
        with traffic_samples_lock:
            previous = traffic_samples.get(client_mac)
            traffic_samples[client_mac] = (downloaded, uploaded, sampled_at)
        if not client or previous is None:
            return {"download_mbps": 0.0, "upload_mbps": 0.0}

        previous_downloaded, previous_uploaded, previous_at = previous
        elapsed = sampled_at - previous_at
        download_mbps = 0.0
        upload_mbps = 0.0
        if elapsed > 0 and downloaded >= previous_downloaded and uploaded >= previous_uploaded:
            download_mbps = (downloaded - previous_downloaded) * 8192 / elapsed / 1_000_000
            upload_mbps = (uploaded - previous_uploaded) * 8192 / elapsed / 1_000_000
        return {
            "download_mbps": round(download_mbps, 3),
            "upload_mbps": round(upload_mbps, 3),
        }

    def dashboard_url(payment):
        return "{}:{}/client/{}".format(
            _gateway_url(payment["gateway"]),
            app.config["PORT"],
            quote(payment["id"], safe=""),
        )

    def render_client_dashboard(payment):
        return render_template(
            "dashboard.html",
            csrf=csrf_token(),
            payment_id=payment["id"],
            status=payment["status"],
            remaining_seconds=(
                max(0, payment["expires_at"] - int(time.time()))
                if payment["status"] == "credited"
                else payment["remaining_seconds"]
            ),
            coin_rates=coin_rates(),
            origin=payment["origin"] or _gateway_url(payment["gateway"]) + "/",
        )

    def create_payment(fields):
        now = int(time.time())
        payment_id = secrets.token_urlsafe(24)
        lease_until = now + int(setting("payment_window_seconds"))
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            active = db.execute(
                """SELECT id, client_mac FROM payments
                   WHERE (status='waiting' AND lease_until > ?)
                      OR status='credited'
                      OR (status='paused' AND remaining_seconds > 0)
                   ORDER BY created_at DESC LIMIT 1""",
                (now,),
            ).fetchone()
            if active:
                if active["client_mac"] == fields["client_mac"]:
                    return active["id"], False
                return None, False
            db.execute(
                """INSERT INTO payments
                   (id, client_mac, client_ip, hid, gateway, authdir, origin, status, lease_until, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, 'waiting', ?, ?)""",
                (
                    payment_id,
                    fields["client_mac"],
                    fields["client_ip"],
                    fields["hid"],
                    fields["gateway"],
                    fields["authdir"],
                    fields["origin"],
                    lease_until,
                    now,
                ),
            )
        return payment_id, True

    def record_coin_pulse(denomination):
        now = int(time.time())
        rate_setting = COIN_RATE_SETTINGS.get(str(denomination))
        if rate_setting is None:
            raise ValueError("Unsupported coin denomination")
        credit_seconds = int(setting(rate_setting)) * 60
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            payment = db.execute(
                """SELECT * FROM payments
                   WHERE (status='waiting' AND lease_until > ?)
                      OR (status='credited' AND expires_at > ?)
                      OR (status='paused' AND remaining_seconds > 0)
                   ORDER BY created_at DESC LIMIT 1""",
                (now, now),
            ).fetchone()
            if not payment:
                return False
            if payment["status"] == "paused":
                db.execute(
                    """UPDATE payments SET credit_seconds=credit_seconds + ?,
                       remaining_seconds=remaining_seconds + ? WHERE id=?""",
                    (credit_seconds, credit_seconds, payment["id"]),
                )
                return True
            expires_at = max(now, payment["expires_at"]) + credit_seconds
            db.execute(
                """UPDATE payments SET status='credited', credit_seconds=credit_seconds + ?,
                   expires_at=? WHERE id=?""",
                (credit_seconds, expires_at, payment["id"]),
            )
        return True

    def auth_url(payment):
        token = hashlib.sha256((payment["hid"] + app.config["FAS_KEY"]).encode("utf-8")).hexdigest()
        auth_path = "/" + payment["authdir"] + "/"
        query = urlencode({"tok": token, "redir": dashboard_url(payment)})
        return _gateway_url(payment["gateway"]) + auth_path + "?" + query

    @app.get("/")
    def portal():
        encoded = request.args.get("fas")
        if not encoded:
            with connect() as db:
                payment = db.execute(
                    """SELECT * FROM payments
                       WHERE client_ip=? AND (
                           (status='credited' AND expires_at > ?)
                           OR (status='paused' AND remaining_seconds > 0)
                       )
                       ORDER BY created_at DESC LIMIT 1""",
                    (request.remote_addr or "", int(time.time())),
                ).fetchone()
            if payment:
                return render_client_dashboard(payment)
            return render_template(
                "client.html",
                payment_id=None,
                coin_rates=coin_rates(),
                no_session=True,
                coin_reader_enabled=app.config["COIN_READER_ENABLED"],
            )
        try:
            fields = _validate_fas_fields(decode_fas_payload(encoded))
        except ValueError as exc:
            LOG.warning("Rejected invalid FAS request: %s", exc)
            return "Invalid captive portal request.", 400

        payment_id, _ = create_payment(fields)
        if payment_id is None:
            return render_template(
                "client.html",
                payment_id="busy",
                coin_rates=coin_rates(),
                coin_reader_enabled=app.config["COIN_READER_ENABLED"],
            )
        return render_template(
            "client.html",
            payment_id=payment_id,
            coin_rates=coin_rates(),
            coin_reader_enabled=app.config["COIN_READER_ENABLED"],
        )

    @app.get("/api/payment/<payment_id>")
    def payment_status(payment_id):
        if payment_id == "busy":
            return jsonify(status="busy", credit_seconds=0, remaining_seconds=0)
        with connect() as db:
            payment = db.execute("SELECT * FROM payments WHERE id = ?", (payment_id,)).fetchone()
        if not payment:
            return jsonify(error="Payment session not found"), 404
        now = int(time.time())
        if payment["status"] == "waiting" and payment["lease_until"] <= now:
            return jsonify(
                status="expired",
                credit_seconds=payment["credit_seconds"],
                remaining_seconds=0,
            )
        if payment["status"] == "credited" and payment["expires_at"] <= now:
            return jsonify(
                status="expired",
                credit_seconds=payment["credit_seconds"],
                remaining_seconds=0,
            )
        remaining_seconds = (
            max(0, payment["expires_at"] - now)
            if payment["status"] == "credited"
            else payment["remaining_seconds"]
        )
        result = {
            "status": payment["status"],
            "credit_seconds": payment["credit_seconds"],
            "remaining_seconds": remaining_seconds,
            "download_mbps": 0.0,
            "upload_mbps": 0.0,
        }
        if payment["status"] == "credited":
            result["auth_url"] = auth_url(payment)
            if request.args.get("metrics") == "1":
                try:
                    result.update(client_speed(payment["client_mac"]))
                except OpenNDSControlError:
                    return jsonify(error="Unable to read client traffic counters"), 503
        return jsonify(result)

    def admin_authorized():
        if not _admin_allowed(request.remote_addr or "", app.config["ADMIN_CIDRS"]):
            abort(403)
        password = app.config["ADMIN_PASSWORD"]
        credentials = request.authorization
        if not password or not credentials or credentials.username != "admin" or not hmac.compare_digest(credentials.password or "", password):
            response = make_response("Admin authentication required", 401)
            response.headers["WWW-Authenticate"] = 'Basic realm="Piso WiFi Admin"'
            abort(response)

    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    def check_csrf():
        submitted = request.form.get("csrf", "") or request.headers.get("X-CSRF-Token", "")
        expected = session.get("csrf", "")
        if not expected or not hmac.compare_digest(submitted, expected):
            abort(400, "Invalid CSRF token")

    def load_payment(payment_id):
        with connect() as db:
            payment = db.execute("SELECT * FROM payments WHERE id = ?", (payment_id,)).fetchone()
        if not payment:
            abort(404, "Payment session not found")
        return payment

    @app.get("/client/<payment_id>")
    def client_dashboard(payment_id):
        payment = load_payment(payment_id)
        if payment["status"] == "waiting":
            abort(409, "Payment has not been credited")
        return render_client_dashboard(payment)

    @app.post("/api/payment/<payment_id>/pause")
    def pause_payment(payment_id):
        check_csrf()
        now = int(time.time())
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            payment = db.execute("SELECT * FROM payments WHERE id=?", (payment_id,)).fetchone()
            if not payment:
                abort(404, "Payment session not found")
            if payment["status"] == "paused":
                return jsonify(status="paused", remaining_seconds=payment["remaining_seconds"])
            if payment["status"] != "credited" or payment["expires_at"] <= now:
                abort(409, "Only an active credited session can be paused")
            remaining_seconds = payment["expires_at"] - now
            try:
                run_ndsctl("deauth", payment["client_mac"])
            except OpenNDSControlError:
                abort(503, "Could not disconnect the client")
            db.execute(
                """UPDATE payments SET status='paused', expires_at=0,
                   remaining_seconds=? WHERE id=?""",
                (remaining_seconds, payment_id),
            )
        with traffic_samples_lock:
            traffic_samples.pop(payment["client_mac"], None)
        return jsonify(status="paused", remaining_seconds=remaining_seconds)

    @app.post("/api/payment/<payment_id>/resume")
    def resume_payment(payment_id):
        check_csrf()
        now = int(time.time())
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            payment = db.execute("SELECT * FROM payments WHERE id=?", (payment_id,)).fetchone()
            if not payment:
                abort(404, "Payment session not found")
            if payment["status"] == "credited":
                return jsonify(
                    status="credited",
                    remaining_seconds=max(0, payment["expires_at"] - now),
                )
            if payment["status"] != "paused" or payment["remaining_seconds"] <= 0:
                abort(409, "There is no paused time to resume")
            remaining_seconds = payment["remaining_seconds"]
            try:
                run_ndsctl("auth", payment["client_mac"])
            except OpenNDSControlError:
                abort(503, "Could not reconnect the client")
            expires_at = now + remaining_seconds
            db.execute(
                """UPDATE payments SET status='credited', expires_at=?,
                   remaining_seconds=0 WHERE id=?""",
                (expires_at, payment_id),
            )
        return jsonify(status="credited", remaining_seconds=remaining_seconds)

    @app.post("/api/payment/<payment_id>/end")
    def end_payment(payment_id):
        check_csrf()
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            payment = db.execute("SELECT * FROM payments WHERE id=?", (payment_id,)).fetchone()
            if not payment:
                abort(404, "Payment session not found")
            if payment["status"] == "ended":
                return jsonify(status="ended", remaining_seconds=0)
            if payment["status"] == "credited":
                try:
                    run_ndsctl("deauth", payment["client_mac"])
                except OpenNDSControlError:
                    abort(503, "Could not disconnect the client")
            elif payment["status"] not in ("waiting", "paused"):
                abort(409, "This payment session cannot be ended")
            db.execute(
                """UPDATE payments SET status='ended', expires_at=0,
                   remaining_seconds=0 WHERE id=?""",
                (payment_id,),
            )
        with traffic_samples_lock:
            traffic_samples.pop(payment["client_mac"], None)
        return jsonify(status="ended", remaining_seconds=0)

    @app.get("/admin")
    def admin_page():
        admin_authorized()
        return render_template(
            "admin.html",
            csrf=csrf_token(),
            minutes_per_1=setting("minutes_per_1"),
            minutes_per_5=setting("minutes_per_5"),
            minutes_per_10=setting("minutes_per_10"),
            payment_window_seconds=setting("payment_window_seconds"),
            test_coins=app.config["ALLOW_TEST_COINS"],
            message=request.args.get("message", ""),
        )

    @app.post("/admin/settings")
    def update_settings():
        admin_authorized()
        check_csrf()
        try:
            rates = {
                key: int(request.form.get(key, ""))
                for key in COIN_RATE_SETTINGS.values()
            }
            window = int(request.form.get("payment_window_seconds", ""))
        except ValueError:
            abort(400, "Settings must be whole numbers")
        if any(not 1 <= minutes <= 1440 for minutes in rates.values()) or not 30 <= window <= 900:
            abort(400, "Settings are outside the allowed range")
        with connect() as db:
            db.executemany(
                "INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                [(key, str(value)) for key, value in rates.items()]
                + [("payment_window_seconds", str(window))],
            )
        return redirect("/admin?message=Settings%20saved")

    @app.post("/admin/test-coin")
    def test_coin():
        admin_authorized()
        check_csrf()
        if not app.config["ALLOW_TEST_COINS"]:
            abort(404)
        denomination = request.form.get("denomination", "")
        if denomination not in COIN_RATE_SETTINGS:
            abort(400, "Select a supported coin denomination")
        if not record_coin_pulse(denomination):
            return redirect("/admin?message=No%20waiting%20payment%20session")
        return redirect("/admin?message=Test%20coin%20credited")

    @app.post("/internal/coin-pulse")
    def internal_coin_pulse():
        token = os.environ.get("PISOWIFI_COIN_EVENT_TOKEN", "")
        if request.remote_addr not in ("127.0.0.1", "::1") or not token:
            abort(403)
        authorization = request.headers.get("Authorization", "")
        supplied = authorization[7:].strip() if authorization.startswith("Bearer ") else ""
        if not hmac.compare_digest(supplied, token):
            abort(403)
        payload = request.get_json()
        if not isinstance(payload, dict):
            abort(400, "A JSON denomination is required")
        denomination = str(payload.get("denomination", ""))
        if denomination not in COIN_RATE_SETTINGS:
            abort(400, "Unsupported coin denomination")
        if not record_coin_pulse(denomination):
            return jsonify(error="No active payment session"), 409
        return jsonify(ok=True)

    def expire_sessions():
        now = int(time.time())
        with connect() as db:
            due = db.execute(
                "SELECT id, client_mac, lease_until FROM payments WHERE status='credited' AND expires_at <= ?",
                (now,),
            ).fetchall()
        for payment in due:
            try:
                run_ndsctl("deauth", payment["client_mac"])
            except OpenNDSControlError:
                continue
            with connect() as db:
                db.execute("UPDATE payments SET status='expired' WHERE id=?", (payment["id"],))

    def worker():
        while True:
            try:
                expire_sessions()
            except sqlite3.Error:
                LOG.exception("Session expiry worker failed")
            time.sleep(30)

    if app.config["START_WORKER"]:
        threading.Thread(target=worker, name="session-expiry", daemon=True).start()

    return app


def main():
    logging.basicConfig(
        level=os.environ.get("PISOWIFI_LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    required = ("PISOWIFI_SECRET_KEY", "PISOWIFI_FAS_KEY", "PISOWIFI_ADMIN_PASSWORD")
    missing = [key for key in required if not os.environ.get(key)]
    if missing:
        raise SystemExit("Missing required environment variables: " + ", ".join(missing))
    app = create_app({"START_WORKER": True})
    serve(app, host="0.0.0.0", port=int(os.environ.get("PISOWIFI_PORT", "2080")))


if __name__ == "__main__":
    main()
