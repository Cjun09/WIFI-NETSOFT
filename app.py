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
import tempfile
import threading
import time
from contextlib import closing, contextmanager
from datetime import datetime, timedelta
from urllib.parse import quote, urlencode, urlsplit

from flask import (
    Flask,
    abort,
    has_request_context,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from waitress import serve
from werkzeug.security import check_password_hash, generate_password_hash


LOG = logging.getLogger("pisowifi")
DEFAULT_ADMIN_USERNAME = "611qz"
DEFAULT_ADMIN_PASSWORD = "611qz"
COIN_RATE_SETTINGS = {
    "1": "minutes_per_1",
    "5": "minutes_per_5",
    "10": "minutes_per_10",
}
COIN_WINDOW_SECONDS = 30
COIN_REARM_SECONDS = 10
COIN_SLOT_COOLDOWN_SECONDS = 1
ADMIN_SESSION_TIMEOUT_SECONDS = 15 * 60
MAX_BANNER_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_CONNECTION_HISTORY = 300
BANNER_UPLOAD_FILENAMES = {
    "custom-banner.png",
    "custom-banner.jpg",
    "custom-banner.webp",
}
DEFAULTS = {
    "minutes_per_1": "12",
    "minutes_per_5": "120",
    "minutes_per_10": "300",
    "payment_window_seconds": "180",
    "upload_rate_kbps": "512",
    "download_rate_kbps": "1024",
    "banner_filename": "",
    "color_theme": "black",
}
MAX_ADMIN_EVENT_ROWS = 100
MIN_CLIENT_RATE_KBPS = 64
MAX_CLIENT_RATE_KBPS = 100000
MAX_VOUCHER_BATCH_SIZE = 50
MAX_VOUCHER_MINUTES = 90 * 24 * 60
MAX_VOUCHER_ATTEMPTS = 5
VOUCHER_ATTEMPT_WINDOW_SECONDS = 10 * 60
COLOR_THEMES = frozenset({"black", "white", "rgb"})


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


def _expire_sessions(database, run_ndsctl, now):
    with closing(sqlite3.connect(database, timeout=10)) as db, db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN IMMEDIATE")
        due = db.execute(
            "SELECT id, client_mac FROM payments WHERE status='credited' AND expires_at <= ?",
            (now,),
        ).fetchall()
        for payment in due:
            active = db.execute(
                """SELECT 1 FROM payments
                   WHERE client_mac = ? AND id != ? AND (
                       (status='waiting' AND lease_until > ?)
                       OR (status='credited' AND expires_at > ?)
                       OR (status='paused' AND remaining_seconds > 0)
                   ) LIMIT 1""",
                (payment["client_mac"], payment["id"], now, now),
            ).fetchone()
            if active:
                db.execute(
                    "UPDATE payments SET status='expired', coin_armed_until=0 WHERE id=?",
                    (payment["id"],),
                )
                db.execute(
                    """INSERT INTO machine_events
                       (occurred_at, event_type, message, client_mac)
                       VALUES (?, 'session_expired', 'Paid session expired', ?)""",
                    (now, payment["client_mac"]),
                )
                db.execute(
                    """INSERT INTO machine_events
                       (occurred_at, event_type, message, client_mac)
                       VALUES (?, 'session_expired', 'Paid session expired', ?)""",
                    (now, payment["client_mac"]),
                )
                continue
            try:
                run_ndsctl("deauth", payment["client_mac"])
            except OpenNDSControlError:
                continue
            db.execute(
                "UPDATE payments SET status='expired', coin_armed_until=0 WHERE id=?",
                (payment["id"],),
            )


def create_app(config=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("PISOWIFI_SECRET_KEY", ""),
        DATABASE=os.environ.get("PISOWIFI_DATABASE", "/var/lib/pisowifi/pisowifi.sqlite3"),
        FAS_KEY=os.environ.get("PISOWIFI_FAS_KEY", ""),
        ADMIN_USERNAME=os.environ.get("PISOWIFI_ADMIN_USERNAME", DEFAULT_ADMIN_USERNAME),
        ADMIN_PASSWORD=os.environ.get("PISOWIFI_ADMIN_PASSWORD", DEFAULT_ADMIN_PASSWORD),
        ADMIN_CIDRS=os.environ.get(
            "PISOWIFI_ADMIN_CIDRS",
            "127.0.0.1/32,::1/128,192.168.0.0/24,10.0.0.0/24",
        ),
        ALLOW_TEST_COINS=os.environ.get("PISOWIFI_ALLOW_TEST_COINS", "0") == "1",
        COIN_READER_ENABLED=os.environ.get("PISOWIFI_COIN_READER_ENABLED", "0") == "1",
        NDSCTL=os.environ.get("PISOWIFI_NDSCTL", "/usr/local/bin/pisowifi-deauth"),
        BANDWIDTH_HELPER=os.environ.get(
            "PISOWIFI_BANDWIDTH_HELPER", "/usr/local/bin/pisowifi-set-bandwidth"
        ),
        PORT=int(os.environ.get("PISOWIFI_PORT", "2080")),
        BANNER_UPLOAD_DIR=os.environ.get("PISOWIFI_BANNER_UPLOAD_DIR"),
        MAX_CONTENT_LENGTH=MAX_BANNER_UPLOAD_BYTES + 64 * 1024,
        START_WORKER=False,
    )
    if config:
        app.config.update(config)

    database = app.config["DATABASE"]
    os.makedirs(os.path.dirname(os.path.abspath(database)), exist_ok=True)
    if not app.config["BANNER_UPLOAD_DIR"]:
        app.config["BANNER_UPLOAD_DIR"] = os.path.join(
            os.path.dirname(os.path.abspath(database)), "banner"
        )
    os.makedirs(app.config["BANNER_UPLOAD_DIR"], exist_ok=True)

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
                    coin_count INTEGER NOT NULL DEFAULT 0,
                    expires_at INTEGER NOT NULL DEFAULT 0,
                    remaining_seconds INTEGER NOT NULL DEFAULT 0,
                    coin_armed_until INTEGER NOT NULL DEFAULT 0,
                    lease_until INTEGER NOT NULL,
                    created_at INTEGER NOT NULL,
                    connection_logged INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS connection_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    payment_id TEXT NOT NULL UNIQUE,
                    client_mac TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    connected_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS coin_credits (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    payment_id TEXT NOT NULL,
                    denomination INTEGER NOT NULL,
                    credited_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS machine_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    occurred_at INTEGER NOT NULL,
                    event_type TEXT NOT NULL,
                    message TEXT NOT NULL,
                    source_ip TEXT NOT NULL DEFAULT '',
                    client_mac TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS vouchers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    code_hash TEXT NOT NULL UNIQUE,
                    credit_seconds INTEGER NOT NULL,
                    created_at INTEGER NOT NULL,
                    redeemed_at INTEGER,
                    redeemed_payment_id TEXT NOT NULL DEFAULT '',
                    redeemed_client_mac TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS voucher_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_ip TEXT NOT NULL,
                    attempted_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS connection_history_recent
                    ON connection_history(id DESC);
                CREATE INDEX IF NOT EXISTS payments_active
                    ON payments(status, lease_until, created_at);
                CREATE INDEX IF NOT EXISTS coin_credits_recent
                    ON coin_credits(credited_at);
                CREATE INDEX IF NOT EXISTS machine_events_recent
                    ON machine_events(id DESC);
                CREATE INDEX IF NOT EXISTS voucher_attempts_recent
                    ON voucher_attempts(source_ip, attempted_at);
                """
            )
            payment_columns = {row["name"] for row in db.execute("PRAGMA table_info(payments)")}
            if "remaining_seconds" not in payment_columns:
                db.execute(
                    "ALTER TABLE payments ADD COLUMN remaining_seconds INTEGER NOT NULL DEFAULT 0"
                )
            if "coin_armed_until" not in payment_columns:
                db.execute(
                    "ALTER TABLE payments ADD COLUMN coin_armed_until INTEGER NOT NULL DEFAULT 0"
                )
            if "coin_count" not in payment_columns:
                db.execute(
                    "ALTER TABLE payments ADD COLUMN coin_count INTEGER NOT NULL DEFAULT 0"
                )
            if "connection_logged" not in payment_columns:
                db.execute(
                    "ALTER TABLE payments ADD COLUMN connection_logged INTEGER NOT NULL DEFAULT 0"
                )
            for key, value in DEFAULTS.items():
                db.execute("INSERT OR IGNORE INTO settings(key, value) VALUES(?, ?)", (key, value))
            admin_hash = db.execute(
                "SELECT value FROM settings WHERE key='admin_password_hash'"
            ).fetchone()
            if not admin_hash:
                username = app.config["ADMIN_USERNAME"] or DEFAULT_ADMIN_USERNAME
                password = app.config["ADMIN_PASSWORD"] or DEFAULT_ADMIN_PASSWORD
                db.executemany(
                    "INSERT OR REPLACE INTO settings(key, value) VALUES(?, ?)",
                    [
                        ("admin_username", username),
                        ("admin_password_hash", generate_password_hash(password)),
                        (
                            "admin_password_change_required",
                            "1" if password == DEFAULT_ADMIN_PASSWORD else "0",
                        ),
                    ],
                )
            else:
                db.executemany(
                    "INSERT OR IGNORE INTO settings(key, value) VALUES(?, ?)",
                    [
                        ("admin_username", app.config["ADMIN_USERNAME"] or DEFAULT_ADMIN_USERNAME),
                        ("admin_password_change_required", "0"),
                    ],
                )

    initialize()

    def setting(key):
        with connect() as db:
            row = db.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"]

    @app.context_processor
    def inject_color_theme():
        theme = setting("color_theme")
        if theme not in COLOR_THEMES:
            LOG.error("Invalid stored color theme: %s", theme)
            theme = "black"
        return {"color_theme": theme}

    def voucher_digest(code):
        secret_key = app.config["SECRET_KEY"]
        if isinstance(secret_key, str):
            secret_key = secret_key.encode("utf-8")
        return hmac.new(
            secret_key,
            b"pisowifi-voucher:" + code.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()

    def write_event(db, event_type, message, client_mac=""):
        source_ip = (request.remote_addr or "") if has_request_context() else ""
        db.execute(
            """INSERT INTO machine_events
               (occurred_at, event_type, message, source_ip, client_mac)
               VALUES (?, ?, ?, ?, ?)""",
            (int(time.time()), event_type, message, source_ip, client_mac or ""),
        )

    def record_event(event_type, message, client_mac=""):
        with connect() as db:
            write_event(db, event_type, message, client_mac)

    def apply_client_rates(upload_rate_kbps, download_rate_kbps):
        helper = app.config["BANDWIDTH_HELPER"]
        try:
            completed = subprocess.run(
                [helper, str(upload_rate_kbps), str(download_rate_kbps)],
                check=False,
                capture_output=True,
                text=True,
                timeout=300,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            LOG.error("Unable to apply per-client bandwidth limits: %s", exc)
            raise RuntimeError("Unable to apply per-client bandwidth limits") from exc
        if completed.returncode != 0:
            LOG.error(
                "Unable to apply per-client bandwidth limits (exit %s): %s",
                completed.returncode,
                completed.stderr.strip(),
            )
            raise RuntimeError("Unable to apply per-client bandwidth limits")

    @app.context_processor
    def inject_banner():
        filename = setting("banner_filename")
        if not filename:
            return {
                "banner_url": url_for("static", filename="611qz-default-banner.jpg"),
                "custom_banner": False,
            }
        if filename not in BANNER_UPLOAD_FILENAMES:
            abort(500, "The configured portal banner is invalid")
        return {
            "banner_url": url_for("uploaded_banner", filename=filename),
            "custom_banner": True,
        }

    @app.get("/banner/<filename>")
    def uploaded_banner(filename):
        if (
            filename not in BANNER_UPLOAD_FILENAMES
            or setting("banner_filename") != filename
        ):
            abort(404)
        return send_from_directory(app.config["BANNER_UPLOAD_DIR"], filename, max_age=0)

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
        now = int(time.time())
        return render_template(
            "dashboard.html",
            csrf=csrf_token(),
            payment_id=payment["id"],
            status=payment["status"],
            remaining_seconds=(
                max(0, payment["expires_at"] - now)
                if payment["status"] == "credited"
                else payment["remaining_seconds"]
            ),
            coin_rates=coin_rates(),
            coin_reader_enabled=app.config["COIN_READER_ENABLED"],
            can_insert_coin=app.config["COIN_READER_ENABLED"] and (
                (payment["status"] == "credited" and payment["expires_at"] > now)
                or (
                    payment["status"] == "paused"
                    and payment["remaining_seconds"] > 0
                )
            ),
            can_redeem_voucher=(
                (
                    payment["status"] == "waiting"
                    and (payment["lease_until"] > now or payment["credit_seconds"] > 0)
                )
                or (payment["status"] == "credited" and payment["expires_at"] > now)
                or (
                    payment["status"] == "paused"
                    and payment["remaining_seconds"] > 0
                )
            ),
            origin=payment["origin"] or _gateway_url(payment["gateway"]) + "/",
        )

    def create_payment(fields):
        payment_id = secrets.token_urlsafe(24)
        payment_window_seconds = int(setting("payment_window_seconds"))
        while True:
            now_seconds = time.time()
            now = int(now_seconds)
            wait_seconds = 0
            with connect() as db:
                db.execute("BEGIN IMMEDIATE")
                same_client = db.execute(
                    """SELECT id FROM payments
                       WHERE client_mac=? AND (
                           (status='waiting' AND (lease_until > ? OR credit_seconds > 0))
                           OR (status='credited' AND expires_at > ?)
                           OR (status='paused' AND remaining_seconds > 0)
                       )
                       ORDER BY created_at DESC LIMIT 1""",
                    (fields["client_mac"], now, now),
                ).fetchone()
                if same_client:
                    db.execute(
                        """UPDATE payments SET client_ip=?, hid=?, gateway=?,
                           authdir=?, origin=? WHERE id=?""",
                        (
                            fields["client_ip"],
                            fields["hid"],
                            fields["gateway"],
                            fields["authdir"],
                            fields["origin"],
                            same_client["id"],
                        ),
                    )
                    return same_client["id"], False

                waiting = db.execute(
                    "SELECT 1 FROM payments WHERE status='waiting' AND lease_until > ? LIMIT 1",
                    (now,),
                ).fetchone()
                armed = db.execute(
                    """SELECT 1 FROM payments WHERE coin_armed_until > ?
                       AND status IN ('waiting', 'credited', 'paused') LIMIT 1""",
                    (now,),
                ).fetchone()
                if waiting or armed:
                    return None, False

                ready_after = db.execute(
                    "SELECT value FROM settings WHERE key='coin_slot_ready_after'"
                ).fetchone()
                if ready_after and float(ready_after["value"]) > now_seconds:
                    wait_seconds = float(ready_after["value"]) - now_seconds
                else:
                    lease_until = now + payment_window_seconds
                    db.execute(
                        """INSERT INTO payments
                           (id, client_mac, client_ip, hid, gateway, authdir, origin,
                            status, lease_until, created_at)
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
                    write_event(
                        db,
                        "payment_started",
                        "Client opened a payment session",
                        fields["client_mac"],
                    )
                    return payment_id, True
            time.sleep(wait_seconds)

    def record_coin_pulse(denomination, require_armed=True):
        now = int(time.time())
        rate_setting = COIN_RATE_SETTINGS.get(str(denomination))
        if rate_setting is None:
            raise ValueError("Unsupported coin denomination")
        credit_seconds = int(setting(rate_setting)) * 60
        denomination_value = int(denomination)
        armed_filter = "AND coin_armed_until > ?" if require_armed else ""
        parameters = (now, now, now) if require_armed else (now, now)
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            payment = db.execute(
                """SELECT * FROM payments
                   WHERE ((status='waiting' AND lease_until > ?)
                      OR (status='credited' AND expires_at > ?)
                      OR (status='paused' AND remaining_seconds > 0))
                   {} ORDER BY created_at DESC LIMIT 1""".format(armed_filter),
                parameters,
            ).fetchone()
            if not payment:
                return False
            next_coin_until = now + COIN_REARM_SECONDS if require_armed else 0
            if payment["status"] == "paused":
                db.execute(
                    """UPDATE payments SET credit_seconds=credit_seconds + ?,
                       coin_count=coin_count + 1, remaining_seconds=remaining_seconds + ?,
                       coin_armed_until=?, lease_until=MAX(lease_until, ?) WHERE id=?""",
                    (
                        credit_seconds,
                        credit_seconds,
                        next_coin_until,
                        next_coin_until,
                        payment["id"],
                    ),
                )
                db.execute(
                    """INSERT INTO coin_credits(payment_id, denomination, credited_at)
                       VALUES (?, ?, ?)""",
                    (payment["id"], denomination_value, now),
                )
                write_event(
                    db,
                    "credit_received",
                    "Credit received: PHP {}".format(denomination_value),
                    payment["client_mac"],
                )
                return True
            if payment["status"] == "waiting" and require_armed:
                db.execute(
                    """UPDATE payments SET credit_seconds=credit_seconds + ?,
                       coin_count=coin_count + 1, coin_armed_until=?,
                       lease_until=MAX(lease_until, ?) WHERE id=?""",
                    (credit_seconds, next_coin_until, next_coin_until, payment["id"]),
                )
                db.execute(
                    """INSERT INTO coin_credits(payment_id, denomination, credited_at)
                       VALUES (?, ?, ?)""",
                    (payment["id"], denomination_value, now),
                )
                write_event(
                    db,
                    "credit_received",
                    "Credit received: PHP {}".format(denomination_value),
                    payment["client_mac"],
                )
                return True
            expires_at = max(now, payment["expires_at"]) + credit_seconds
            db.execute(
                """UPDATE payments SET status='credited', credit_seconds=credit_seconds + ?,
                   coin_count=coin_count + 1, expires_at=?, coin_armed_until=?,
                   lease_until=MAX(lease_until, ?) WHERE id=?""",
                (
                    credit_seconds,
                    expires_at,
                    next_coin_until,
                    next_coin_until,
                    payment["id"],
                ),
            )
            db.execute(
                """INSERT INTO coin_credits(payment_id, denomination, credited_at)
                   VALUES (?, ?, ?)""",
                (payment["id"], denomination_value, now),
            )
            write_event(
                db,
                "credit_received",
                "Credit received: PHP {}".format(denomination_value),
                payment["client_mac"],
            )
        return True

    def auth_url(payment):
        token = hashlib.sha256((payment["hid"] + app.config["FAS_KEY"]).encode("utf-8")).hexdigest()
        auth_path = "/" + payment["authdir"] + "/"
        query = urlencode({"tok": token, "redir": dashboard_url(payment)})
        gateway_url = _gateway_url(payment["gateway"])
        if urlsplit(gateway_url).port is None:
            gateway_url += ":2050"
        return gateway_url + auth_path + "?" + query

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
            # Let OpenNDS provide the client-specific FAS data for a new session.
            return redirect("http://neverssl.com/")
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
                csrf=csrf_token(),
            )
        return render_template(
            "client.html",
            payment_id=payment_id,
            coin_rates=coin_rates(),
            coin_reader_enabled=app.config["COIN_READER_ENABLED"],
            csrf=csrf_token(),
        )

    @app.get("/api/payment/<payment_id>")
    def payment_status(payment_id):
        if payment_id == "busy":
            return jsonify(status="busy", credit_seconds=0, coin_count=0, remaining_seconds=0)
        with connect() as db:
            payment = db.execute("SELECT * FROM payments WHERE id = ?", (payment_id,)).fetchone()
        if not payment:
            return jsonify(error="Payment session not found"), 404
        now = int(time.time())
        if (
            payment["status"] == "waiting"
            and payment["lease_until"] <= now
            and payment["credit_seconds"] <= 0
        ):
            return jsonify(
                status="expired",
                credit_seconds=payment["credit_seconds"],
                coin_count=payment["coin_count"],
                remaining_seconds=0,
                coin_window_seconds=0,
            )
        if payment["status"] == "credited" and payment["expires_at"] <= now:
            return jsonify(
                status="expired",
                credit_seconds=payment["credit_seconds"],
                coin_count=payment["coin_count"],
                remaining_seconds=0,
                coin_window_seconds=0,
            )
        remaining_seconds = (
            max(0, payment["expires_at"] - now)
            if payment["status"] == "credited"
            else payment["remaining_seconds"]
        )
        result = {
            "status": payment["status"],
            "credit_seconds": payment["credit_seconds"],
            "coin_count": payment["coin_count"],
            "remaining_seconds": remaining_seconds,
            "coin_window_seconds": max(0, payment["coin_armed_until"] - now),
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

    @app.post("/api/payment/<payment_id>/voucher")
    def redeem_voucher(payment_id):
        csrf_error = check_csrf(as_json=True)
        if csrf_error is not None:
            return csrf_error

        code = request.form.get("code", "")
        now = int(time.time())
        source_ip = request.remote_addr or ""
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            payment = db.execute(
                "SELECT * FROM payments WHERE id = ?", (payment_id,)
            ).fetchone()
            if not payment:
                return jsonify(error="Payment session not found", code="payment_not_found"), 404

            is_active = (
                payment["status"] == "waiting"
                and (payment["lease_until"] > now or payment["credit_seconds"] > 0)
            ) or (
                payment["status"] == "credited" and payment["expires_at"] > now
            ) or (
                payment["status"] == "paused" and payment["remaining_seconds"] > 0
            )
            if not is_active:
                return jsonify(
                    error="This session cannot accept a voucher.",
                    code="session_inactive",
                ), 409

            db.execute(
                "DELETE FROM voucher_attempts WHERE attempted_at <= ?",
                (now - VOUCHER_ATTEMPT_WINDOW_SECONDS,),
            )
            attempts = db.execute(
                "SELECT COUNT(*) AS count FROM voucher_attempts WHERE source_ip=?",
                (source_ip,),
            ).fetchone()["count"]
            if attempts >= MAX_VOUCHER_ATTEMPTS:
                return jsonify(
                    error="Too many voucher attempts. Please try again later.",
                    code="rate_limited",
                ), 429

            voucher = None
            if re.fullmatch(r"[0-9]{6}", code):
                voucher = db.execute(
                    """SELECT id, credit_seconds FROM vouchers
                       WHERE code_hash=? AND redeemed_at IS NULL""",
                    (voucher_digest(code),),
                ).fetchone()
            if not voucher:
                db.execute(
                    "INSERT INTO voucher_attempts(source_ip, attempted_at) VALUES (?, ?)",
                    (source_ip, now),
                )
                return jsonify(
                    error="Voucher is invalid or has already been used.",
                    code="invalid_voucher",
                ), 400

            added_seconds = voucher["credit_seconds"]
            if payment["status"] == "waiting":
                db.execute(
                    """UPDATE payments SET credit_seconds=credit_seconds + ?,
                       lease_until=MAX(lease_until, ?) WHERE id=?""",
                    (
                        added_seconds,
                        now + int(setting("payment_window_seconds")),
                        payment_id,
                    ),
                )
                remaining_seconds = 0
            elif payment["status"] == "credited":
                expires_at = payment["expires_at"] + added_seconds
                db.execute(
                    """UPDATE payments SET credit_seconds=credit_seconds + ?,
                       expires_at=? WHERE id=?""",
                    (added_seconds, expires_at, payment_id),
                )
                remaining_seconds = expires_at - now
            else:
                remaining_seconds = payment["remaining_seconds"] + added_seconds
                db.execute(
                    """UPDATE payments SET credit_seconds=credit_seconds + ?,
                       remaining_seconds=? WHERE id=?""",
                    (added_seconds, remaining_seconds, payment_id),
                )

            db.execute(
                """UPDATE vouchers SET redeemed_at=?, redeemed_payment_id=?,
                   redeemed_client_mac=? WHERE id=? AND redeemed_at IS NULL""",
                (now, payment_id, payment["client_mac"], voucher["id"]),
            )
            write_event(
                db,
                "voucher_redeemed",
                "Voucher redeemed: {} minutes added".format(added_seconds // 60),
                payment["client_mac"],
            )
            updated_credit_seconds = payment["credit_seconds"] + added_seconds

        return jsonify(
            status=payment["status"],
            added_seconds=added_seconds,
            credit_seconds=updated_credit_seconds,
            remaining_seconds=remaining_seconds,
        )

    @app.post("/api/payment/<payment_id>/arm")
    def arm_coin_slot(payment_id):
        csrf_error = check_csrf(as_json=True)
        if csrf_error is not None:
            return csrf_error
        if not app.config["COIN_READER_ENABLED"]:
            return jsonify(error="Physical coin reader is disabled", code="reader_disabled"), 409
        now_seconds = time.time()
        now = int(now_seconds)
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            payment = db.execute(
                "SELECT * FROM payments WHERE id = ?", (payment_id,)
            ).fetchone()
            if not payment:
                return jsonify(error="Payment session not found", code="payment_not_found"), 404
            is_active = (
                payment["status"] == "waiting"
                and (payment["lease_until"] > now or payment["credit_seconds"] > 0)
            ) or (
                payment["status"] == "credited" and payment["expires_at"] > now
            ) or (
                payment["status"] == "paused" and payment["remaining_seconds"] > 0
            )
            if not is_active:
                if (
                    payment["status"] == "waiting"
                    and payment["lease_until"] <= now
                ) or (
                    payment["status"] == "credited"
                    and payment["expires_at"] <= now
                ):
                    return jsonify(
                        error="Payment window expired. Reconnect to start again.",
                        code="payment_expired",
                    ), 409
                return jsonify(
                    error="This session cannot accept more coins.",
                    code="session_inactive",
                ), 409
            ready_after = db.execute(
                "SELECT value FROM settings WHERE key='coin_slot_ready_after'"
            ).fetchone()
            if ready_after and float(ready_after["value"]) > now_seconds:
                return jsonify(
                    error="The coin slot is resetting for the next user. Try again shortly.",
                    code="coin_slot_cooldown",
                ), 409
            occupied = db.execute(
                """SELECT 1 FROM payments WHERE id != ? AND (
                       (status='waiting' AND lease_until > ?)
                       OR (coin_armed_until > ? AND status IN ('credited', 'paused'))
                   ) LIMIT 1""",
                (payment_id, now, now),
            ).fetchone()
            if occupied:
                return jsonify(
                    error="The coin slot is in use by another payment session.",
                    code="coin_slot_busy",
                ), 409
            armed_until = now + COIN_WINDOW_SECONDS
            db.execute(
                """UPDATE payments SET coin_armed_until = ?,
                   lease_until=MAX(lease_until, ?) WHERE id = ?""",
                (armed_until, armed_until, payment_id),
            )
        return jsonify(
            ok=True,
            expires_in=COIN_WINDOW_SECONDS,
            credit_seconds=payment["credit_seconds"],
            coin_count=payment["coin_count"],
        )

    @app.post("/api/payment/<payment_id>/connect")
    def connect_payment(payment_id):
        csrf_error = check_csrf(as_json=True)
        if csrf_error is not None:
            return csrf_error
        now_seconds = time.time()
        now = int(now_seconds)
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            payment = db.execute(
                "SELECT * FROM payments WHERE id = ?", (payment_id,)
            ).fetchone()
            if not payment:
                return jsonify(error="Payment session not found", code="payment_not_found"), 404
            if payment["status"] == "credited" and payment["expires_at"] > now:
                return jsonify(
                    status="credited",
                    auth_url=auth_url(payment),
                    remaining_seconds=payment["expires_at"] - now,
                )
            if payment["status"] == "paused" and payment["remaining_seconds"] > 0:
                remaining_seconds = payment["remaining_seconds"]
                expires_at = now + remaining_seconds
                db.execute(
                    """UPDATE payments SET status='credited', expires_at=?,
                       remaining_seconds=0, coin_armed_until=0 WHERE id=?""",
                    (expires_at, payment_id),
                )
                return jsonify(
                    status="credited",
                    auth_url=auth_url(payment),
                    remaining_seconds=remaining_seconds,
                )
            if payment["status"] != "waiting":
                return jsonify(
                    error="This payment session cannot connect.",
                    code="session_inactive",
                ), 409
            if payment["credit_seconds"] <= 0:
                return jsonify(
                    error="Insert at least one coin before connecting.",
                    code="no_credit",
                ), 409
            expires_at = now + payment["credit_seconds"]
            db.execute(
                """UPDATE payments SET status='credited', expires_at=?,
                   coin_armed_until=0 WHERE id=?""",
                (expires_at, payment_id),
            )
            db.execute(
                """INSERT INTO settings(key, value) VALUES('coin_slot_ready_after', ?)
                   ON CONFLICT(key) DO UPDATE SET value=excluded.value""",
                (str(now_seconds + COIN_SLOT_COOLDOWN_SECONDS),),
            )
        return jsonify(
            status="credited",
            auth_url=auth_url(payment),
            remaining_seconds=payment["credit_seconds"],
        )

    def admin_session_active():
        expires_at = session.get("admin_authenticated_until")
        return isinstance(expires_at, int) and expires_at > int(time.time())

    def admin_authorized(allow_password_change=False):
        if not _admin_allowed(request.remote_addr or "", app.config["ADMIN_CIDRS"]):
            abort(403)
        if not admin_session_active():
            return redirect(url_for("admin_login", message="Please sign in again."))
        if setting("admin_password_change_required") == "1" and not allow_password_change:
            abort(403, "Change the default admin password before using settings")
        return None

    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    def check_csrf(as_json=False):
        submitted = request.form.get("csrf", "") or request.headers.get("X-CSRF-Token", "")
        expected = session.get("csrf", "")
        if not expected or not hmac.compare_digest(submitted, expected):
            if as_json:
                return jsonify(
                    error="Portal security token is invalid. Refresh the page and try again.",
                    code="csrf_failed",
                ), 400
            abort(400, "Invalid CSRF token")

    @app.route("/admin/login", methods=["GET", "POST"])
    def admin_login():
        if not _admin_allowed(request.remote_addr or "", app.config["ADMIN_CIDRS"]):
            abort(403)
        if request.method == "GET":
            if admin_session_active():
                return redirect(url_for("admin_page"))
            return render_template(
                "admin_login.html",
                csrf=csrf_token(),
                message=request.args.get("message", ""),
                error="",
            )

        check_csrf()
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        with connect() as db:
            credentials_row = {
                row["key"]: row["value"]
                for row in db.execute(
                    """SELECT key, value FROM settings
                       WHERE key IN ('admin_username', 'admin_password_hash')"""
                )
            }
        if (
            username != credentials_row["admin_username"]
            or not check_password_hash(
                credentials_row["admin_password_hash"], password
            )
        ):
            record_event("admin_login_failed", "Failed admin sign-in attempt")
            return render_template(
                "admin_login.html",
                csrf=csrf_token(),
                message="",
                error="Invalid username or password.",
            ), 401

        session.clear()
        session["admin_authenticated_until"] = (
            int(time.time()) + ADMIN_SESSION_TIMEOUT_SECONDS
        )
        record_event("admin_login", "Admin signed in")
        csrf_token()
        return redirect(url_for("admin_page"))

    def load_payment(payment_id):
        with connect() as db:
            payment = db.execute("SELECT * FROM payments WHERE id = ?", (payment_id,)).fetchone()
        if not payment:
            abort(404, "Payment session not found")
        return payment

    def record_connection(payment_id):
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            payment = db.execute(
                """SELECT client_mac, client_ip, connection_logged
                   FROM payments WHERE id=?""",
                (payment_id,),
            ).fetchone()
            if not payment or payment["connection_logged"]:
                return

            connected_at = int(time.time())
            db.execute(
                """INSERT INTO connection_history
                   (payment_id, client_mac, client_ip, connected_at)
                   VALUES (?, ?, ?, ?)""",
                (
                    payment_id,
                    payment["client_mac"],
                    payment["client_ip"],
                    connected_at,
                ),
            )
            db.execute(
                "UPDATE payments SET connection_logged=1 WHERE id=?",
                (payment_id,),
            )
            write_event(
                db,
                "client_connected",
                "Client connected to paid Wi-Fi session",
                payment["client_mac"],
            )
            history_count = db.execute(
                "SELECT COUNT(*) AS count FROM connection_history"
            ).fetchone()["count"]
            if history_count >= MAX_CONNECTION_HISTORY:
                db.execute(
                    "DELETE FROM connection_history WHERE payment_id != ?",
                    (payment_id,),
                )

    @app.get("/client/<payment_id>")
    def client_dashboard(payment_id):
        payment = load_payment(payment_id)
        if payment["status"] == "waiting":
            abort(409, "Payment has not been credited")
        if payment["status"] in ("credited", "expired"):
            record_connection(payment_id)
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
            write_event(
                db,
                "client_paused",
                "Client paused paid Wi-Fi session",
                payment["client_mac"],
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
            write_event(
                db,
                "client_connected",
                "Client resumed paid Wi-Fi session",
                payment["client_mac"],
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
                   remaining_seconds=0, coin_armed_until=0 WHERE id=?""",
                (payment_id,),
            )
            write_event(
                db,
                "client_disconnected",
                "Client ended paid Wi-Fi session",
                payment["client_mac"],
            )
        with traffic_samples_lock:
            traffic_samples.pop(payment["client_mac"], None)
        return jsonify(status="ended", remaining_seconds=0)

    @app.get("/admin")
    def admin_page():
        auth_response = admin_authorized(allow_password_change=True)
        if auth_response is not None:
            return auth_response
        try:
            event_page = int(request.args.get("events_page", "1"))
        except ValueError:
            abort(400, "Event log page must be a whole number")
        if event_page < 1:
            abort(400, "Event log page must be positive")
        local_now = datetime.now().astimezone()
        today_start = local_now.replace(hour=0, minute=0, second=0, microsecond=0)
        period_starts = {
            "today": today_start,
            "this_week": today_start - timedelta(days=today_start.weekday()),
            "this_month": local_now.replace(
                day=1, hour=0, minute=0, second=0, microsecond=0
            ),
        }
        with connect() as db:
            connection_count = db.execute(
                "SELECT COUNT(*) AS count FROM connection_history"
            ).fetchone()["count"]
            connection_rows = db.execute(
                """SELECT client_mac, client_ip, connected_at
                   FROM connection_history ORDER BY id DESC LIMIT 20"""
            ).fetchall()
            credit_totals = {
                period: db.execute(
                    "SELECT COALESCE(SUM(denomination), 0) AS total FROM coin_credits WHERE credited_at >= ?",
                    (int(start.timestamp()),),
                ).fetchone()["total"]
                for period, start in period_starts.items()
            }
            event_count = db.execute(
                "SELECT COUNT(*) AS count FROM machine_events"
            ).fetchone()["count"]
            event_page_count = max(
                1, (event_count + MAX_ADMIN_EVENT_ROWS - 1) // MAX_ADMIN_EVENT_ROWS
            )
            event_page = min(event_page, event_page_count)
            event_offset = (event_page - 1) * MAX_ADMIN_EVENT_ROWS
            event_rows = db.execute(
                """SELECT occurred_at, event_type, message, source_ip, client_mac
                   FROM machine_events ORDER BY id DESC LIMIT ? OFFSET ?""",
                (MAX_ADMIN_EVENT_ROWS, event_offset),
            ).fetchall()
        return render_template(
            "admin.html",
            csrf=csrf_token(),
            minutes_per_1=setting("minutes_per_1"),
            minutes_per_5=setting("minutes_per_5"),
            minutes_per_10=setting("minutes_per_10"),
            payment_window_seconds=setting("payment_window_seconds"),
            upload_rate_kbps=setting("upload_rate_kbps"),
            download_rate_kbps=setting("download_rate_kbps"),
            credit_totals=credit_totals,
            event_rows=[
                {
                    "occurred_at": time.strftime(
                        "%Y-%m-%d %H:%M:%S", time.localtime(row["occurred_at"])
                    ),
                    "event_type": row["event_type"],
                    "message": row["message"],
                    "source_ip": row["source_ip"],
                    "client_mac": row["client_mac"],
                }
                for row in event_rows
            ],
            event_count=event_count,
            event_page=event_page,
            event_page_count=event_page_count,
            event_start=event_offset + 1 if event_count else 0,
            event_end=min(event_offset + len(event_rows), event_count),
            test_coins=app.config["ALLOW_TEST_COINS"],
            coin_reader_enabled=app.config["COIN_READER_ENABLED"],
            admin_username=setting("admin_username"),
            must_change_password=setting("admin_password_change_required") == "1",
            connection_count=connection_count,
            connection_rows=[
                {
                    "client_mac": row["client_mac"],
                    "client_ip": row["client_ip"],
                    "connected_at": time.strftime(
                        "%Y-%m-%d %H:%M:%S", time.localtime(row["connected_at"])
                    ),
                }
                for row in connection_rows
            ],
            message=request.args.get("message", ""),
        )

    @app.post("/admin/theme")
    def update_color_theme():
        auth_response = admin_authorized()
        if auth_response is not None:
            return auth_response
        check_csrf()
        theme = request.form.get("theme", "")
        if theme not in COLOR_THEMES:
            abort(400, "Choose a valid color theme")
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "UPDATE settings SET value=? WHERE key='color_theme'",
                (theme,),
            )
            write_event(
                db,
                "admin_theme_updated",
                "Admin changed the system color theme to {}".format(theme),
            )
        return redirect(url_for("admin_page", message="Color theme updated."))

    @app.post("/admin/vouchers")
    def generate_vouchers():
        auth_response = admin_authorized()
        if auth_response is not None:
            return auth_response
        check_csrf()

        minutes_value = request.form.get("minutes", "")
        quantity_value = request.form.get("quantity", "")
        if not re.fullmatch(r"[0-9]{1,6}", minutes_value):
            abort(400, "Voucher minutes must be a whole number")
        if not re.fullmatch(r"[0-9]{1,2}", quantity_value):
            abort(400, "Voucher quantity must be a whole number")
        minutes = int(minutes_value)
        quantity = int(quantity_value)
        if not 1 <= minutes <= MAX_VOUCHER_MINUTES:
            abort(400, "Voucher duration must not exceed 90 days (129600 minutes)")
        if not 1 <= quantity <= MAX_VOUCHER_BATCH_SIZE:
            abort(400, "Voucher quantity must be between 1 and 50")

        now = int(time.time())
        credit_seconds = minutes * 60
        codes = []
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            for _ in range(quantity):
                for _ in range(1000):
                    code = "{:06d}".format(secrets.randbelow(1_000_000))
                    cursor = db.execute(
                        """INSERT OR IGNORE INTO vouchers
                           (code_hash, credit_seconds, created_at)
                           VALUES (?, ?, ?)""",
                        (voucher_digest(code), credit_seconds, now),
                    )
                    if cursor.rowcount == 1:
                        codes.append(code)
                        break
                else:
                    abort(503, "Unable to generate a unique voucher. Please try again.")
            write_event(
                db,
                "vouchers_generated",
                "Admin generated {} voucher(s), {} minutes each".format(
                    quantity, minutes
                ),
            )

        response = make_response(
            render_template(
                "voucher_codes.html",
                vouchers=codes,
                minutes=minutes,
            )
        )
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return response

    @app.post("/admin/logout")
    def logout_admin():
        auth_response = admin_authorized(allow_password_change=True)
        if auth_response is not None:
            return auth_response
        check_csrf()
        session.clear()
        record_event("admin_logout", "Admin signed out")
        return redirect(url_for("admin_login", message="You have been logged out."))

    @app.post("/admin/change-password")
    def change_admin_password():
        auth_response = admin_authorized(allow_password_change=True)
        if auth_response is not None:
            return auth_response
        check_csrf()
        password = request.form.get("new_password", "")
        confirmation = request.form.get("confirm_password", "")
        if len(password) < 12:
            abort(400, "The new password must be at least 12 characters")
        if password == DEFAULT_ADMIN_PASSWORD:
            abort(400, "Choose a password other than the default")
        if password != confirmation:
            abort(400, "The passwords do not match")
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "UPDATE settings SET value=? WHERE key='admin_password_hash'",
                (generate_password_hash(password),),
            )
            db.execute(
                """UPDATE settings SET value='0'
                   WHERE key='admin_password_change_required'"""
            )
            write_event(db, "admin_password_changed", "Admin password changed")
        session.clear()
        return redirect(
            url_for("admin_login", message="Password changed. Please sign in again.")
        )

    @app.post("/admin/settings")
    def update_settings():
        auth_response = admin_authorized()
        if auth_response is not None:
            return auth_response
        check_csrf()
        try:
            rates = {
                key: int(request.form.get(key, ""))
                for key in COIN_RATE_SETTINGS.values()
            }
            window = int(request.form.get("payment_window_seconds", ""))
            upload_rate = int(
                request.form.get("upload_rate_kbps", setting("upload_rate_kbps"))
            )
            download_rate = int(
                request.form.get("download_rate_kbps", setting("download_rate_kbps"))
            )
        except ValueError:
            abort(400, "Settings must be whole numbers")
        if any(not 1 <= minutes <= 1440 for minutes in rates.values()) or not 30 <= window <= 900:
            abort(400, "Settings are outside the allowed range")
        if not (
            MIN_CLIENT_RATE_KBPS <= upload_rate <= MAX_CLIENT_RATE_KBPS
            and MIN_CLIENT_RATE_KBPS <= download_rate <= MAX_CLIENT_RATE_KBPS
        ):
            abort(400, "Bandwidth limits must be between 64 and 100000 kbps")
        rates_changed = (
            upload_rate != int(setting("upload_rate_kbps"))
            or download_rate != int(setting("download_rate_kbps"))
        )
        if rates_changed:
            try:
                apply_client_rates(upload_rate, download_rate)
            except RuntimeError as exc:
                abort(503, str(exc))
        with connect() as db:
            db.executemany(
                "INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                [(key, str(value)) for key, value in rates.items()]
                + [
                    ("payment_window_seconds", str(window)),
                    ("upload_rate_kbps", str(upload_rate)),
                    ("download_rate_kbps", str(download_rate)),
                ],
            )
            write_event(
                db,
                "admin_settings_updated",
                "Admin updated settings: coin times {}m/{}m/{}m, payment window {}s; upload {} kbps; download {} kbps".format(
                    rates["minutes_per_1"],
                    rates["minutes_per_5"],
                    rates["minutes_per_10"],
                    window,
                    upload_rate,
                    download_rate,
                ),
            )
        return redirect("/admin?message=Settings%20saved")

    @app.post("/admin/banner")
    def update_banner():
        auth_response = admin_authorized()
        if auth_response is not None:
            return auth_response
        check_csrf()
        upload = request.files.get("banner")
        if upload is None or not upload.filename:
            abort(400, "Choose a PNG, JPEG, or WebP banner image")

        extension = os.path.splitext(upload.filename)[1].lower()
        extension_signatures = {
            ".png": b"\x89PNG\r\n\x1a\n",
            ".jpg": b"\xff\xd8\xff",
            ".jpeg": b"\xff\xd8\xff",
        }
        image_data = upload.stream.read(MAX_BANNER_UPLOAD_BYTES + 1)
        if len(image_data) > MAX_BANNER_UPLOAD_BYTES:
            abort(413, "The banner image must be no larger than 5 MiB")
        if not image_data:
            abort(400, "The selected banner image is empty")
        if extension == ".webp":
            valid_image = (
                len(image_data) >= 12
                and image_data[:4] == b"RIFF"
                and image_data[8:12] == b"WEBP"
            )
            filename = "custom-banner.webp"
        elif extension in extension_signatures:
            valid_image = image_data.startswith(extension_signatures[extension])
            normalized_extension = ".jpg" if extension == ".jpeg" else extension
            filename = "custom-banner{}".format(normalized_extension)
        else:
            abort(400, "Only PNG, JPEG, and WebP banner images are supported")
        if not valid_image:
            abort(400, "The uploaded file does not match its image format")

        temporary_path = None
        target_path = os.path.join(app.config["BANNER_UPLOAD_DIR"], filename)
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=app.config["BANNER_UPLOAD_DIR"],
                prefix=".banner-",
                delete=False,
            ) as temporary_file:
                temporary_path = temporary_file.name
                temporary_file.write(image_data)
            os.chmod(temporary_path, 0o640)
            os.replace(temporary_path, target_path)
        except OSError:
            LOG.exception("Unable to save admin banner upload")
            if temporary_path and os.path.exists(temporary_path):
                os.unlink(temporary_path)
            abort(500, "Unable to save the uploaded banner image")

        with connect() as db:
            db.execute(
                """INSERT INTO settings(key, value) VALUES('banner_filename', ?)
                   ON CONFLICT(key) DO UPDATE SET value=excluded.value""",
                (filename,),
            )
            write_event(db, "banner_updated", "Admin updated the portal banner")
        return redirect("/admin?message=Banner%20updated")

    @app.post("/admin/banner/reset")
    def reset_banner():
        auth_response = admin_authorized()
        if auth_response is not None:
            return auth_response
        check_csrf()
        with connect() as db:
            db.execute(
                "UPDATE settings SET value='' WHERE key='banner_filename'"
            )
            write_event(db, "banner_reset", "Admin restored the default portal banner")
        return redirect("/admin?message=Default%20banner%20restored")

    @app.post("/admin/test-coin")
    def test_coin():
        auth_response = admin_authorized()
        if auth_response is not None:
            return auth_response
        check_csrf()
        if not app.config["ALLOW_TEST_COINS"]:
            abort(404)
        denomination = request.form.get("denomination", "")
        if denomination not in COIN_RATE_SETTINGS:
            abort(400, "Select a supported coin denomination")
        if not record_coin_pulse(denomination, require_armed=False):
            return redirect("/admin?message=No%20waiting%20payment%20session")
        return redirect("/admin?message=Test%20coin%20credited")

    def authorize_coin_reader():
        token = os.environ.get("PISOWIFI_COIN_EVENT_TOKEN", "")
        if request.remote_addr not in ("127.0.0.1", "::1") or not token:
            abort(403)
        authorization = request.headers.get("Authorization", "")
        supplied = authorization[7:].strip() if authorization.startswith("Bearer ") else ""
        if not hmac.compare_digest(supplied, token):
            abort(403)

    @app.get("/internal/coin-slot-state")
    def internal_coin_slot_state():
        authorize_coin_reader()
        now = int(time.time())
        with connect() as db:
            armed = db.execute(
                """SELECT 1 FROM payments
                   WHERE coin_armed_until > ? AND (
                       (status='waiting' AND lease_until > ?)
                       OR (status='credited' AND expires_at > ?)
                       OR (status='paused' AND remaining_seconds > 0)
                   ) LIMIT 1""",
                (now, now, now),
            ).fetchone()
        return jsonify(open=armed is not None)

    @app.post("/internal/coin-pulse")
    def internal_coin_pulse():
        authorize_coin_reader()
        payload = request.get_json()
        if not isinstance(payload, dict):
            abort(400, "A JSON denomination is required")
        denomination = str(payload.get("denomination", ""))
        if denomination not in COIN_RATE_SETTINGS:
            abort(400, "Unsupported coin denomination")
        if not record_coin_pulse(denomination):
            return jsonify(error="No active coin window"), 409
        return jsonify(ok=True)

    def expire_sessions():
        _expire_sessions(database, run_ndsctl, int(time.time()))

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
