#!/usr/bin/env python3
import os
import re
import stat
import subprocess
import sys
import tempfile
import time


CONFIG_PATH = "/etc/config/opennds"
MIN_RATE_KBPS = 64
MAX_RATE_KBPS = 100000
OPENNDS_SOCKET_PATH = "/tmp/ndsctl.sock"
OPENNDS_STOP_TIMEOUT_SECONDS = 30
OPENNDS_START_TIMEOUT_SECONDS = 60


def update_opennds_config(content, upload_rate, download_rate):
    lines = content.splitlines()
    sections = [
        index
        for index, line in enumerate(lines)
        if re.match(r"^\s*config\s+opennds(?:\s|$)", line)
    ]
    if not sections:
        raise ValueError("No OpenNDS configuration section was found")

    start = sections[0]
    end = next(
        (
            index
            for index in range(start + 1, len(lines))
            if re.match(r"^\s*config\s+", lines[index])
        ),
        len(lines),
    )
    for key, value in (
        ("uploadrate", upload_rate),
        ("downloadrate", download_rate),
    ):
        option = re.compile(
            r"^(\s*option\s+{}\s+)(?:'[^']*'|\"[^\"]*\"|[^\s#]+)(\s*(?:#.*)?)$".format(
                re.escape(key)
            )
        )
        for index in range(start + 1, end):
            match = option.match(lines[index])
            if match:
                lines[index] = "{}'{}'{}".format(match.group(1), value, match.group(2))
                break
        else:
            lines.insert(end, "    option {} '{}'".format(key, value))
            end += 1

    updated = "\n".join(lines)
    if content.endswith("\n"):
        updated += "\n"
    return updated


def _replace_config(content, mode):
    directory = os.path.dirname(CONFIG_PATH)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=directory, delete=False
    ) as temporary:
        temporary.write(content)
        temporary_path = temporary.name
    os.chmod(temporary_path, mode)
    os.replace(temporary_path, CONFIG_PATH)


def _parse_rates(arguments):
    if len(arguments) != 2 or any(not value.isdigit() for value in arguments):
        raise ValueError("Provide upload and download limits in kbps")
    upload_rate, download_rate = (int(value) for value in arguments)
    if any(
        not MIN_RATE_KBPS <= value <= MAX_RATE_KBPS
        for value in (upload_rate, download_rate)
    ):
        raise ValueError("Bandwidth limits must be between 64 and 100000 kbps")
    return upload_rate, download_rate


def _wait_for_opennds_ready():
    deadline = time.monotonic() + OPENNDS_START_TIMEOUT_SECONDS
    last_error = "OpenNDS control socket is not ready"
    while time.monotonic() < deadline:
        try:
            result = subprocess.run(
                ["/usr/bin/ndsctl", "status"],
                check=False,
                capture_output=True,
                text=True,
                timeout=5,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            last_error = str(exc)
        else:
            if result.returncode == 0:
                return
            last_error = result.stderr.strip() or "ndsctl status failed"
        time.sleep(1)
    raise RuntimeError(last_error)


def _restart_opennds():
    stopped = subprocess.run(
        ["systemctl", "stop", "opennds.service"],
        check=False,
        capture_output=True,
        text=True,
        timeout=OPENNDS_STOP_TIMEOUT_SECONDS,
    )
    if stopped.returncode:
        raise RuntimeError(stopped.stderr.strip() or "Could not stop OpenNDS")

    deadline = time.monotonic() + OPENNDS_STOP_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        active = subprocess.run(
            ["systemctl", "is-active", "--quiet", "opennds.service"],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if active.returncode not in (0, 3):
            raise RuntimeError("Could not verify that OpenNDS stopped")
        if active.returncode == 0:
            time.sleep(1)
            continue
        if not os.path.exists(OPENNDS_SOCKET_PATH):
            break
        status = subprocess.run(
            ["/usr/bin/ndsctl", "status"],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if status.returncode:
            os.unlink(OPENNDS_SOCKET_PATH)
            break
        time.sleep(1)
    if os.path.exists(OPENNDS_SOCKET_PATH):
        raise RuntimeError("OpenNDS control socket remained after stopping the service")

    started = subprocess.run(
        ["systemctl", "start", "opennds.service"],
        check=False,
        capture_output=True,
        text=True,
        timeout=OPENNDS_STOP_TIMEOUT_SECONDS,
    )
    start_error = started.stderr.strip() if started.returncode else ""
    try:
        _wait_for_opennds_ready()
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(
            start_error or "OpenNDS did not become ready: {}".format(exc)
        ) from exc


def main(arguments):
    try:
        upload_rate, download_rate = _parse_rates(arguments)
        with open(CONFIG_PATH, encoding="utf-8") as config_file:
            original = config_file.read()
        mode = stat.S_IMODE(os.stat(CONFIG_PATH).st_mode)
        updated = update_opennds_config(original, upload_rate, download_rate)
        _replace_config(updated, mode)
        try:
            _restart_opennds()
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            _replace_config(original, mode)
            try:
                _restart_opennds()
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as rollback_exc:
                raise RuntimeError(
                    "OpenNDS restart failed and rollback restart could not complete: {}".format(
                        rollback_exc
                    )
                ) from rollback_exc
            raise RuntimeError("OpenNDS restart failed: {}".format(exc)) from exc
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
