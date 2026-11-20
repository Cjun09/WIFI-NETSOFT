import json
import logging
import os
import subprocess
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


LOG = logging.getLogger("pisowifi.coin_reader")
PULSE_COUNTS = {1: "1", 5: "5", 10: "10"}
GPIO_MONITOR = os.environ.get("PISOWIFI_GPIOMON", "/usr/bin/gpiomon")
GPIO_CHIP = os.environ.get("PISOWIFI_GPIO_CHIP", "gpiochip0")
GPIO_LINE = os.environ.get("PISOWIFI_GPIO_LINE", "12")
EVENT_URL = os.environ.get(
    "PISOWIFI_COIN_EVENT_URL", "http://127.0.0.1:2080/internal/coin-pulse"
)


def falling_pulse_count(output):
    return sum(line.strip() == "falling" for line in output.splitlines())


def denomination_for_burst(output):
    return PULSE_COUNTS.get(falling_pulse_count(output))


def capture_burst():
    completed = subprocess.run(
        [
            GPIO_MONITOR,
            "--chip",
            GPIO_CHIP,
            "--edges",
            "falling",
            "--idle-timeout",
            "800ms",
            "--format",
            "%E",
            GPIO_LINE,
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=5,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            "gpiomon exited with status {}: {}".format(
                completed.returncode, completed.stderr.strip()
            )
        )
    return completed.stdout


def send_coin_event(denomination, token):
    request = Request(
        EVENT_URL,
        data=json.dumps({"denomination": denomination}).encode("utf-8"),
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=3) as response:
            result = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        if exc.code == 409:
            LOG.warning("Coin pulse received without an active payment session")
            return
        raise RuntimeError(
            "Coin event API returned HTTP {}: {}".format(exc.code, body)
        ) from exc
    except URLError as exc:
        raise RuntimeError("Coin event API is unavailable: {}".format(exc)) from exc
    if not isinstance(result, dict) or result.get("ok") is not True:
        raise RuntimeError("Coin event API returned an invalid success response")
    LOG.info("Recorded coin pulse for denomination %s", denomination)


def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    token = os.environ.get("PISOWIFI_COIN_EVENT_TOKEN", "")
    if not token:
        raise RuntimeError("PISOWIFI_COIN_EVENT_TOKEN is required")
    LOG.info(
        "Monitoring %s line %s for active-low coin pulses",
        GPIO_CHIP,
        GPIO_LINE,
    )
    while True:
        try:
            output = capture_burst()
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            LOG.error("GPIO pulse capture failed: %s", exc)
            time.sleep(2)
            continue
        pulse_count = falling_pulse_count(output)
        if not pulse_count:
            continue
        denomination = PULSE_COUNTS.get(pulse_count)
        if denomination is None:
            LOG.error("Ignoring unsupported coin pulse burst of %s pulses", pulse_count)
            continue
        try:
            send_coin_event(denomination, token)
        except (RuntimeError, json.JSONDecodeError, OSError) as exc:
            LOG.error("Could not record denomination %s: %s", denomination, exc)


if __name__ == "__main__":
    main()
