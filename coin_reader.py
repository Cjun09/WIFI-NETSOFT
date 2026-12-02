import json
import logging
import os
import signal
import subprocess
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


LOG = logging.getLogger("pisowifi.coin_reader")
PULSE_COUNTS = {1: "1", 5: "5", 10: "10"}
GPIO_MONITOR = os.environ.get("PISOWIFI_GPIOMON", "/usr/bin/gpiomon")
GPIO_CHIP = os.environ.get("PISOWIFI_GPIO_CHIP", "gpiochip0")
GPIO_LINE = os.environ.get("PISOWIFI_GPIO_LINE", "12")
GPIO_RELAY_ENABLED = os.environ.get("PISOWIFI_COIN_RELAY_ENABLED", "0") == "1"
GPIO_RELAY_LINE = int(os.environ.get("PISOWIFI_GPIO_RELAY_LINE", "11"))
EVENT_URL = os.environ.get(
    "PISOWIFI_COIN_EVENT_URL", "http://127.0.0.1:2080/internal/coin-pulse"
)
COIN_SLOT_STATE_URL = os.environ.get(
    "PISOWIFI_COIN_SLOT_STATE_URL",
    "http://127.0.0.1:2080/internal/coin-slot-state",
)


class CoinAcceptorRelay:
    def __init__(self, gpio_module=None):
        if gpio_module is None:
            try:
                import gpiod as gpio_module
            except ImportError as exc:
                raise RuntimeError(
                    "python3-libgpiod is required to control the coin acceptor relay"
                ) from exc
        self._gpio = gpio_module
        self._request = gpio_module.request_lines(
            GPIO_CHIP if GPIO_CHIP.startswith("/") else "/dev/" + GPIO_CHIP,
            consumer="pisowifi-coin-relay",
            config={
                GPIO_RELAY_LINE: gpio_module.LineSettings(
                    direction=gpio_module.line.Direction.OUTPUT,
                    output_value=gpio_module.line.Value.INACTIVE,
                )
            },
        )
        self._is_open = False

    def set_open(self, is_open):
        if is_open == self._is_open:
            return
        value = (
            self._gpio.line.Value.ACTIVE
            if is_open
            else self._gpio.line.Value.INACTIVE
        )
        self._request.set_value(GPIO_RELAY_LINE, value)
        self._is_open = is_open

    def close(self):
        try:
            self.set_open(False)
        finally:
            self._request.release()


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
            LOG.warning("Coin pulse received without an active coin window")
            return
        raise RuntimeError(
            "Coin event API returned HTTP {}: {}".format(exc.code, body)
        ) from exc
    except URLError as exc:
        raise RuntimeError("Coin event API is unavailable: {}".format(exc)) from exc
    if not isinstance(result, dict) or result.get("ok") is not True:
        raise RuntimeError("Coin event API returned an invalid success response")
    LOG.info("Recorded coin pulse for denomination %s", denomination)


def coin_slot_is_open(token):
    request = Request(
        COIN_SLOT_STATE_URL,
        headers={"Authorization": "Bearer " + token},
        method="GET",
    )
    try:
        with urlopen(request, timeout=1.5) as response:
            result = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(
            "Coin-slot state API returned HTTP {}: {}".format(exc.code, body)
        ) from exc
    except (URLError, TimeoutError) as exc:
        raise RuntimeError("Coin-slot state API is unavailable: {}".format(exc)) from exc
    except json.JSONDecodeError as exc:
        raise RuntimeError("Coin-slot state API returned invalid JSON") from exc
    if not isinstance(result, dict) or type(result.get("open")) is not bool:
        raise RuntimeError("Coin-slot state API returned an invalid response")
    return result["open"]


def stop_reader(_signum, _frame):
    raise SystemExit(0)


def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    token = os.environ.get("PISOWIFI_COIN_EVENT_TOKEN", "")
    if not token:
        raise RuntimeError("PISOWIFI_COIN_EVENT_TOKEN is required")
    relay = CoinAcceptorRelay() if GPIO_RELAY_ENABLED else None
    signal.signal(signal.SIGTERM, stop_reader)
    signal.signal(signal.SIGINT, stop_reader)
    LOG.info(
        "Monitoring %s line %s for active-low coin pulses",
        GPIO_CHIP,
        GPIO_LINE,
    )
    if relay:
        LOG.info(
            "Controlling active-high coin acceptor relay on %s line %s",
            GPIO_CHIP,
            GPIO_RELAY_LINE,
        )
    try:
        while True:
            if relay:
                try:
                    relay.set_open(coin_slot_is_open(token))
                except (RuntimeError, OSError) as exc:
                    LOG.error(
                        "Could not update coin acceptor relay; keeping it closed: %s",
                        exc,
                    )
                    relay.set_open(False)
            try:
                output = capture_burst()
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
                LOG.error("GPIO pulse capture failed: %s", exc)
                if relay:
                    relay.set_open(False)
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
    finally:
        if relay:
            relay.close()


if __name__ == "__main__":
    main()
