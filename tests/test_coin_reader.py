import io
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from coin_reader import (
    CoinAcceptorRelay,
    coin_slot_is_open,
    denomination_for_burst,
    falling_pulse_count,
)


class CoinReaderTests(unittest.TestCase):
    def test_classifies_active_low_pulse_bursts(self):
        self.assertEqual(denomination_for_burst("falling\n"), "1")
        self.assertEqual(
            denomination_for_burst("falling\nfalling\nfalling\nfalling\nfalling\n"),
            "5",
        )
        self.assertEqual(
            denomination_for_burst("\n".join(["falling"] * 10)),
            "10",
        )

    def test_ignores_rising_edges_and_unknown_pulse_counts(self):
        output = "rising\nfalling\nrising\nfalling\n"
        self.assertEqual(falling_pulse_count(output), 2)
        self.assertIsNone(denomination_for_burst(output))
        self.assertIsNone(denomination_for_burst("rising\n"))

    def test_coin_slot_state_is_read_with_bearer_token(self):
        response = io.BytesIO(b'{"open":true}')
        with patch("coin_reader.urlopen", return_value=response) as urlopen:
            self.assertTrue(coin_slot_is_open("event-secret"))
        request = urlopen.call_args.args[0]
        self.assertEqual(request.get_header("Authorization"), "Bearer event-secret")

    def test_relay_starts_low_tracks_window_and_closes_low(self):
        request = Mock()
        gpio = SimpleNamespace(
            line=SimpleNamespace(
                Direction=SimpleNamespace(OUTPUT="output"),
                Value=SimpleNamespace(ACTIVE="high", INACTIVE="low"),
            ),
            LineSettings=lambda **settings: settings,
            request_lines=Mock(return_value=request),
        )
        with patch("coin_reader.GPIO_CHIP", "gpiochip0"), patch(
            "coin_reader.GPIO_RELAY_LINE", 11
        ):
            relay = CoinAcceptorRelay(gpio)
            settings = gpio.request_lines.call_args.kwargs["config"][11]
            self.assertEqual(settings["output_value"], "low")
            relay.set_open(True)
            relay.close()

        self.assertEqual(
            request.set_value.call_args_list,
            [call(11, "high"), call(11, "low")],
        )
        request.release.assert_called_once_with()
