import unittest

from coin_reader import denomination_for_burst, falling_pulse_count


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
