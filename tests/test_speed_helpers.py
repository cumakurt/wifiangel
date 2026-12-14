import unittest

from adapters.system_tools.speed import (
    DOWNLOAD_TEST_BYTES,
    build_speed_recommendations,
    curl_download_command,
    curl_upload_command,
    download_speed_rating,
    parse_ping_stats,
    ping_command,
    speed_gauge_blocks,
    upload_speed_rating,
)


class SpeedHelperTests(unittest.TestCase):
    def test_transfer_must_be_complete(self):
        from adapters.system_tools import CommandResult
        from adapters.system_tools.speed import measured_mbps

        for output in ("403 1000000 1", "200 20 1", "200 1000000 0", "200 1000000 nan", "invalid"):
            self.assertIsNone(measured_mbps(CommandResult((), 0, output), 1_000_000))
        self.assertEqual(measured_mbps(CommandResult((), 0, "200 1000000 0.5"), 1_000_000), 16)
        self.assertIsNone(measured_mbps(CommandResult((), 1, "200 1000000 0.5"), 1_000_000))

    def test_parse_ping_stats(self):
        output = "rtt min/avg/max/mdev = 12.345/23.456/34.567/0.123 ms\n"

        stats = parse_ping_stats(output)

        self.assertIsNotNone(stats)
        self.assertEqual(stats.raw, "12.345/23.456/34.567/0.123")
        self.assertEqual(stats.average_ms, 23.456)
        self.assertEqual(stats.deviation_ms, 0.123)

    def test_parse_ping_stats_returns_none_for_invalid_output(self):
        self.assertIsNone(parse_ping_stats("no packets received"))
        self.assertIsNone(parse_ping_stats("rtt min/avg/max/mdev = bad/output ms"))

    def test_reject_impossible_ping_statistics(self):
        for values in ("-1/1/2", "1/nan/3", "1/2/inf", "2/4/3", "1//2/3", "1/2/3/-4"):
            with self.subTest(values=values):
                self.assertIsNone(parse_ping_stats(f"rtt min/avg/max = {values} ms"))

    def test_gauge_blocks_are_bounded(self):
        self.assertEqual(speed_gauge_blocks(-1, 100), 0)
        self.assertEqual(speed_gauge_blocks(50, 100), 5)
        self.assertEqual(speed_gauge_blocks(500, 100), 10)

    def test_ratings(self):
        self.assertEqual(download_speed_rating(4), "[red]Very Slow[/]")
        self.assertEqual(download_speed_rating(75), "[green]Good[/]")
        self.assertEqual(upload_speed_rating(0.5), "[red]Very Slow[/]")
        self.assertEqual(upload_speed_rating(60), "[bold green]Excellent[/]")

    def test_recommendations(self):
        recommendations = build_speed_recommendations(5, 2, 150)

        self.assertEqual(len(recommendations), 3)

    def test_command_builders(self):
        self.assertEqual(
            ping_command(count=1, timeout_seconds=2),
            ["ping", "-c", "1", "-W", "2", "8.8.8.8"],
        )
        self.assertEqual(ping_command(count=5, quiet=True), ["ping", "-c", "5", "-q", "8.8.8.8"])
        self.assertIn(str(DOWNLOAD_TEST_BYTES), curl_download_command()[-1])
        self.assertEqual(curl_upload_command()[-2], "@-")


if __name__ == "__main__":
    unittest.main()
