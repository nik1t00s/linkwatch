import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from linkwatch.config import Config, Isolation, load
from linkwatch.linux import LinuxNetwork
from linkwatch.monitor import Monitor
from linkwatch.probes import dns, https, ping
from linkwatch.storage import Store, read_records


def checks(losses=(1, 1, 1), web=("connect_failed", "connect_failed"), dns_status="timeout"):
    return {
        "router_icmp": {"status": "measured", "loss": 0},
        "router_tcp": {"status": "connected"},
        "icmp": {str(index): {"status": "measured", "loss": loss}
                 for index, loss in enumerate(losses)},
        "https": {str(index): {"status": status} for index, status in enumerate(web)},
        "dns": {"a": {"status": dns_status}, "b": {"status": dns_status}},
    }


class MonitorTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = Path(directory.name) / "history.sqlite3"
        self.store = Store(self.database)
        self.addCleanup(self.store.close)
        self.network = Mock()
        self.network.changes.return_value = False
        self.network.snapshot.return_value = {"route": "A"}
        self.network.direct.return_value = (True, "verified")
        self.probes = Mock()
        self.probes.collect.return_value = checks()
        self.rebooter = Mock()

    def monitor(self, config=Config()):
        return Monitor(config, self.network, self.probes, self.store, self.rebooter)

    def feed(self, monitor, *times, **kwargs):
        for instant in times:
            with patch("linkwatch.monitor.clock", return_value=instant):
                monitor.sample(**kwargs)

    def history(self):
        return [row["kind"] for row in read_records(self.database, False, 100)]

    def test_dry_run_after_separate_confirmation(self):
        monitor = self.monitor(Config(auto_reboot=True))
        self.feed(monitor, 0, 30, 60, 90, 120)
        self.assertIn("confirmation_scheduled", self.history())
        self.assertNotIn("would_reboot", self.history())
        self.feed(monitor, 130, 150, 180)
        self.assertEqual(self.history().count("would_reboot"), 1)
        self.rebooter.reboot.assert_not_called()

    def test_host_route_never_authorizes_reboot(self):
        self.network.direct.return_value = (False, "host")
        monitor = self.monitor(Config(dry_run=False, auto_reboot=True))
        self.feed(monitor, 0, 30, 60, 90, 120, 130)
        self.assertIn("reboot_blocked", self.history())
        self.rebooter.reboot.assert_not_called()

    def test_route_events_invalidate_a_confirmation_even_if_snapshot_matches(self):
        monitor = self.monitor()
        self.feed(monitor, 0, 30, 60, 90, 120)
        self.network.changes.side_effect = [False, True]
        self.feed(monitor, 130)
        self.network.changes.side_effect = None
        self.feed(monitor, 150, 180, 210, 240, 270)
        self.assertNotIn("would_reboot", self.history())
        self.feed(monitor, 280)
        self.assertIn("would_reboot", self.history())

    def test_route_recheck_blocks_action(self):
        monitor = self.monitor(Config(dry_run=False, auto_reboot=True))
        self.feed(monitor, 0, 30, 60, 90, 120)
        self.network.snapshot.side_effect = [{"route": "A"}, {"route": "A"}, {"route": "VPN"}]
        self.feed(monitor, 130)
        self.assertIn("reboot_blocked", self.history())
        self.rebooter.reboot.assert_not_called()

    def test_partial_loss_http_and_dns_failures_do_not_trigger(self):
        for observations in (
            checks(losses=(1, .5, 0)),
            checks(web=("ok", "connect_failed")),
            checks(web=("protocol_error", "connect_failed")),
            {**checks(), "router_tcp": {"status": "failed"}},
            {**checks(), "icmp": {"a": {"status": "error"}}},
        ):
            with self.subTest(observations=observations):
                self.probes.collect.return_value = observations
                self.feed(self.monitor(), 0, 30, 60, 90, 120, 130)
                self.assertNotIn("confirmation_scheduled", self.history())

    def test_manual_round_preserves_confirmation_requirement(self):
        monitor = self.monitor()
        self.feed(monitor, 0, 30, 60, 90, 120)
        self.feed(monitor, 130, manual=True)
        self.assertIn("manual_diagnostic", self.history())
        self.assertNotIn("would_reboot", self.history())
        self.feed(monitor, 131)
        self.assertIn("would_reboot", self.history())

    def test_attempt_is_durable_before_dispatch_and_inhibits_retries(self):
        config = Config(dry_run=False, auto_reboot=True)
        monitor = self.monitor(config)

        def lost_response():
            self.assertEqual(self.store.last_reboot()[2], "pending")
            self.assertIn("before_reboot", self.history())
            raise TimeoutError("test secret")

        self.rebooter.reboot.side_effect = lost_response
        self.feed(monitor, 0, 30, 60, 90, 120, 130)
        _, started, _ = self.store.last_reboot()
        restarted = self.monitor(config)
        with patch("linkwatch.monitor.time.time", return_value=started + 301):
            self.feed(restarted, 150, 180, 210, 240, 270, 300, 330)
        self.assertEqual(self.store.last_reboot()[2], "unresolved")
        self.assertNotIn("test secret", self.database.read_bytes().decode(errors="ignore"))
        self.probes.collect.return_value = checks((0, 0, 0), ("ok", "ok"), "ok")
        self.feed(restarted, 360, 390, 420)
        self.assertEqual(self.store.last_reboot()[2], "recovered")
        self.probes.collect.return_value = checks()
        self.feed(restarted, 450, 480, 510, 520)
        self.rebooter.reboot.assert_called_once()

    def test_disabled_reboot_with_direct_route(self):
        self.feed(self.monitor(Config(dry_run=False)), 0, 30, 60, 90, 120, 130)
        self.assertIn("reboot_blocked", self.history())
        self.rebooter.reboot.assert_not_called()

    def test_missing_firmware_adapter_blocks_enabled_reboot(self):
        config = Config(dry_run=False, auto_reboot=True)
        monitor = Monitor(config, self.network, self.probes, self.store)
        self.feed(monitor, 0, 30, 60, 90, 120, 130)
        latest_event = read_records(self.database, False, 1)[0]
        self.assertEqual(latest_event["kind"], "reboot_blocked")
        self.assertEqual(latest_event["detail"]["reason"], "no verified firmware adapter")
        self.assertIsNone(self.store.last_reboot())


class EvidenceTests(unittest.TestCase):
    def test_missing_or_mismatched_direct_route_fails_closed(self):
        backend = LinuxNetwork.__new__(LinuxNetwork)
        isolation = Isolation("/run/netns/linkwatch", "eth2", "192.168.1.253",
                              "00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff")
        backend.config = Config(isolation=isolation)
        evidence = {
            "isolation": {"namespace_matches": True, "driver": "igc", "bus": "0000:06:00.0"},
            "links": [{"ifname": "lo"}, {"ifname": "eth2", "link_type": "ether",
                                       "address": isolation.interface_mac,
                                       "flags": ["UP", "LOWER_UP"]}],
            "addresses": [], "addresses6": [], "routes": [], "routes6": [],
            "rules": [{"priority": priority, "table": table, "src": "all"}
                      for priority, table in ((0, "local"), (32766, "main"), (32767, "default"))],
            "rules6": [], "nexthops": [],
            "neighbor": [{"lladdr": isolation.router_mac, "state": ["PERMANENT"]}],
            "lookups": {"1.1.1.1/tcp/443": [{"gateway": "192.168.1.254", "dev": "eth2",
                                             "prefsrc": isolation.address}]},
        }
        self.assertTrue(backend.direct(evidence)[0])
        for changed in (
            {"isolation": {"namespace_matches": False}}, {"neighbor": []},
            {"rules": [{"table": "vpn", "src": "all"}]}, {"nexthops": [{"id": 1}]},
            {"routes6": [{"dst": "default", "dev": "eth2"}]},
            {"lookups": {"1.1.1.1/tcp/443": [{"dev": "tun0"}]}},
        ):
            self.assertFalse(backend.direct({**evidence, **changed})[0])

    def test_probe_parsers_separate_transport_and_protocol_errors(self):
        with patch("linkwatch.probes.run", return_value=(1, "4 packets transmitted, 1 received", "")):
            self.assertEqual(ping("1.1.1.1", 4)["loss"], .75)
        with patch("linkwatch.probes.run", return_value=(2, "", "Permission denied")):
            self.assertEqual(ping("1.1.1.1", 4)["status"], "error")
        with patch("linkwatch.probes.run", return_value=(9, "communications error: timed out", "")):
            self.assertEqual(dns("1.1.1.1")["status"], "timeout")
        endpoint = Config().https[0]
        with patch("linkwatch.probes.run", return_value=(28, "000  0 0 3", "timed out")):
            self.assertEqual(https(endpoint)["status"], "connect_failed")
        with patch("linkwatch.probes.run", return_value=(28, "000 1.1.1.1 .05 0 3", "timed out")):
            self.assertEqual(https(endpoint)["status"], "protocol_error")
        with patch("linkwatch.probes.run", return_value=(0, "503 1.1.1.1 .01 .03 .1", "")):
            self.assertEqual(https(endpoint)["http"], 503)
            self.assertEqual(https(endpoint)["status"], "protocol_error")

    def test_config_safety_defaults_and_strict_boolean(self):
        self.assertEqual(load(Path("config.example.json")), Config())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps({"dry_run": "true"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load(path)


if __name__ == "__main__":
    unittest.main()
