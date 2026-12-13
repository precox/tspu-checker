from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tspu_checker.__main__ import run_amneziawg
from tspu_checker.adapters.amneziawg import Peer, peer_mapping, snapshot, windows
from tspu_checker.https import check
from tspu_checker.incident import timeline
from tspu_checker.model import Labels
from tspu_checker.telemetry import coverage


SERVER = Labels("cascade", "vpn", "exit-node", "host", "server")
CLIENT = Labels("cascade", "vpn", "phone", "wifi", "client")
START = datetime(2030, 1, 1, tzinfo=timezone.utc)
END = START + timedelta(seconds=10)


class AmneziaWGTests(unittest.TestCase):
    @patch("tspu_checker.__main__.write_observation")
    @patch("tspu_checker.__main__.time.sleep")
    @patch("tspu_checker.__main__.amneziawg.sample")
    def test_slow_collection_uses_actual_sample_bounds(self, sample, sleep, write):
        delayed = START + timedelta(seconds=3)
        sample.side_effect = [
            (START, {"detect": Peer("peer-red", 100, 200, 0)}),
            (delayed, {"detect": Peer("peer-red", 110, 205, 0)}),
        ]
        args = SimpleNamespace(peer=["detect=192.0.2.8/32"], interface="awg0",
                               docker_container="amnezia-awg2", samples=2, interval=1)
        self.assertEqual(run_amneziawg(SERVER, args), 0)
        sleep.assert_called_once_with(1)
        self.assertEqual(write.call_count, 1)
        observation = write.call_args.args[0]
        self.assertEqual((observation.window_start, observation.observed_at), (START, delayed))
        self.assertEqual((observation.metrics["rx_bytes"], observation.metrics["tx_bytes"]), (10, 5))

    @patch("tspu_checker.adapters.amneziawg.subprocess.run")
    def test_collects_only_selected_peer_without_requesting_secrets(self, run):
        run.side_effect = [
            SimpleNamespace(stdout="peer-red\t192.0.2.8/32, 2001:db8::8/128\npeer-blue\t192.0.2.9/32\n"),
            SimpleNamespace(stdout="peer-red\t100\t200\npeer-blue\t63\t54\n"),
            SimpleNamespace(stdout="peer-blue\t0\npeer-red\t1893456000\n"),
        ]
        result = snapshot("awg0", "amnezia-awg2", peer_mapping(["detect=192.0.2.8/32"]))
        self.assertEqual(result, {"detect": Peer("peer-red", 100, 200, 1893456000)})
        self.assertEqual(
            [call.args[0] for call in run.call_args_list],
            [["docker", "exec", "amnezia-awg2", "awg", "show", "awg0", field]
             for field in ("allowed-ips", "transfer", "latest-handshakes")],
        )

    def test_zero_reset_and_missing_are_distinct(self):
        original = Peer("old-key", 100, 200, int(START.timestamp()))
        observations = list(windows(
            SERVER, {"steady": original, "reset": original, "missing": original},
            {"steady": original, "reset": Peer("old-key", 1, 2, 0), "missing": None}, START, END,
        ))
        self.assertEqual(observations[0].metrics,
                         {"handshake_seen": 1, "handshake_age_ms": 10000, "rx_bytes": 0, "tx_bytes": 0})
        self.assertEqual((observations[1].reason, observations[1].metrics),
                         ("counter_discontinuity", {"handshake_seen": 0}))
        self.assertEqual((observations[2].reason, observations[2].metrics), ("peer_unavailable", {}))
        self.assertNotIn("old-key", json.dumps([item.as_dict() for item in observations]))

    def test_same_window_different_profiles_do_not_conflict(self):
        old = Peer("peer", 100, 200, 0)
        new = Peer("peer", 101, 202, 0)
        rows = list(windows(SERVER, {"one": old, "two": old}, {"one": new, "two": old}, START, END))
        streams = coverage(rows, START, END)["streams"]
        self.assertEqual([(row["profile"], row["conflicting_windows"]) for row in streams],
                         [("one", 0), ("two", 0)])
        report = timeline(rows, "cascade", "vpn", START, END, set(), [])
        self.assertEqual([event["profile"] for event in report["events"]], ["one", "two"])
        self.assertEqual(report["events"][0]["counters"]["rx_bytes"], 1)

    @patch("tspu_checker.https.http.client.HTTPSConnection")
    def test_trace_verifies_ip_and_rejects_duplicate_fields(self, connection):
        response = connection.return_value.getresponse.return_value
        response.status = 200
        response.read.side_effect = [
            b"h=example.org\nip=192.0.2.10\ntls=TLSv1.3\n", b"ip=192.0.2.10\nip=192.0.2.10\n",
        ]
        opts = dict(attempt="first", profile="one", ip_format="cloudflare-trace")
        args = (CLIENT, "tunnel", "https://example.org/cdn-cgi/trace", 3, "192.0.2.10")
        good, bad = check(*args, **opts), check(*args, **opts)
        self.assertTrue(good.egress_verified)
        self.assertNotIn("192.0.2.10", json.dumps(good.as_dict()))
        self.assertEqual(bad.reason, "invalid_ip_response")
        events = timeline([good], "cascade", "vpn", good.observed_at - timedelta(seconds=1),
                          good.observed_at + timedelta(seconds=1), set(), [])["events"]
        self.assertEqual(events[0]["elapsed_ms"], good.metrics["elapsed_ms"])
        self.assertEqual(events[0]["profile"], "one")
