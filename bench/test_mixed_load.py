import threading
import time
import unittest
from unittest.mock import Mock, patch

from bench.mixed_load import compare, datagram_metrics, evaluate, scheduled_requests, short_metrics


def window(received):
    sent = dict.fromkeys(range(100))
    replies = [(sequence, 100, True) for sequence in range(received)]
    return {"generator_valid": True, "reliable_exact": True,
            "udp": datagram_metrics(sent, replies)}


class MixedLoadTests(unittest.TestCase):
    def test_infinite_baseline_uses_absolute_gate(self):
        baseline = window(98)
        self.assertIsNone(baseline["udp"]["p99_ms"])
        self.assertEqual(compare(window(99), baseline), "pass")
        self.assertEqual(compare(window(98), baseline), "fail")

    def test_failed_transfer_is_a_failure(self):
        candidate = {**window(100), "reliable_exact": False}
        self.assertEqual(compare(candidate, window(100)), "fail")

    def test_incomplete_message_counts_as_missing(self):
        candidate = window(99)
        self.assertEqual(candidate["udp"]["missing"], 1)
        self.assertEqual(compare(candidate, window(100)), "fail")

    def test_early_byte_cap_is_invalid_fixture(self):
        candidate = {**window(100), "generator_valid": False}
        self.assertEqual(compare(candidate, window(100)), "insufficient")

    def test_all_udp_delays_use_sent_denominator(self):
        replies = [(seq, 34, True) for seq in range(94)]
        replies += [(0, 1, True), (95, 1, False)]
        measured = datagram_metrics(range(100), replies)
        self.assertEqual((measured["missing"], measured["duplicates"], measured["malformed"]),
                         (6, 1, 1))
        self.assertIsNone(measured["p95_ms"])
        self.assertIsNone(measured["p99_ms"])
        self.assertEqual(datagram_metrics(range(100), replies + [(95, 41, True)])["p95_ms"], 41)

    def test_scheduled_latency_includes_generator_lag_and_missed_slots(self):
        ok = {"outcome": "ok", "elapsed_seconds": .03, "scheduled_elapsed_seconds": .05,
              "start_lag_seconds": .02}
        rows = [ok] * 95 + [{"outcome": "timeout"}] * 4 + [{"outcome": "missed"}]
        measured = short_metrics(rows)
        self.assertEqual((measured["slots"], measured["ok"], measured["missed"]), (100, 95, 1))
        self.assertEqual((measured["start_lag_p99_ms"], measured["p95_ms"]), (20, 50))
        self.assertIsNone(measured["p99_ms"])
        rows[0] = {"outcome": "error"}
        self.assertIsNone(short_metrics(rows)["p95_ms"])

    def test_overdue_slots_are_counted_not_replayed(self):
        probe = Mock(interval=.05, stop=threading.Event())
        rows = scheduled_requests(probe, time.monotonic() - 10, 1)
        probe.attempt.assert_not_called()
        self.assertEqual(len(rows), 20)
        self.assertEqual([r["sequence"] for r in rows], list(range(20)))
        self.assertTrue(all(r["outcome"] == "missed" for r in rows))

    def test_full_worker_pool_records_misses_without_queueing(self):
        # A deterministic virtual clock; one worker remains occupied until shutdown.
        probe = Mock(interval=.25)
        probe.stop.wait.return_value = False
        with patch("bench.mixed_load.ThreadPoolExecutor") as executor, \
             patch("bench.mixed_load.MAX_FRESH_IN_FLIGHT", 1), \
             patch("bench.mixed_load.time.monotonic", side_effect=[0, 0, 0, .25, .25, .5, .5, .75]):
            pool = executor.return_value.__enter__.return_value
            pool.submit.return_value.done.return_value = False
            pool.submit.return_value.result.return_value = {"sequence": 0, "outcome": "timeout"}
            rows = scheduled_requests(probe, 0, 1)
            self.assertEqual(pool.submit.call_count, 1)
        self.assertEqual([r["sequence"] for r in rows], [0, 1, 2, 3])
        self.assertEqual([r.get("error") for r in rows[1:]], ["in-flight cap"] * 3)
        self.assertIsNone(short_metrics(rows)["p95_ms"])

    def test_mismatched_schedules_do_not_pass_comparison(self):
        closed = window(100)
        scheduled = {**closed, "short_schedule": {"interval_ms": 50}}
        self.assertEqual(evaluate(scheduled, closed, closed)["status"], "insufficient")
        self.assertEqual(evaluate(scheduled, scheduled, closed)["status"], "insufficient")
        self.assertEqual(evaluate({**scheduled, "reliable_exact": False},
                                  closed, closed)["status"], "fail")

    def test_scheduled_unanswered_requests_fail_the_existing_gate(self):
        rows = [{"outcome": "ok", "elapsed_seconds": .04}] * 20
        ref = {**window(100), "directions": {"up": {"goodput_mbps": 31}}, "short_requests": rows,
               "short_schedule": {"interval_ms": 50, "seconds": 1}}
        self.assertEqual(evaluate(ref, ref, ref)["status"], "pass")
        candidate = {**ref, "short_requests": rows[:18] + [{"outcome": "missed"}] * 2}
        self.assertEqual(evaluate(candidate, ref, ref)["status"], "fail")
