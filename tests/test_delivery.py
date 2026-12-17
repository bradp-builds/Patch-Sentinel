"""Regression tests for ratelimit."""

import io
import json
import logging
import sqlite3
import tempfile
import unittest
import urllib.error
from contextlib import ExitStack
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import patch_sentinel as app
from tests.support import CONFIG, CVE, NOW, OTHER_CVE, WEBHOOK, archive, record


class RateLimitTests(unittest.TestCase):
    def setUp(self):
        self.db = app.Database(":memory:", now=NOW)
        self.addCleanup(self.db.close)
        self.elapsed = 0.0
        self.sleeps = []
        stack = self.enterContext(ExitStack())
        stack.enter_context(patch.object(app.time, "monotonic", side_effect=lambda: self.elapsed))
        stack.enter_context(patch.object(app.time, "sleep", side_effect=self.sleep))
        self.log = io.StringIO()
        logger = logging.Logger("test_delivery", level=logging.INFO)
        logger.addHandler(logging.StreamHandler(self.log))
        stack.enter_context(patch.object(app, "logger", logger))

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.elapsed += seconds

    def deliver(self, outcomes, now=NOW):
        summary = app.RunSummary()
        with patch.object(app, "send_notification", side_effect=outcomes) as send:
            app.deliver_pending(CONFIG, self.db, now, summary)
        return summary, send

    def test_download_time_is_included_in_persisted_cooldown(self):
        def fetch(url):
            self.elapsed += 1
            return archive(record())

        with (
            patch.object(app, "fetch_url", side_effect=fetch),
            patch.object(
                app,
                "send_notification",
                return_value=app.DeliveryResult(False, retry_after=3600, rate_limited=True),
            ),
        ):
            app.run_pipeline(CONFIG, self.db, now=NOW)
        self.assertAlmostEqual((self.db.delivery_not_before() - NOW).total_seconds(), 3624.05)

    def test_invalid_server_delays_are_ignored(self):
        for value in (None, "oops", "nan", "inf", -1, True, 10**1000):
            with self.subTest(value=value):
                self.assertIsNone(app.delay_seconds(value))

    def test_short_429_waits_and_retries_without_losing_alert(self):
        self.db.queue(CVE, record(), NOW)
        summary, send = self.deliver(
            [app.DeliveryResult(False, retry_after=2, rate_limited=True), app.DeliveryResult(True)]
        )
        self.assertEqual(send.call_count, 2)
        self.assertAlmostEqual(sum(self.sleeps), 3)
        output = self.log.getvalue()
        self.assertIn("retry=1 minimum_wait=3s interval=1.00s", output)
        self.assertIn("effective_wait=3.000s", output)
        self.assertIn("Discord cooldown | waiting 3.00 seconds", output)
        self.assertIn(f"Discord retry | {CVE} | attempt=1", output)
        self.assertEqual(summary.sent, 1)
        self.assertEqual(summary.exit_code, 0)
        self.assertTrue(self.db.has_notified(CVE))

    def test_successful_response_paces_next_notification(self):
        self.db.queue(CVE, record(), NOW)
        self.db.queue(OTHER_CVE, record(cve_id=OTHER_CVE), NOW)
        summary, send = self.deliver(
            [app.DeliveryResult(True, retry_after=2), app.DeliveryResult(True)]
        )
        self.assertEqual(send.call_count, 2)
        self.assertAlmostEqual(sum(self.sleeps), 2.05)
        self.assertEqual(summary.sent, 2)

    def test_long_cooldown_is_persisted_and_next_run_does_not_send_early(self):
        self.db.queue(CVE, record(), NOW)
        summary, send = self.deliver(
            [app.DeliveryResult(False, retry_after=3600, rate_limited=True)]
        )
        send.assert_called_once()
        self.assertEqual(self.sleeps, [])
        self.assertEqual(summary.pending, 1)
        self.assertGreater(self.db.delivery_not_before(), NOW + timedelta(hours=1))
        summary, send = self.deliver([], now=NOW + timedelta(minutes=10))
        send.assert_not_called()
        self.assertEqual(summary.pending, 1)
        summary, send = self.deliver([app.DeliveryResult(True)], now=NOW + timedelta(hours=2))
        send.assert_called_once()
        self.assertEqual(summary.sent, 1)

    def test_repeated_429_retries_are_bounded(self):
        self.db.queue(CVE, record(), NOW)
        summary, send = self.deliver(
            [app.DeliveryResult(False, retry_after=0, rate_limited=True)] * 4
        )
        self.assertEqual(send.call_count, 4)
        self.assertEqual(summary.pending, 1)
        self.assertEqual(summary.errors, 0)
        self.assertEqual(summary.exit_code, 0)
        self.assertEqual(summary.rate_limits, 4)
        self.assertEqual(self.sleeps, [3, 6, 12])
        self.assertIn("reason=retry_limit discord_429s=4", self.log.getvalue())
        self.assertEqual(self.log.getvalue().count("Discord retry |"), 3)

    def test_pacing_recalculates_across_windows_and_finishes_without_delay(self):
        for i in range(7):
            key = f"CVE-2025-{1000 + i}"
            self.db.queue(key, record(cve_id=key), NOW)
        config = replace(CONFIG, test_mode=False, webhook_url=WEBHOOK)
        windows = [(2, 1.5), (1, 0.7), (3, 1.2), (2, 0.75), (2, 0.4), (1, 0.2), (0, 0.1)]
        with patch.object(app.urllib.request, "urlopen") as request:
            headers = request.return_value.__enter__.return_value

            def respond(*args, **kwargs):
                count, reset = windows[request.call_count - 1]
                headers.headers = {
                    "X-RateLimit-Remaining": str(count),
                    "X-RateLimit-Reset-After": str(reset),
                }
                return request.return_value

            request.side_effect = respond
            summary = app.RunSummary()
            app.deliver_pending(config, self.db, NOW, summary)
        self.assertEqual(summary.sent, 7)
        self.assertEqual(self.sleeps, [0.8, 0.75, 0.45, 0.425])
        self.assertEqual(
            self.db.delivery_not_before(), NOW + timedelta(seconds=self.elapsed + 0.15)
        )

    def test_invalid_headers_use_fallback(self):
        config = replace(CONFIG, test_mode=False, webhook_url=WEBHOOK)
        for count, reset in [("-1", "1"), ("1.5", "2"), ("3", "nan"), ("0", "bad"), (None, "2")]:
            with (
                self.subTest(count=count, reset=reset),
                patch.object(app.urllib.request, "urlopen") as request,
            ):
                request.return_value.__enter__.return_value.headers = {
                    "X-RateLimit-Remaining": count,
                    "X-RateLimit-Reset-After": reset,
                }
                result = app.send_notification(config, app.parse_cve(CVE, record()), "Linux")
                self.assertEqual(result.pacing_delay(5, 0.5), 0.5)

    def test_proactive_delay_respects_budget(self):
        for key in (CVE, OTHER_CVE, "CVE-2025-9999"):
            self.db.queue(key, record(cve_id=key), NOW)
        summary, send = self.deliver([app.DeliveryResult(True, remaining=1, reset_after=500)])
        send.assert_called_once()
        self.assertEqual((summary.pending, summary.exit_code), (2, 0))
        self.assertEqual(self.sleeps, [])

    def test_batch_pacing(self):
        for i in range(6):
            key = f"CVE-2025-{1000 + i}"
            self.db.queue(key, record(cve_id=key), NOW)
        ok = app.DeliveryResult(True)
        limit = app.DeliveryResult(False, rate_limited=True)
        with patch.object(
            app,
            "send_notification",
            side_effect=[
                ok,
                ok,
                ok,
                limit,
                app.DeliveryResult(True, remaining=5, reset_after=1),
                limit,
                ok,
                ok,
            ],
        ):
            summary = app.RunSummary()
            app.deliver_pending(
                replace(CONFIG, test_mode=False, webhook_url=WEBHOOK), self.db, NOW, summary
            )
        self.assertEqual(self.sleeps, [0.5, 3, 1, 6, 2])
        self.assertEqual(summary.sent, 6)

    def test_backlog_survives_reopen_and_recovers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.sqlite"
            with app.Database(path, now=NOW) as db:
                for key in (CVE, OTHER_CVE):
                    db.queue(key, record(cve_id=key), NOW)
                db.defer_delivery(NOW + timedelta(hours=4))
            for hour, code in enumerate([0, 0, 1, 1, 0]):
                with (
                    app.Database(path, now=NOW) as db,
                    patch.object(
                        app,
                        "send_notification",
                        side_effect=[
                            app.DeliveryResult(True),
                            app.DeliveryResult(False, rate_limited=True, retry_after=600),
                        ],
                    ) as send,
                ):
                    summary = app.RunSummary()
                    app.deliver_pending(CONFIG, db, NOW + timedelta(hours=hour), summary)
                    self.assertEqual(summary.exit_code, code)
                    self.assertEqual(send.call_count, 2 if hour == 4 else 0)
            with (
                app.Database(path, now=NOW) as db,
                patch.object(
                    app, "send_notification", return_value=app.DeliveryResult(True)
                ) as send,
            ):
                summary = app.RunSummary()
                app.deliver_pending(CONFIG, db, NOW + timedelta(hours=5), summary)
                send.assert_called_once()
                self.assertEqual((summary.pending, summary.stalled_runs), (0, 0))

    def test_delivery_budget_preserves_remainder_and_caps_each_sleep(self):
        self.db.queue(CVE, record(), NOW)
        summary, send = self.deliver(
            [app.DeliveryResult(False, retry_after=150, rate_limited=True)] * 2
        )
        self.assertEqual(send.call_count, 2)
        self.assertLess(sum(self.sleeps), app.DELIVERY_BUDGET_SECONDS)
        self.assertTrue(all(delay <= 60 for delay in self.sleeps))
        self.assertEqual(summary.pending, 1)

    def test_queued_alert_can_be_delivered_after_publication_window(self):
        self.db.queue(CVE, record(age=25), NOW - timedelta(hours=2))
        summary, send = self.deliver([app.DeliveryResult(True)])
        send.assert_called_once()
        self.assertEqual(summary.sent, 1)

    def test_updating_pending_alert_does_not_extend_deadline(self):
        queued = NOW - timedelta(hours=23)
        self.db.queue(CVE, record(age=24), queued)
        self.db.queue(CVE, record(age=24, score=9), NOW)
        self.assertEqual(datetime.fromisoformat(self.db.pending()[0][2]), queued)
        summary, send = self.deliver([], now=NOW + timedelta(hours=1))
        send.assert_not_called()
        self.assertEqual(summary.expired, 1)
        self.assertEqual(summary.exit_code, 1)
        self.assertEqual(self.db.pending(), [])

    def test_expired_alerts_are_cleaned_even_when_first_delivery_stops_batch(self):
        self.db.queue(CVE, record(), NOW)
        self.db.queue(OTHER_CVE, record(cve_id=OTHER_CVE), NOW - timedelta(hours=24))
        summary, send = self.deliver([app.DeliveryResult(False, True)])
        send.assert_called_once()
        self.assertEqual(summary.expired, 1)
        self.assertEqual(summary.pending, 1)

    def test_unknown_retry_timing_stops_without_busy_retry(self):
        self.db.queue(CVE, record(), NOW)
        summary, send = self.deliver([app.DeliveryResult(False, True)])
        send.assert_called_once()
        self.assertEqual(self.sleeps, [])
        self.assertEqual(summary.pending, 1)

    def test_short_run_defers_batch_once_when_server_wait_exceeds_budget(self):
        for i in range(63):
            key = f"CVE-2026-{153000 + i}"
            self.db.queue(key, record(cve_id=key), NOW)

        def responses():
            for _ in range(43):
                yield app.DeliveryResult(True)
            self.elapsed = 25
            yield app.DeliveryResult(False, retry_after=300, rate_limited=True)

        summary, send = self.deliver(responses())
        self.assertEqual((summary.sent, summary.pending, summary.exit_code), (43, 20, 0))
        self.assertEqual(send.call_count, 44)
        self.assertEqual(self.sleeps, [])
        output = self.log.getvalue()
        self.assertIn("CVE-2026-153043 | retry=1", output)
        self.assertIn("effective_wait=300.050s", output)
        self.assertIn("elapsed=25.000s remaining=275.000s reserved=30s", output)
        self.assertIn("required=330.050s available=275.000s", output)
        self.assertEqual(output.count("reason=insufficient_budget"), 1)
        self.assertNotIn("Discord retry |", output)

    def test_persisted_wait_can_outlast_one_alert_without_blocking_another(self):
        self.db.queue(CVE, record(), NOW - app.DELIVERY_TTL + timedelta(seconds=2))
        self.db.queue(OTHER_CVE, record(cve_id=OTHER_CVE), NOW)
        until = NOW + timedelta(seconds=5)
        self.db.defer_delivery(until)
        summary, send = self.deliver([app.DeliveryResult(True)])
        self.assertEqual((summary.pending, summary.sent), (1, 1))
        self.assertEqual(send.call_args.args[1].cve_id, OTHER_CVE)
        self.assertIn(f"persisted_until={until.isoformat()}", self.log.getvalue())
        self.assertIn(f"{CVE} | reason=delivery_deadline", self.log.getvalue())

    def test_rate_limit_logs_only_safe_values_and_keeps_header_precedence(self):
        config = replace(CONFIG, test_mode=False, webhook_url=WEBHOOK)
        headers = {
            "Retry-After": "1.25",
            "X-RateLimit-Remaining": "0",
            "X-RateLimit-Reset-After": "4.5",
        }
        body = json.dumps({"retry_after": 3, "message": "private message"}).encode()
        for fields in (headers, {"Retry-After": WEBHOOK}, {}):
            error = urllib.error.HTTPError(WEBHOOK, 429, "limited", fields, io.BytesIO(body))
            with patch.object(app.urllib.request, "urlopen", side_effect=error):
                result = app.send_notification(config, app.parse_cve(CVE, record()), "Linux")
                self.assertEqual(result.retry_after, 1.25 if fields == headers else 3)
        output = self.log.getvalue()
        self.assertIn("Retry-After=1.25 json_retry_after=3.0", output)
        self.assertIn(
            "X-RateLimit-Remaining=0 X-RateLimit-Reset-After=4.5 server_wait=1.25s", output
        )
        self.assertIn("Retry-After=invalid", output)
        self.assertIn("Retry-After=missing", output)
        self.assertNotIn(WEBHOOK, output)
        self.assertNotIn("private message", output)

    def test_rate_limit_header_and_body_parsing(self):
        config = replace(CONFIG, test_mode=False, webhook_url=WEBHOOK)
        for headers, body, expected in (
            ({"Retry-After": "1.25"}, b"{}", 1.25),
            ({}, b'{"retry_after": 2.5}', 2.5),
            ({"Retry-After": "nan"}, b'{"retry_after": 3}', 3),
            ({}, b"not JSON", None),
            ({}, b'{"retry_after": -1}', None),
        ):
            error = urllib.error.HTTPError(WEBHOOK, 429, "rate limited", headers, io.BytesIO(body))
            with (
                self.subTest(headers=headers, body=body),
                patch.object(app.urllib.request, "urlopen", side_effect=error),
            ):
                result = app.send_notification(config, app.parse_cve(CVE, record()), "Linux")
            self.assertFalse(result.success)
            self.assertFalse(result.stop_batch)
            self.assertTrue(result.rate_limited)
            self.assertEqual(result.retry_after, expected)
            self.assertTrue(error.closed)

    def test_successful_response_reads_remaining_and_reset_headers(self):
        config = replace(CONFIG, test_mode=False, webhook_url=WEBHOOK)
        with patch.object(app.urllib.request, "urlopen") as request:
            request.return_value.__enter__.return_value.headers = {
                "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset-After": "0.75",
            }
            result = app.send_notification(config, app.parse_cve(CVE, record()), "Linux")
        self.assertTrue(result.success)
        self.assertEqual(result.retry_after, 0.75)

    def test_legacy_queue_migration_sets_deadline_once_and_preserves_cooldown(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "state.sqlite")
            connection = sqlite3.connect(path)
            with connection:
                connection.execute(
                    "CREATE TABLE pending_notifications (cve_id TEXT PRIMARY KEY, record TEXT NOT NULL)"
                )
                connection.execute(
                    "INSERT INTO pending_notifications VALUES (?, ?)", (CVE, json.dumps(record()))
                )
            connection.close()
            with app.Database(path, now=NOW) as db:
                self.assertEqual(datetime.fromisoformat(db.pending()[0][2]), NOW)
                db.defer_delivery(NOW + timedelta(minutes=10))
            with app.Database(path, now=NOW + timedelta(hours=1)) as db:
                self.assertEqual(datetime.fromisoformat(db.pending()[0][2]), NOW)
                self.assertEqual(db.delivery_not_before(), NOW + timedelta(minutes=10))
