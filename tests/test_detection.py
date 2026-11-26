
import sys
import unittest

from pathlib import Path
from datetime import datetime, timedelta

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from authsentinel.main import (
    detect_threats,
    detect_failure_then_success
)


class TestThreatDetection(unittest.TestCase):

    def setUp(self):
        self.base_time = datetime(2026, 11, 26, 10, 0, 0)

    def make_event(self, seconds, username):
        return {
            "timestamp": self.base_time + timedelta(seconds=seconds),
            "username": username
        }

    def test_single_failed_login_is_low(self):
        events = [self.make_event(0, "fakeuser")]
        result = detect_threats({"192.0.2.10": events})
        self.assertEqual(result["192.0.2.10"]["severity"], "LOW")

    def test_repeated_failures_are_medium(self):
        events = [
            self.make_event(0, "admin"),
            self.make_event(10, "admin"),
            self.make_event(20, "admin")
        ]
        result = detect_threats({"192.0.2.20": events})
        self.assertEqual(result["192.0.2.20"]["severity"], "MEDIUM")
        self.assertEqual(result["192.0.2.20"]["window_attempts"], 3)

    def test_multiple_usernames_are_medium(self):
        events = [
            self.make_event(0, "admin"),
            self.make_event(10, "root"),
            self.make_event(20, "guest")
        ]
        result = detect_threats({"192.0.2.30": events})
        self.assertEqual(result["192.0.2.30"]["severity"], "MEDIUM")
        self.assertEqual(
            result["192.0.2.30"]["window_unique_usernames"], 3
        )

    def test_five_failures_are_high(self):
        events = [
            self.make_event(0, "admin"),
            self.make_event(5, "admin"),
            self.make_event(10, "admin"),
            self.make_event(15, "admin"),
            self.make_event(20, "admin")
        ]
        result = detect_threats({"192.0.2.40": events})
        self.assertEqual(result["192.0.2.40"]["severity"], "HIGH")
        self.assertEqual(result["192.0.2.40"]["window_attempts"], 5)

    def test_failed_then_successful_login_is_detected(self):
        failed = [
            self.make_event(0, "admin"),
            self.make_event(20, "admin"),
            self.make_event(40, "admin")
        ]
        successful = [self.make_event(60, "admin")]

        result = detect_failure_then_success(
            {"192.0.2.50": failed},
            {"192.0.2.50": successful}
        )

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["ip_address"], "192.0.2.50")
        self.assertEqual(result[0]["username"], "admin")
        self.assertEqual(result[0]["failed_attempts"], 3)

    def test_different_username_is_not_correlated(self):
        failed = [
            self.make_event(0, "admin"),
            self.make_event(20, "admin"),
            self.make_event(40, "admin")
        ]
        successful = [self.make_event(60, "guest")]

        result = detect_failure_then_success(
            {"192.0.2.50": failed},
            {"192.0.2.50": successful}
        )

        self.assertEqual(len(result), 0)

    def test_success_after_ten_minutes_is_not_correlated(self):
        failed = [
            self.make_event(0, "admin"),
            self.make_event(20, "admin"),
            self.make_event(40, "admin")
        ]
        successful = [self.make_event(641, "admin")]

        result = detect_failure_then_success(
            {"192.0.2.50": failed},
            {"192.0.2.50": successful}
        )

        self.assertEqual(len(result), 0)


if __name__ == "__main__":
    unittest.main()
