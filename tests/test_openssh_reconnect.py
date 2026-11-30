import threading
import unittest
from unittest.mock import patch

from pf import OpenSSHForwarder


class CompletedProcess:
    def __init__(self, return_code):
        self.return_code = return_code

    def wait(self):
        return self.return_code


class OpenSSHReconnectTests(unittest.TestCase):
    def setUp(self):
        self.logs = []
        self.statuses = []
        self.notifications = []
        self.forwarder = OpenSSHForwarder(
            lambda message, tag: self.logs.append((message, tag)),
            lambda text, status: self.statuses.append((text, status)),
            lambda title, message: self.notifications.append((title, message)),
        )
        self.command = ["ssh", "-N", "user@example.com"]

    def test_exit_255_restarts_ssh(self):
        reconnected_process = CompletedProcess(0)
        with (
            patch.object(OpenSSHForwarder, "RECONNECT_DELAY", 0),
            patch.object(
                self.forwarder, "_launch_process", return_value=reconnected_process
            ) as launch_process,
        ):
            self.forwarder.stop_event = threading.Event()
            self.forwarder._monitor_proc(
                CompletedProcess(255), self.command, self.forwarder.stop_event
            )

        launch_process.assert_called_once_with(self.command, self.forwarder.stop_event)
        self.assertIn(
            ("Proses SSH berhenti dengan kode exit: 255", "error"), self.logs
        )
        self.assertIn(
            ("SSH Reconnecting", "connecting"), self.statuses
        )
        self.assertEqual(self.statuses[-1], ("SSH Stopped", "idle"))

    def test_other_exit_codes_do_not_restart_ssh(self):
        stop_event = threading.Event()
        with patch.object(self.forwarder, "_launch_process") as launch_process:
            self.forwarder._monitor_proc(CompletedProcess(1), self.command, stop_event)

        launch_process.assert_not_called()
        self.assertEqual(self.statuses[-1], ("SSH Error", "error"))

    def test_notifies_after_maximum_reconnect_attempts(self):
        self.forwarder.MAX_RETRIES = 2
        stop_event = threading.Event()
        with (
            patch.object(OpenSSHForwarder, "RECONNECT_DELAY", 0),
            patch.object(
                self.forwarder,
                "_launch_process",
                side_effect=[CompletedProcess(255), CompletedProcess(255)],
            ) as launch_process,
        ):
            self.forwarder._monitor_proc(
                CompletedProcess(255), self.command, stop_event
            )

        self.assertEqual(launch_process.call_count, 2)
        self.assertEqual(
            self.notifications,
            [("Reconnect SSH Gagal", "Koneksi SSH gagal setelah 2 percobaan reconnect.")],
        )
        self.assertEqual(self.statuses[-1], ("SSH Error", "error"))


if __name__ == "__main__":
    unittest.main()
