import unittest
from unittest.mock import Mock, patch

import pf


class FakeRoot:
    def after(self, delay, callback):
        callback()


class DesktopNotificationTests(unittest.TestCase):
    def setUp(self):
        self.app = pf.SSHMultiPortForwarderApp.__new__(
            pf.SSHMultiPortForwarderApp
        )
        self.app.root = FakeRoot()
        self.app.log = Mock()

    def test_uses_native_notification_when_available(self):
        with (
            patch.object(pf, "native_notification") as native,
            patch.object(pf.messagebox, "showerror") as popup,
        ):
            self.app.show_notification("SSH reconnect failed", "Retry limit reached")

        native.notify.assert_called_once_with(
            title="SSH reconnect failed",
            message="Retry limit reached",
            app_name="SSH Multi-Port Forwarder",
            timeout=10,
        )
        popup.assert_not_called()

    def test_falls_back_to_popup_when_native_notification_fails(self):
        with (
            patch.object(pf, "native_notification") as native,
            patch.object(pf.messagebox, "showerror") as popup,
        ):
            native.notify.side_effect = RuntimeError("desktop service unavailable")
            self.app.show_notification("SSH reconnect failed", "Retry limit reached")

        self.app.log.assert_called_once_with(
            "Notifikasi desktop gagal: desktop service unavailable", "warning"
        )
        popup.assert_called_once_with(
            "SSH reconnect failed", "Retry limit reached"
        )

    def test_falls_back_to_popup_when_plyer_is_unavailable(self):
        with (
            patch.object(pf, "native_notification", None),
            patch.object(pf.messagebox, "showerror") as popup,
        ):
            self.app.show_notification("SSH reconnect failed", "Retry limit reached")

        self.app.log.assert_called_once_with(
            "Plyer tidak tersedia; menggunakan popup Tkinter.", "warning"
        )
        popup.assert_called_once_with(
            "SSH reconnect failed", "Retry limit reached"
        )


if __name__ == "__main__":
    unittest.main()
