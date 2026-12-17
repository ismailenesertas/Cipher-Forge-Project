"""gui.py komut satırı parametreleri: okuma, doğrulama ve pencere alanlarına uygulama (pencere açmadan)."""

import contextlib
import io
import os
import sys
import unittest
from types import SimpleNamespace

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "Client"))

try:
    import gui  # noqa: E402
except ImportError:  # customtkinter kurulu değilse
    gui = None


class FakeEntry:
    def __init__(self, value=""):
        self.value = value

    def delete(self, start, end):
        self.value = ""

    def insert(self, index, text):
        self.value = text + self.value


class FakeMenu:
    def __init__(self, value):
        self.value = value

    def set(self, value):
        self.value = value


def fake_app():
    app = SimpleNamespace(
        host_entry=FakeEntry("127.0.0.1"), port_entry=FakeEntry("5000"), name_entry=FakeEntry(),
        mode_menu=FakeMenu("Güvensiz"), kex_menu=FakeMenu("KYBER"),
        mode_changes=[], scheduled=[])
    app._mode_changed = app.mode_changes.append
    app._connect = object()
    app.after = lambda delay, func: app.scheduled.append((delay, func))
    return app


def parse_error(argv):
    with contextlib.redirect_stderr(io.StringIO()):
        with unittest.TestCase().assertRaises(SystemExit):
            gui.parse_args(argv)


@unittest.skipIf(gui is None, "customtkinter kurulu değil")
class GuiArgsTests(unittest.TestCase):
    def test_no_arguments_keep_window_defaults(self):
        app = fake_app()
        gui.apply_args(app, gui.parse_args([]))
        self.assertEqual((app.host_entry.value, app.port_entry.value, app.name_entry.value),
                         ("127.0.0.1", "5000", ""))
        self.assertEqual((app.mode_menu.value, app.kex_menu.value), ("Güvensiz", "KYBER"))
        self.assertEqual((app.mode_changes, app.scheduled), ([], []))

    def test_all_fields_are_filled(self):
        app = fake_app()
        args = gui.parse_args(["--host", "172.20.10.2", "--port", "5050", "--name", "ali",
                               "--mode", "secure", "--kex", "dh"])
        gui.apply_args(app, args)
        self.assertEqual((app.host_entry.value, app.port_entry.value, app.name_entry.value),
                         ("172.20.10.2", "5050", "ali"))
        self.assertEqual(app.mode_menu.value, "Güvenli")
        self.assertEqual(app.mode_changes, ["Güvenli"])      # yöntem menüsü etkinleşsin
        self.assertEqual(app.kex_menu.value, "DH")           # küçük harf de kabul edilir
        self.assertEqual(app.scheduled, [])                  # --connect yoksa bağlanmaz

    def test_insecure_mode_label(self):
        app = fake_app()
        gui.apply_args(app, gui.parse_args(["--mode", "insecure"]))
        self.assertEqual(app.mode_menu.value, "Güvensiz")

    def test_connect_schedules_connection_after_window_draws(self):
        app = fake_app()
        gui.apply_args(app, gui.parse_args(["--host", "172.20.10.2", "--name", "veli", "--connect"]))
        self.assertEqual(len(app.scheduled), 1)
        delay, func = app.scheduled[0]
        self.assertGreater(delay, 0)
        self.assertIs(func, app._connect)

    def test_invalid_arguments_are_rejected(self):
        for argv in (["--port", "0"], ["--port", "70000"], ["--port", "abc"],
                     ["--mode", "guvenli"], ["--kex", "AES"], ["--connect"]):
            with self.subTest(argv=argv):
                parse_error(argv)


if __name__ == "__main__":
    unittest.main()
