"""Connection lifecycle checks without a Tk window or network."""
import asyncio
from concurrent.futures import Future
from contextlib import ExitStack
from queue import Queue
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

from Client import gui
from Client.client_core import Client

State = gui.ConnectionState


class HeadlessGui:
    connected = gui.CipherForgeGui.connected
    _append = None

    def __getattr__(self, name):
        return getattr(gui.CipherForgeGui, name).__get__(self)


class GuiConnectionTests(unittest.TestCase):
    def setUp(self):
        app = self.app = HeadlessGui()
        app.connection_state = State.IDLE
        app._attempt = app.client = app._close_destination = app._close_future = None
        app.loop = object()
        app.events = Queue()
        app.after = Mock()
        app._append = Mock()
        app._add_message = Mock(return_value=Mock())
        app._pending_messages = {}
        for name in (
            "host_entry", "port_entry", "name_entry", "mode_menu", "kex_menu", "theme_menu",
            "connect_button", "disconnect_button", "message_entry", "send_button", "file_button",
            "status", "badge", "details",
        ):
            setattr(app, name, Mock())
        self.configure("localhost", "5000", "Ada", "Güvensiz", "KYBER")
        patches = ExitStack()
        self.addCleanup(patches.close)
        self.factory = patches.enter_context(patch.object(gui, "Client", side_effect=self.make_client))
        self.error = patches.enter_context(patch.object(gui.messagebox, "showerror"))
        self.dialog = patches.enter_context(patch.object(gui.filedialog, "askopenfilename"))
        self.submit = patches.enter_context(
            patch.object(gui.asyncio, "run_coroutine_threadsafe", side_effect=self.capture))
        self.jobs = []

    def configure(self, host, port, name, mode, kex):
        for widget, value in zip((self.app.host_entry, self.app.port_entry, self.app.name_entry,
                                  self.app.mode_menu, self.app.kex_menu), (host, port, name, mode, kex)):
            widget.get.return_value = value

    def capture(self, coroutine, loop):
        coroutine.close()
        future = Future()
        self.jobs.append(future)
        return future

    def make_client(self, name, **callbacks):
        mode = gui._MODES[self.app.mode_menu.get()]
        return SimpleNamespace(
            connect=AsyncMock(), close=AsyncMock(), send_text=AsyncMock(), send_file=AsyncMock(),
            session_info=dict(mode=mode, kex=self.app.kex_menu.get(), handshake_ms=12,
                              key_fingerprint="test-fingerprint"), **callbacks)

    def complete(self, error=None):
        if error is None:
            self.jobs[-1].set_result(None)
        else:
            self.jobs[-1].set_exception(error)
        self.app._drain_events()

    def state_is(self, state, *, settings=False, method=False, disconnect=False, send=False):
        app = self.app
        self.assertIs(app.connection_state, state)
        self.assertEqual(app.connected, send)
        for widget, enabled in (
            (app.host_entry, settings), (app.port_entry, settings), (app.name_entry, settings),
            (app.mode_menu, settings), (app.connect_button, settings), (app.kex_menu, method),
            (app.disconnect_button, disconnect), (app.message_entry, send), (app.send_button, send),
            (app.file_button, send),
        ):
            self.assertEqual(widget.configure.call_args.kwargs["state"], "normal" if enabled else "disabled")
        app.theme_menu.configure.assert_not_called()
        if not send:
            app.badge.configure.assert_called_with(text="Oturum yok", text_color=gui._MUTED)
            app.details.configure.assert_called_with(text="")

    def test_widget_matrix_and_duplicate_actions(self):
        app = self.app
        app._set_state(State.IDLE)
        self.state_is(State.IDLE, settings=True)
        inactive_color = app.connect_button.configure.call_args.kwargs["fg_color"]
        app.mode_menu.get.return_value = "Güvenli"
        app._set_state(State.IDLE)
        self.state_is(State.IDLE, settings=True, method=True)
        app._choose_pdf()
        app._connect()
        self.state_is(State.CONNECTING)
        self.assertNotEqual(app.connect_button.configure.call_args.kwargs["fg_color"], inactive_color)
        app._connect()
        app._send_text()
        app._choose_pdf()
        self.factory.assert_called_once()
        self.submit.assert_called_once()
        self.dialog.assert_not_called()
        self.complete()
        self.state_is(State.CONNECTED, disconnect=True, send=True)
        app.badge.configure.assert_called_with(text="GÜVENLİ · KYBER", text_color=gui._SECURE)
        self.assertIn("test-fingerprint", app.details.configure.call_args.kwargs["text"])
        app._connect()
        self.factory.assert_called_once()
        client = app.client
        app._disconnect()
        self.state_is(State.DISCONNECTING)
        app._disconnect()
        app._send_text()
        app._choose_pdf()
        client.close.assert_called_once()
        client.send_text.assert_not_called()
        client.send_file.assert_not_called()
        self.dialog.assert_not_called()
        self.complete()
        self.state_is(State.IDLE, settings=True, method=True)
        self.assertIsNone(app.client)

    def test_invalid_inputs_do_not_create_client_or_submit_work(self):
        cases = [("", "5000", "Ada"), ("  ", "5000", "Ada"),
                 ("localhost", "5000", ""), ("localhost", "5000", "  ")]
        cases.extend(("localhost", port, "Ada") for port in ("", "abc", "1.5", "-1", "0", "65536"))
        for host, port, name in cases:
            with self.subTest(host=host, port=port, name=name):
                self.configure(host, port, name, "Güvensiz", "KYBER")
                self.app._connect()
                self.assertIs(self.app.connection_state, State.IDLE)
        self.assertEqual(self.error.call_count, len(cases))
        self.assertIn("1–65535", self.error.call_args.args[1])
        self.factory.assert_not_called()
        self.submit.assert_not_called()

    def test_api_values_and_reconnection_with_changed_mode_and_method(self):
        cases = (
            ("localhost", 1, "Güvensiz", "KYBER", "insecure"),
            ("example.test", 65535, "Güvenli", "RSA", "secure"),
            ("127.0.0.1", 5000, "Güvenli", "DH", "secure"),
            ("::1", 5000, "Güvenli", "ECC", "secure"),
            ("localhost", 5000, "Güvenli", "KYBER", "secure"),
        )
        previous = None
        for host, port, label, kex, mode in cases:
            with self.subTest(mode=mode, kex=kex):
                self.configure(host, str(port), "Ada", label, kex)
                self.app._connect()
                self.app.badge.configure.assert_called_with(text="Oturum yok", text_color=gui._MUTED)
                client = self.app.client
                self.assertIsNot(client, previous)
                client.connect.assert_called_once_with(host, port, mode=mode, kex=kex)
                self.complete()
                text = self.app.badge.configure.call_args.kwargs["text"]
                self.assertEqual(text, f"GÜVENLİ · {kex}" if mode == "secure" else "GÜVENSİZ · ŞİFRESİZ")
                self.assertEqual(self.app.badge.configure.call_args.kwargs["text_color"],
                                 gui._SECURE if mode == "secure" else gui._INSECURE)
                if mode == "secure":
                    self.assertIn("12.0 ms", self.app.details.configure.call_args.kwargs["text"])
                    self.assertIn("test-fingerprint", self.app.details.configure.call_args.kwargs["text"])
                self.app._disconnect()
                self.complete()
                self.assertIsNone(self.app.client)
                self.app.details.configure.assert_called_with(text="")
                previous = client

    def test_failed_connections_close_the_same_client_before_retry(self):
        for reason in ("TCP reddi", "HELLO yazımı", "İlk yanıt okuma", "Güvenli el sıkışma"):
            with self.subTest(reason=reason):
                self.app._connect()
                client = self.app.client
                self.complete(OSError(reason))
                client.close.assert_called_once()
                self.assertIs(self.app.client, client)
                self.state_is(State.DISCONNECTING)
                count = self.factory.call_count
                self.app._connect()
                self.assertEqual(self.factory.call_count, count)
                self.complete()
                self.state_is(State.FAILED, settings=True)
                self.assertIsNone(self.app.client)
                self.assertIn(reason, self.app.status.configure.call_args.kwargs["text"])

    def test_close_failure_locks_reconnection_until_cleanup_retry_succeeds(self):
        app = self.app
        app._connect()
        self.complete()
        client = app.client
        app._disconnect()
        self.complete(OSError("kapanış hatası"))
        self.state_is(State.CLEANUP_FAILED, disconnect=True)
        self.assertIn("kapanış hatası", app.status.configure.call_args.kwargs["text"])
        self.assertIs(app.client, client)
        app._connect()
        self.factory.assert_called_once()
        app._disconnect()
        self.assertEqual(client.close.call_count, 2)
        self.complete()
        self.state_is(State.IDLE, settings=True)
        app._connect()
        self.assertIsNot(app.client, client)

    def test_disconnect_and_success_in_either_order_cannot_restore_lost_session(self):
        for success_first in (True, False):
            with self.subTest(success_first=success_first):
                app = self.app
                app._connect()
                client = app.client
                connect = self.jobs[-1]
                if success_first:
                    connect.set_result(None)
                client.on_disconnect("sunucu kapandı")
                if not success_first:
                    connect.set_result(None)
                client.on_disconnect("yinelenen kopma")
                app._drain_events()
                self.state_is(State.DISCONNECTING)
                client.close.assert_called_once()
                self.complete()
                self.state_is(State.LOST, settings=True)
                self.assertIn("sunucu kapandı", app.status.configure.call_args.kwargs["text"])
                self.assertIsNone(app.client)

    def test_old_attempt_events_do_not_touch_new_session_or_chat(self):
        app = self.app
        app._connect()
        old_attempt, old_client = app._attempt, app.client
        self.complete()
        app._disconnect()
        self.complete()
        app._connect()
        new_client = app.client
        self.complete()
        status, badge = app.status.configure.call_count, app.badge.configure.call_count
        old_client.on_disconnect("gecikmiş kopma")
        old_client.on_text("eski", "mesaj")
        old_client.on_file("eski", "dosya.pdf")
        for kind, error in (("connect_done", None), ("connect_done", "eski hata"),
                            ("disconnect_done", None), ("send_done", "eski işlem")):
            future = Future()
            if error is None:
                future.set_result(None)
            else:
                future.set_exception(ValueError(error))
            app._future_event(old_attempt, kind, future)
        app._drain_events()
        self.state_is(State.CONNECTED, disconnect=True, send=True)
        self.assertIs(app.client, new_client)
        self.assertEqual(app.status.configure.call_count, status)
        self.assertEqual(app.badge.configure.call_count, badge)
        app._append.assert_not_called()
        app._add_message.assert_not_called()
        new_client.close.assert_not_called()

    def test_pdf_dialog_revalidates_session_and_normal_sends_work(self):
        app = self.app
        app._connect()
        self.complete()
        old = app.client
        app.message_entry.get.return_value = "merhaba"
        app._send_text()
        old.send_text.assert_called_once_with("merhaba")
        self.dialog.return_value = "ornek.pdf"
        with patch.object(gui.Path, "is_file", return_value=True):
            app._choose_pdf()
        old.send_file.assert_called_once_with("ornek.pdf")

        def switch_session(**kwargs):
            app._disconnect()
            self.complete()
            app._connect()
            self.complete()
            return "gecikmis.pdf"

        self.dialog.side_effect = switch_session
        app._choose_pdf()
        self.assertIsNot(app.client, old)
        old.send_file.assert_called_once()
        app.client.send_file.assert_not_called()

    def test_partial_open_transport_is_closed_via_real_client_contract(self):
        app = self.app
        writer = Mock(wait_closed=AsyncMock())
        submit = asyncio.run

        def run_now(coroutine, loop):
            future = Future()
            try:
                future.set_result(submit(coroutine))
            except Exception as error:
                future.set_exception(error)
            return future

        with (
            patch.object(gui, "Client", new=Client),
            patch.object(gui.asyncio, "run_coroutine_threadsafe", side_effect=run_now),
            patch.object(gui.asyncio, "open_connection", new=AsyncMock(return_value=(object(), writer))),
            patch.object(gui.P, "write_frame", new=AsyncMock(side_effect=OSError("HELLO"))),
        ):
            app._connect()
            app._drain_events()
        writer.close.assert_called_once()
        writer.wait_closed.assert_awaited_once()
        self.state_is(State.FAILED, settings=True)
        self.assertIsNone(app.client)
        self.assertIn("HELLO", app.status.configure.call_args.kwargs["text"])

    def test_message_results_remain_linked_in_reverse_completion_order(self):
        app = self.app
        app._connect()
        self.complete()
        labels = [Mock(), Mock(), Mock()]
        app._add_message.side_effect = labels
        app.message_entry.get.return_value = "   "
        app._send_text()
        app.client.send_text.assert_not_called()
        for body in ("Türkçe: çığ", "x" * 2000, "son"):
            app.message_entry.get.return_value = body
            app._send_text()
        app._add_message.assert_any_call("Ben", "x" * 2000, outgoing=True)
        first, second, third = self.jobs[-3:]
        third.set_exception(OSError("örnek"))
        second.set_result(False)
        first.set_result(True)
        app._drain_events()
        self.assertEqual([label.configure.call_args.kwargs["text"] for label in labels],
                         ["Teslim edildi", "Teslim edilmedi", "Gönderim başarısız: örnek"])

    def test_pdf_validation_cancellation_and_incoming_card(self):
        app = self.app
        app._connect()
        self.complete()
        for path in ("", "wrong.txt", "missing.pdf"):
            self.dialog.return_value = path
            with patch.object(gui.Path, "is_file", return_value=False):
                app._choose_pdf()
        app.client.send_file.assert_not_called()
        self.assertEqual(self.error.call_count, 2)
        self.dialog.return_value = "/tmp/TEST.PDF"
        with patch.object(gui.Path, "is_file", return_value=True):
            app._choose_pdf()
        app.client.send_file.assert_called_once_with("/tmp/TEST.PDF")
        app._add_message.assert_called_with("Ben", "TEST.PDF", outgoing=True, kind="PDF")
        app.client.on_file("Bora", "/tmp/gelen.pdf")
        app._drain_events()
        app._add_message.assert_called_with("Bora", "gelen.pdf", kind="PDF", file_path="/tmp/gelen.pdf")

    def test_folder_open_uses_an_argument_list_and_checks_missing_files(self):
        path = "/tmp/dir with spaces/file.pdf"
        with (
            patch.object(gui.Path, "is_file", return_value=True),
            patch.object(gui.sys, "platform", "darwin"),
            patch.object(gui.subprocess, "Popen") as launch,
        ):
            launch.return_value.poll.return_value = 0
            self.app._show_folder(path)
        launch.assert_called_once_with(["open", "/tmp/dir with spaces"])
        with patch.object(gui.Path, "is_file", return_value=False):
            self.app._show_folder(path)
        self.error.assert_called_with("Klasör açılamadı", "Dosya bulunamadı.")


class GuiShutdownTests(unittest.IsolatedAsyncioTestCase):
    async def test_shutdown_cancels_pending_network_tasks_before_close(self):
        app = HeadlessGui()
        app.loop = SimpleNamespace(shutdown_asyncgens=AsyncMock())
        events = []

        async def network_task():
            try:
                await asyncio.Event().wait()
            finally:
                events.append("cancelled")

        async def close():
            events.append("closed")

        task = asyncio.create_task(network_task())
        await asyncio.sleep(0)
        await app._shutdown(SimpleNamespace(close=close), None)
        self.assertTrue(task.cancelled())
        self.assertEqual(events, ["cancelled", "closed"])
        app.loop.shutdown_asyncgens.assert_awaited_once()

    async def test_close_failure_surfaces_and_existing_close_is_not_repeated(self):
        app = HeadlessGui()
        app.loop = SimpleNamespace(shutdown_asyncgens=AsyncMock())
        close = AsyncMock()
        future = Future()
        future.set_exception(OSError("kapanış"))
        with self.assertRaisesRegex(OSError, "kapanış"):
            await app._shutdown(SimpleNamespace(close=close), future)
        close.assert_not_awaited()

    async def test_repeated_window_close_submits_shutdown_once(self):
        app = HeadlessGui()
        app.connection_state = State.IDLE
        app.client = app._attempt = app._close_future = None
        app.loop = Mock()
        app.theme_menu = Mock()
        app._set_state = Mock(side_effect=lambda state: setattr(app, "connection_state", state))
        app.after_cancel = Mock()
        app._event_poll = "poll"
        app._finish_shutdown = Mock()

        def capture(coroutine, loop):
            coroutine.close()
            return Future()

        with patch.object(gui.asyncio, "run_coroutine_threadsafe", side_effect=capture) as submit:
            app._on_close()
            app._on_close()
        submit.assert_called_once()
        app.after_cancel.assert_called_once_with("poll")
        app._finish_shutdown.assert_called_once()
        self.assertIs(app.connection_state, State.CLOSING)

    async def test_window_destruction_waits_for_worker_and_reports_failure(self):
        app = HeadlessGui()
        app.loop_thread = Mock()
        app.loop_thread.is_alive.return_value = True
        app._shutdown_deadline = float("inf")
        app.after = Mock()
        app.destroy = Mock()
        app.after_cancel = Mock()
        app.tk = Mock()
        app.tk.splitlist.return_value = ("timer",)
        app._shutdown_future = Future()
        app._finish_shutdown()
        app.after.assert_called_once()
        app.destroy.assert_not_called()
        app.loop_thread.is_alive.return_value = False
        app._shutdown_future.set_exception(OSError("temizlik"))
        with patch.object(gui.messagebox, "showerror") as error:
            app._finish_shutdown()
        error.assert_called_once_with("Kapanış hatası", "temizlik")
        app.after_cancel.assert_called_once_with("timer")
        app.destroy.assert_called_once()

    async def test_shutdown_timeout_warns_once_and_closes_after_worker_stops(self):
        app = HeadlessGui()
        app.loop_thread = Mock()
        app.loop_thread.is_alive.side_effect = [True, True, False]
        app._shutdown_deadline = 0
        app.status = Mock()
        app.after = Mock()
        app.destroy = Mock()
        app.after_cancel = Mock()
        app.tk = Mock()
        app.tk.splitlist.return_value = ("timer",)
        app._shutdown_future = Future()

        with patch.object(gui.messagebox, "showerror") as warning:
            app._finish_shutdown()
            app.after.call_args.args[1]()
            app.destroy.assert_not_called()
            self.assertEqual(app.after.call_count, 2)
            app._shutdown_future.set_result(None)
            app.after.call_args.args[1]()

        warning.assert_called_once_with("Kapanış hatası", "Ağ iş parçacığı zamanında durmadı.")
        app.status.configure.assert_called_once()
        app.after_cancel.assert_called_once_with("timer")
        app.destroy.assert_called_once()
