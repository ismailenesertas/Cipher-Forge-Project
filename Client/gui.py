"""Cipher Forge desktop chat interface (customtkinter).

Kullanım:
    python Client/gui.py
    python Client/gui.py --host 172.20.10.2 --port 5000 --name ali --mode secure --kex KYBER
    python Client/gui.py --host 172.20.10.2 --name ali --mode secure --connect

Parametreler yalnızca pencere alanlarını doldurur; --connect verilirse pencere açılınca
kendiliğinden bağlanır. Değerler pencerede yine değiştirilebilir.
"""

import argparse
import asyncio
import os
import queue
import subprocess
import threading
import time
from datetime import datetime
from enum import Enum
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
import sys
sys.path.insert(0, ROOT)

from Client.client_core import Client  # noqa: E402
from common import protocol as P  # noqa: E402


_MODES = {"Güvensiz": P.MODE_INSECURE, "Güvenli": P.MODE_SECURE}
_THEMES = {"Açık": "light", "Koyu": "dark"}
_BACKGROUND = ("#EEF2F7", "#101722")
_SURFACE = ("#FFFFFF", "#192333")
_BORDER = ("#D8E0EA", "#33445A")
_MUTED = ("#475569", "#A9B9CE")
_SECURE = ("#166534", "#86EFAC")
_INSECURE = ("#991B1B", "#FDA4AF")


class ConnectionState(Enum):
    IDLE = "Bağlı değil"
    CONNECTING = "Bağlanıyor…"
    CONNECTED = "Bağlandı"
    DISCONNECTING = "Bağlantı kesiliyor…"
    LOST = "Bağlantı koptu"
    FAILED = "Bağlantı başarısız"
    CLEANUP_FAILED = "Bağlantı temizlenemedi"
    CLOSING = "Uygulama kapatılıyor…"


_CONNECTABLE = {ConnectionState.IDLE, ConnectionState.LOST, ConnectionState.FAILED}
_DISABLED_FG = ("#DCE4EF", "#27364C")
_DISABLED_TEXT = ("#51647D", "#9EABC0")


class CipherForgeGui(ctk.CTk):
    def __init__(self):
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        super().__init__(fg_color=_BACKGROUND)
        self.title("Cipher Forge · Güvenli Haberleşme")
        self.geometry("920x680")
        self.minsize(720, 520)

        self.events = queue.Queue()
        self.loop = asyncio.new_event_loop()
        self.loop_thread = threading.Thread(target=self._run_loop, name="cipherforge-asyncio", daemon=True)
        self.loop_thread.start()
        self.client = None
        self.connection_state = ConnectionState.IDLE
        self._attempt = None
        self._close_destination = None
        self._close_future = None
        self._pending_messages = {}
        self._build_ui()
        self._set_state(ConnectionState.IDLE)
        self._event_poll = self.after(50, self._drain_events)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _run_loop(self):
        asyncio.set_event_loop(self.loop)
        try:
            self.loop.run_forever()
        finally:
            self.loop.close()

    def _build_ui(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(1, weight=1)

        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=0, column=0, columnspan=2, padx=16, pady=(12, 8), sticky="ew")
        header.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(header, text="Cipher Forge", font=ctk.CTkFont(size=24, weight="bold")).grid(
            row=0, column=0, sticky="w")
        ctk.CTkLabel(header, text="Tema", text_color=_MUTED).grid(row=0, column=1, padx=(0, 8))
        self.theme_menu = ctk.CTkOptionMenu(
            header, values=list(_THEMES), width=88,
            command=lambda theme: ctk.set_appearance_mode(_THEMES[theme]))
        self.theme_menu.set("Koyu")
        self.theme_menu.grid(row=0, column=2)

        panel = ctk.CTkFrame(self, corner_radius=12, fg_color=_SURFACE, border_width=1, border_color=_BORDER)
        panel.grid(row=1, column=0, padx=(16, 6), pady=(0, 8), sticky="ns")
        panel.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(panel, text="Bağlantı", font=ctk.CTkFont(size=16, weight="bold")).grid(
            row=0, column=0, padx=12, pady=(8, 0), sticky="w")

        self.host_entry = ctk.CTkEntry(panel, width=196)
        self.host_entry.insert(0, "127.0.0.1")
        self.port_entry = ctk.CTkEntry(panel)
        self.port_entry.insert(0, str(P.DEFAULT_PORT))
        self.name_entry = ctk.CTkEntry(panel)
        self.mode_menu = ctk.CTkOptionMenu(panel, values=list(_MODES), command=self._mode_changed)
        self.mode_menu.set("Güvensiz")
        self.kex_menu = ctk.CTkOptionMenu(panel, values=["RSA", "DH", "ECC", "KYBER"])
        self.kex_menu.set("KYBER")
        fields = (
            ("Sunucu adresi", self.host_entry),
            ("Port", self.port_entry),
            ("Kullanıcı adı", self.name_entry),
            ("Güvenlik modu", self.mode_menu),
            ("Anahtar değişim yöntemi", self.kex_menu),
        )
        for row, (label, widget) in enumerate(fields):
            ctk.CTkLabel(panel, text=label, height=20, text_color=_MUTED).grid(
                row=2 * row + 1, column=0, padx=12, pady=(5, 0), sticky="w")
            widget.grid(row=2 * row + 2, column=0, padx=12, sticky="ew")

        actions = ctk.CTkFrame(panel, fg_color="transparent")
        actions.grid(row=11, column=0, padx=12, pady=(12, 10), sticky="ew")
        actions.grid_columnconfigure((0, 1), weight=1, uniform="actions")
        self.connect_button = ctk.CTkButton(actions, text="Bağlan", command=self._connect, width=80)
        self.connect_button.grid(row=0, column=0, padx=(0, 4), sticky="ew")
        self.disconnect_button = ctk.CTkButton(
            actions, text="Ayrıl", command=self._disconnect, state="disabled", width=80,
            fg_color="transparent", border_width=1, border_color=_BORDER,
            text_color=("#25354A", "#DBE7F8"), hover_color=_BACKGROUND)
        self.disconnect_button.grid(row=0, column=1, padx=(4, 0), sticky="ew")

        conversation = ctk.CTkFrame(
            self, corner_radius=12, fg_color=_SURFACE, border_width=1, border_color=_BORDER)
        conversation.grid(row=1, column=1, padx=(6, 16), pady=(0, 8), sticky="nsew")
        conversation.grid_columnconfigure(0, weight=1)
        conversation.grid_rowconfigure(1, weight=1)
        ctk.CTkLabel(conversation, text="Sohbet", font=ctk.CTkFont(size=16, weight="bold")).grid(
            row=0, column=0, padx=12, pady=(8, 4), sticky="w")
        self.chat = ctk.CTkScrollableFrame(
            conversation, corner_radius=8, fg_color=_BACKGROUND, width=1, height=1)
        self.chat.grid(row=1, column=0, padx=12, sticky="nsew")
        self.chat.grid_columnconfigure(0, weight=1)
        self._chat_row = 0
        self._bubble_labels = []
        self.chat.bind("<Configure>", self._wrap_messages)

        send_panel = ctk.CTkFrame(conversation, fg_color="transparent")
        send_panel.grid(row=2, column=0, padx=12, pady=10, sticky="ew")
        send_panel.grid_columnconfigure(0, weight=1)
        self.message_entry = ctk.CTkEntry(send_panel, placeholder_text="Mesajını yaz…", height=36, width=100)
        self.message_entry.grid(row=0, column=0, sticky="ew")
        self.message_entry.bind("<Return>", lambda _event: self._send_text())
        self.file_button = ctk.CTkButton(
            send_panel, text="PDF gönder", command=self._choose_pdf, state="disabled", width=98, height=36,
            fg_color="transparent", border_width=1, border_color=_BORDER,
            text_color=("#25354A", "#DBE7F8"), hover_color=_BACKGROUND)
        self.file_button.grid(row=0, column=1, padx=8)
        self.send_button = ctk.CTkButton(
            send_panel, text="Gönder", command=self._send_text, state="disabled", width=78, height=36)
        self.send_button.grid(row=0, column=2)

        footer = ctk.CTkFrame(self, corner_radius=12, fg_color=_SURFACE, border_width=1, border_color=_BORDER)
        footer.grid(row=2, column=0, columnspan=2, padx=16, pady=(0, 12), sticky="ew")
        footer.grid_columnconfigure(0, weight=1)
        self.status = ctk.CTkLabel(footer, text="Bağlı değil", anchor="w", justify="left")
        self.status.grid(row=0, column=0, padx=12, pady=(4, 0), sticky="ew")
        self.badge = ctk.CTkLabel(
            footer, text="Oturum yok", text_color=_MUTED, anchor="w", font=ctk.CTkFont(size=13, weight="bold"))
        self.badge.grid(row=1, column=0, padx=12, pady=(0, 4), sticky="ew")
        self.details = ctk.CTkLabel(footer, text="", anchor="w", justify="left", text_color=_MUTED)
        self.details.grid(row=2, column=0, padx=12, pady=(0, 6), sticky="ew")
        self.details.grid_remove()

        def wrap_footer(event):
            wraplength = max(1, int(footer._reverse_widget_scaling(event.width)) - 24)
            for label in (self.status, self.details):
                if label.cget("wraplength") != wraplength:
                    label.configure(wraplength=wraplength)

        footer.bind("<Configure>", wrap_footer)

    @property
    def connected(self):
        return self.connection_state is ConnectionState.CONNECTED

    def _mode_changed(self, label):
        enabled = self.connection_state in _CONNECTABLE and _MODES[label] == P.MODE_SECURE
        theme = ctk.ThemeManager.theme["CTkOptionMenu"]
        self.kex_menu.configure(
            state="normal" if enabled else "disabled",
            fg_color=theme["fg_color"] if enabled else _DISABLED_FG,
            button_color=theme["button_color"] if enabled else _DISABLED_FG,
            text_color_disabled=_DISABLED_TEXT,
        )

    def _show_session(self, info=None):
        self.details.configure(text="")
        self.details.grid_remove()
        if info is None:
            self.badge.configure(text="Oturum yok", text_color=_MUTED)
        elif info["mode"] == P.MODE_SECURE:
            self.badge.configure(text=f"GÜVENLİ · {info['kex']}", text_color=_SECURE)
            self.details.configure(text=(f"El sıkışma: {info['handshake_ms']:.1f} ms   ·   "
                                         f"Anahtar parmak izi: {info['key_fingerprint']}"))
            self.details.grid()
        elif info["mode"] == P.MODE_INSECURE:
            self.badge.configure(text="GÜVENSİZ · ŞİFRESİZ", text_color=_INSECURE)
            self.details.configure(text="Güvensiz modda içerik ağda açık taşınır.")
            self.details.grid()

    def _set_state(self, state, detail=None):
        if self.connected and state is not ConnectionState.CONNECTED:
            for label in self._pending_messages.values():
                label.configure(text="Teslim doğrulanamadı", text_color=_INSECURE)
            self._pending_messages.clear()
        self.connection_state = state
        can_connect = state in _CONNECTABLE
        can_disconnect = self.connected or state is ConnectionState.CLEANUP_FAILED
        self.status.configure(text=f"{state.value}: {detail}" if detail else state.value)
        for widget in (self.host_entry, self.port_entry, self.name_entry, self.mode_menu):
            widget.configure(state="normal" if can_connect else "disabled")
        self._mode_changed(self.mode_menu.get())
        controls = (
            (self.connect_button, can_connect, False),
            (self.disconnect_button, can_disconnect, True),
            (self.send_button, self.connected, False),
            (self.file_button, self.connected, True),
        )
        for button, enabled, secondary in controls:
            active_color = "transparent" if secondary else ctk.ThemeManager.theme["CTkButton"]["fg_color"]
            button.configure(state="normal" if enabled else "disabled",
                             fg_color=active_color if enabled else _DISABLED_FG,
                             text_color_disabled=_DISABLED_TEXT)
        self.message_entry.configure(state="normal" if self.connected else "disabled")
        self._show_session(self.client.session_info if self.connected else None)

    def _connect(self):
        if self.connection_state not in _CONNECTABLE:
            return
        host = self.host_entry.get().strip()
        name = self.name_entry.get().strip()
        try:
            port = int(self.port_entry.get())
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            messagebox.showerror("Bağlantı bilgisi", "Port 1–65535 arasında bir tam sayı olmalı.")
            return
        if not host or not name:
            messagebox.showerror("Bağlantı bilgisi", "Sunucu adresi ve kullanıcı adı gerekli.")
            return

        mode, kex = _MODES[self.mode_menu.get()], self.kex_menu.get()
        attempt = object()
        client = Client(
            name,
            on_text=lambda sender, text: self.events.put((attempt, "text", sender, text)),
            on_file=lambda sender, path: self.events.put((attempt, "file", sender, path)),
            on_disconnect=lambda reason: self.events.put((attempt, "disconnected", reason)),
        )
        self._attempt, self.client = attempt, client
        self._set_state(ConnectionState.CONNECTING)
        self._submit(attempt, "connect_done", client.connect(host, port, mode=mode, kex=kex))

    def _start_cleanup(self, destination, detail=None):
        self._close_destination = destination, detail
        self._set_state(ConnectionState.DISCONNECTING, detail)
        self._close_future = self._submit(self._attempt, "disconnect_done", self.client.close())

    def _disconnect(self):
        if self.connected:
            self._start_cleanup(ConnectionState.IDLE)
        elif self.connection_state is ConnectionState.CLEANUP_FAILED:
            self._start_cleanup(*self._close_destination)

    def _send_text(self):
        if not self.connected:
            return
        text = self.message_entry.get().strip()
        if not text:
            return
        self.message_entry.delete(0, "end")
        label = self._add_message("Ben", text, outgoing=True)
        self._send_message(label, self.client.send_text(text))

    def _choose_pdf(self):
        if not self.connected:
            return
        attempt, client = self._attempt, self.client
        path = filedialog.askopenfilename(filetypes=[("PDF dosyaları", "*.pdf")])
        if not path or not self.connected or attempt is not self._attempt or client is not self.client:
            return
        pdf = Path(path)
        if pdf.suffix.lower() != ".pdf" or not pdf.is_file():
            messagebox.showerror("PDF gönderimi", "Var olan bir PDF dosyası seçin.")
            return
        label = self._add_message("Ben", pdf.name, outgoing=True, kind="PDF")
        self._send_message(label, client.send_file(path))

    def _send_message(self, label, coroutine):
        message_id = object()
        self._pending_messages[message_id] = label
        self._submit(self._attempt, "send_done", coroutine, message_id)

    def _submit(self, attempt, kind, coroutine, *context):
        future = asyncio.run_coroutine_threadsafe(coroutine, self.loop)
        future.add_done_callback(lambda done: self._future_event(attempt, kind, done, *context))
        return future

    def _future_event(self, attempt, kind, future, *context):
        try:
            result = future.result()
        except Exception as exc:
            self.events.put((attempt, kind, None, str(exc) or type(exc).__name__, *context))
        else:
            self.events.put((attempt, kind, result, None, *context))

    def _drain_events(self):
        while True:
            try:
                attempt, kind, *args = self.events.get_nowait()
            except queue.Empty:
                break
            if attempt is not self._attempt or attempt is None:
                continue
            state = self.connection_state
            if kind == "disconnected" and state in (ConnectionState.CONNECTING, ConnectionState.CONNECTED):
                self._start_cleanup(ConnectionState.LOST, args[0])
            elif kind == "connect_done" and state is ConnectionState.CONNECTING:
                _, error = args
                if error is None:
                    self._set_state(ConnectionState.CONNECTED)
                else:
                    self._start_cleanup(ConnectionState.FAILED, error)
            elif kind == "disconnect_done" and state is ConnectionState.DISCONNECTING:
                _, error = args
                self._close_future = None
                if error is not None:
                    self._set_state(ConnectionState.CLEANUP_FAILED, error)
                else:
                    destination, detail = self._close_destination
                    self._attempt = self.client = self._close_destination = None
                    self._set_state(destination, detail)
            elif self.connected:
                if kind == "text":
                    self._add_message(args[0], args[1])
                elif kind == "file":
                    self._add_message(args[0], Path(args[1]).name, kind="PDF", file_path=args[1])
                elif kind == "send_done":
                    result, error, message_id = args
                    label = self._pending_messages.pop(message_id, None)
                    if label is not None:
                        if error is not None:
                            label.configure(text=f"Gönderim başarısız: {error}", text_color=_INSECURE)
                        elif result is True:
                            label.configure(text="Teslim edildi", text_color=_SECURE)
                        else:
                            label.configure(text="Teslim edilmedi", text_color=_MUTED)
        self._event_poll = self.after(50, self._drain_events)

    def _wrap_messages(self, event):
        width = self.chat._reverse_widget_scaling(event.width)
        wrap = max(100, int(width * 0.72) - 28)
        for label in self._bubble_labels:
            label.configure(wraplength=wrap)

    def _add_message(self, sender, text, *, outgoing=False, kind=None, file_path=None):
        color = ("#DCEBFF", "#203B5C") if outgoing else _SURFACE
        card = ctk.CTkFrame(self.chat, corner_radius=10, fg_color=color)
        card.grid(row=self._chat_row, column=0, padx=8, pady=4, sticky="e" if outgoing else "w")
        self._chat_row += 1
        caption = f"{sender} · {datetime.now():%H:%M}"
        if kind:
            caption = f"{kind} · {caption}"
        ctk.CTkLabel(card, text=caption, text_color=_MUTED).pack(anchor="w", padx=10, pady=(4, 0))
        wrap = max(100, int(self.chat._reverse_widget_scaling(self.chat.winfo_width()) * 0.72) - 28)
        body = ctk.CTkLabel(card, text=text, justify="left", wraplength=wrap)
        body.pack(anchor="w", padx=10, pady=(0, 5))
        self._bubble_labels.append(body)
        if file_path:
            ctk.CTkButton(card, text="Klasörde göster", command=lambda: self._show_folder(file_path)).pack(
                anchor="w", padx=10, pady=(0, 7))
        status = None
        if outgoing:
            status = ctk.CTkLabel(card, text="Gönderiliyor…", text_color=_MUTED,
                                  justify="left", wraplength=wrap)
            status.pack(anchor="e", padx=10, pady=(0, 5))
            self._bubble_labels.append(status)
        self.chat.update_idletasks()
        self.chat._parent_canvas.yview_moveto(1)
        return status

    def _append(self, line):
        self._add_message("Sistem", line, kind="Bildirim")

    def _show_folder(self, path):
        file = Path(path).absolute()
        try:
            if not file.is_file():
                raise OSError("Dosya bulunamadı.")
            if sys.platform == "win32":
                os.startfile(str(file.parent))
                return
            opener = "open" if sys.platform == "darwin" else "xdg-open"
            process = subprocess.Popen([opener, str(file.parent)])
        except OSError as exc:
            messagebox.showerror("Klasör açılamadı", str(exc))
            return

        def check():
            status = process.poll()
            if self.connection_state is ConnectionState.CLOSING:
                return
            if status is None:
                self.after(100, check)
            elif status != 0:
                messagebox.showerror("Klasör açılamadı", "Dosyanın klasörü açılamadı.")

        check()

    async def _shutdown(self, client, closing_future):
        # Let an already scheduled close finish, or cancel the other network jobs first.
        closing = asyncio.wrap_future(closing_future) if closing_future is not None else None
        if closing is not None:
            await asyncio.wait({closing}, timeout=2)
        current = asyncio.current_task()
        pending = asyncio.all_tasks() - {current}
        for task in pending:
            task.cancel()
        if pending:
            done, pending = await asyncio.wait(pending, timeout=2)
            await asyncio.gather(*done, return_exceptions=True)
            if pending:
                raise TimeoutError("Bekleyen ağ görevleri durmadı.")
        if closing is not None and closing.done() and not closing.cancelled():
            await closing
        elif client is not None:
            await asyncio.wait_for(client.close(), timeout=2)
        await asyncio.wait_for(self.loop.shutdown_asyncgens(), timeout=1)

    def _on_close(self):
        if self.connection_state is ConnectionState.CLOSING:
            return
        client, closing_future = self.client, self._close_future
        self._attempt = None
        self._set_state(ConnectionState.CLOSING)
        self.theme_menu.configure(state="disabled")
        self.after_cancel(self._event_poll)
        self._shutdown_future = asyncio.run_coroutine_threadsafe(
            self._shutdown(client, closing_future), self.loop)
        self._shutdown_future.add_done_callback(lambda _: self.loop.call_soon_threadsafe(self.loop.stop))
        self._shutdown_deadline = time.monotonic() + 8
        self._finish_shutdown()

    def _finish_shutdown(self):
        if self.loop_thread.is_alive():
            if self._shutdown_deadline is not None and time.monotonic() >= self._shutdown_deadline:
                self._shutdown_deadline = None
                self.status.configure(text="Kapanış tamamlanmadı: ağ iş parçacığı durmadı.")
                messagebox.showerror("Kapanış hatası", "Ağ iş parçacığı zamanında durmadı.")
            self.after(250 if self._shutdown_deadline is None else 50, self._finish_shutdown)
            return
        error = self._shutdown_future.exception()
        if error is not None:
            messagebox.showerror("Kapanış hatası", str(error) or type(error).__name__)
        self.client = None
        for callback in self.tk.splitlist(self.tk.call("after", "info")):
            self.after_cancel(callback)
        self.destroy()


_MODE_LABELS = {mode: label for label, mode in _MODES.items()}
_KEX_METHODS = ("RSA", "DH", "ECC", "KYBER")


def parse_args(argv=None):
    """Komut satırı parametrelerini okur. Hepsi isteğe bağlıdır."""
    parser = argparse.ArgumentParser(description="Cipher Forge arayüzlü istemci")
    parser.add_argument("--host", help="sunucu IP adresi (ör. 172.20.10.2)")
    parser.add_argument("--port", type=int, help=f"sunucu portu (varsayılan {P.DEFAULT_PORT})")
    parser.add_argument("--name", help="kullanıcı adı (iki istemcide farklı olmalı)")
    parser.add_argument("--mode", choices=tuple(_MODE_LABELS), help="insecure ya da secure")
    parser.add_argument("--kex", choices=_KEX_METHODS, type=str.upper,
                        help="güvenli mod anahtar yöntemi (varsayılan KYBER)")
    parser.add_argument("--connect", action="store_true", help="pencere açılınca kendiliğinden bağlan")
    args = parser.parse_args(argv)
    if args.port is not None and not 1 <= args.port <= 65535:
        parser.error("--port 1-65535 arasında olmalı")
    if args.connect and not args.name:
        parser.error("--connect için --name gerekli")
    return args


def _fill(entry, value):
    entry.delete(0, "end")
    entry.insert(0, value)


def apply_args(app, args):
    """Verilen parametrelerle pencere alanlarını doldurur; --connect varsa bağlanmayı başlatır."""
    if args.host:
        _fill(app.host_entry, args.host)
    if args.port is not None:
        _fill(app.port_entry, str(args.port))
    if args.name:
        _fill(app.name_entry, args.name)
    if args.kex:
        app.kex_menu.set(args.kex)
    if args.mode:
        label = _MODE_LABELS[args.mode]
        app.mode_menu.set(label)
        app._mode_changed(label)
    if args.connect:
        app.after(200, app._connect)   # pencere çizildikten sonra bağlan


def main(argv=None):
    args = parse_args(argv)
    app = CipherForgeGui()
    apply_args(app, args)
    app.mainloop()


if __name__ == "__main__":
    main()
