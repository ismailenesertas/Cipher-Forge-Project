"""Cipher Forge desktop chat interface (customtkinter)."""

import asyncio
import os
import queue
import threading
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
        self.connected = False
        self._build_ui()
        self.after(50, self._drain_events)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _run_loop(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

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
        self.chat = ctk.CTkTextbox(
            conversation, corner_radius=8, fg_color=_BACKGROUND, wrap="word", state="disabled",
            width=1, height=1)
        self.chat.grid(row=1, column=0, padx=12, sticky="nsew")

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
        self._mode_changed(self.mode_menu.get())

    def _mode_changed(self, label):
        enabled = not self.connected and _MODES[label] == P.MODE_SECURE
        self.kex_menu.configure(state="normal" if enabled else "disabled")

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

    def _set_connected(self, value):
        self.connected = value
        locked = "disabled" if value else "normal"
        for widget in (self.host_entry, self.port_entry, self.name_entry,
                       self.mode_menu):
            widget.configure(state=locked)
        self._mode_changed(self.mode_menu.get())
        self.connect_button.configure(state="disabled" if value else "normal")
        self.disconnect_button.configure(state="normal" if value else "disabled")
        self.send_button.configure(state="normal" if value else "disabled")
        self.file_button.configure(state="normal" if value else "disabled")

    def _connect(self):
        try:
            host = self.host_entry.get().strip()
            port = int(self.port_entry.get())
            name = self.name_entry.get().strip()
            if not host or not name or not 1 <= port <= 65535:
                raise ValueError("Sunucu adresi, geçerli port ve ad gerekli.")
        except ValueError as exc:
            messagebox.showerror("Bağlantı bilgisi", str(exc))
            return
        self.client = Client(name, on_text=lambda sender, text: self.events.put(("text", sender, text)),
                             on_file=lambda sender, path: self.events.put(("file", sender, path)),
                             on_disconnect=lambda reason: self.events.put(("disconnected", reason)))
        self._show_session()
        self.status.configure(text="Bağlanıyor…")
        mode, kex = _MODES[self.mode_menu.get()], self.kex_menu.get()
        future = asyncio.run_coroutine_threadsafe(
            self.client.connect(host, port, mode=mode, kex=kex), self.loop)
        future.add_done_callback(lambda done: self._future_event("connect_done", done))

    def _disconnect(self):
        if self.client is not None:
            future = asyncio.run_coroutine_threadsafe(self.client.close(), self.loop)
            future.add_done_callback(lambda done: self._future_event("disconnect_done", done))

    def _send_text(self):
        text = self.message_entry.get().strip()
        if not text or not self.connected:
            return
        self.message_entry.delete(0, "end")
        self._append(f"Ben: {text}")
        future = asyncio.run_coroutine_threadsafe(self.client.send_text(text), self.loop)
        future.add_done_callback(lambda done: self._future_event("send_done", done))

    def _choose_pdf(self):
        path = filedialog.askopenfilename(filetypes=[("PDF dosyaları", "*.pdf")])
        if path and self.connected:
            self._append(f"Ben: {os.path.basename(path)} gönderiliyor…")
            future = asyncio.run_coroutine_threadsafe(self.client.send_file(path), self.loop)
            future.add_done_callback(lambda done: self._future_event("send_done", done))

    def _future_event(self, kind, future):
        try:
            result = future.result()
            self.events.put((kind, result, None))
        except Exception as exc:
            self.events.put((kind, None, str(exc)))

    def _drain_events(self):
        while True:
            try:
                event = self.events.get_nowait()
            except queue.Empty:
                break
            kind, *args = event
            if kind == "text":
                self._append(f"{args[0]}: {args[1]}")
            elif kind == "file":
                self._append(f"{args[0]} bir dosya gönderdi: {args[1]}")
            elif kind == "disconnected":
                self._set_connected(False)
                self._show_session()
                self.status.configure(text=f"Bağlantı koptu: {args[0]}")
            elif kind == "connect_done":
                result, error = args
                if error:
                    self._show_session()
                    self.status.configure(text="Bağlantı başarısız")
                    messagebox.showerror("Bağlantı hatası", error)
                    self.client = None
                else:
                    self._set_connected(True)
                    self.status.configure(text="Bağlandı")
                    self._show_session(self.client.session_info)
            elif kind == "disconnect_done":
                self._set_connected(False)
                self.client = None
                self.status.configure(text="Bağlantı kapatıldı")
                self._show_session()
            elif kind == "send_done":
                result, error = args
                if error:
                    self._append(f"Gönderim hatası: {error}")
                elif result is False:
                    self._append("Mesaj sunucuya ulaştı; karşı istemci bağlı değil.")
        self.after(50, self._drain_events)

    def _append(self, line):
        self.chat.configure(state="normal")
        self.chat.insert("end", line + "\n")
        self.chat.see("end")
        self.chat.configure(state="disabled")

    def _on_close(self):
        if self.client is not None:
            future = asyncio.run_coroutine_threadsafe(self.client.close(), self.loop)
            try:
                future.result(timeout=1)
            except Exception:
                pass
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.destroy()


def main():
    app = CipherForgeGui()
    app.mainloop()


if __name__ == "__main__":
    main()
