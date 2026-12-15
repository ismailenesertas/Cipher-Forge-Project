"""Cipher Forge desktop chat interface (customtkinter)."""

import asyncio
import os
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox

import customtkinter as ctk

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
import sys
sys.path.insert(0, ROOT)

from Client.client_core import Client  # noqa: E402
from common import protocol as P  # noqa: E402


class CipherForgeGui(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Cipher Forge · Güvenli Haberleşme")
        self.geometry("920x680")
        self.minsize(720, 520)
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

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
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        panel = ctk.CTkFrame(self, corner_radius=14)
        panel.grid(row=0, column=0, padx=16, pady=(16, 8), sticky="ew")
        for col in range(8):
            panel.grid_columnconfigure(col, weight=1 if col in (0, 1, 2) else 0)

        self.host_entry = ctk.CTkEntry(panel, placeholder_text="Sunucu IP")
        self.host_entry.insert(0, "127.0.0.1")
        self.host_entry.grid(row=0, column=0, padx=8, pady=10, sticky="ew")
        self.port_entry = ctk.CTkEntry(panel, placeholder_text="Port", width=82)
        self.port_entry.insert(0, str(P.DEFAULT_PORT))
        self.port_entry.grid(row=0, column=1, padx=8, pady=10, sticky="ew")
        self.name_entry = ctk.CTkEntry(panel, placeholder_text="Ad")
        self.name_entry.grid(row=0, column=2, padx=8, pady=10, sticky="ew")

        self.mode_menu = ctk.CTkOptionMenu(panel, values=[P.MODE_INSECURE, P.MODE_SECURE],
                                           command=self._mode_changed, width=125)
        self.mode_menu.grid(row=0, column=3, padx=8, pady=10)
        self.kex_menu = ctk.CTkOptionMenu(panel, values=["RSA", "DH", "ECC", "KYBER"], width=100,
                                          command=lambda _value: self._mode_changed(self.mode_menu.get()))
        self.kex_menu.set("KYBER")         # varsayılan: post-kuantum yöntem
        self.kex_menu.grid(row=0, column=4, padx=8, pady=10)
        self.connect_button = ctk.CTkButton(panel, text="Bağlan", command=self._connect)
        self.connect_button.grid(row=0, column=5, padx=8, pady=10)
        self.disconnect_button = ctk.CTkButton(panel, text="Ayrıl", command=self._disconnect,
                                               state="disabled", fg_color="#9b3d46")
        self.disconnect_button.grid(row=0, column=6, padx=8, pady=10)

        self.badge = ctk.CTkLabel(panel, text="GÜVENSİZ · ŞİFRESİZ", text_color="#ff6b6b",
                                  font=ctk.CTkFont(size=13, weight="bold"))
        self.badge.grid(row=1, column=0, columnspan=3, padx=12, pady=(0, 10), sticky="w")
        self.status = ctk.CTkLabel(panel, text="Bağlı değil", anchor="e")
        self.status.grid(row=1, column=3, columnspan=4, padx=12, pady=(0, 10), sticky="e")

        self.chat = ctk.CTkTextbox(self, corner_radius=12, wrap="word", state="disabled")
        self.chat.grid(row=1, column=0, padx=16, pady=8, sticky="nsew")

        send_panel = ctk.CTkFrame(self, corner_radius=14)
        send_panel.grid(row=2, column=0, padx=16, pady=(8, 16), sticky="ew")
        send_panel.grid_columnconfigure(0, weight=1)
        self.message_entry = ctk.CTkEntry(send_panel, placeholder_text="Mesajını yaz…", height=42)
        self.message_entry.grid(row=0, column=0, padx=10, pady=10, sticky="ew")
        self.message_entry.bind("<Return>", lambda _event: self._send_text())
        self.file_button = ctk.CTkButton(send_panel, text="PDF gönder", command=self._choose_pdf,
                                         state="disabled", width=110)
        self.file_button.grid(row=0, column=1, padx=8, pady=10)
        self.send_button = ctk.CTkButton(send_panel, text="Gönder", command=self._send_text,
                                         state="disabled", width=100)
        self.send_button.grid(row=0, column=2, padx=(4, 10), pady=10)
        self.details = ctk.CTkLabel(self, text="", anchor="w", justify="left")
        self.details.grid(row=3, column=0, padx=18, pady=(0, 10), sticky="ew")
        self._mode_changed(self.mode_menu.get())

    def _mode_changed(self, mode):
        self.kex_menu.configure(state="normal" if mode == P.MODE_SECURE else "disabled")
        if mode == P.MODE_SECURE:
            self.badge.configure(text=f"GÜVENLİ · {self.kex_menu.get()}", text_color="#70d68a")
        else:
            self.badge.configure(text="GÜVENSİZ · ŞİFRESİZ", text_color="#ff6b6b")

    def _set_connected(self, value):
        self.connected = value
        locked = "disabled" if value else "normal"
        for widget in (self.host_entry, self.port_entry, self.name_entry,
                       self.mode_menu, self.kex_menu):
            widget.configure(state=locked)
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
        self.status.configure(text="Bağlanıyor…")
        mode, kex = self.mode_menu.get(), self.kex_menu.get()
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
                self._mode_changed(self.mode_menu.get())   # rozet ve yöntem menüsü seçili moda dönsün
                self.status.configure(text=f"Bağlantı koptu: {args[0]}")
            elif kind == "connect_done":
                result, error = args
                if error:
                    self.status.configure(text="Bağlantı başarısız")
                    messagebox.showerror("Bağlantı hatası", error)
                    self.client = None
                else:
                    self._set_connected(True)
                    info = self.client.session_info
                    self.status.configure(text="Bağlandı")
                    if info["mode"] == P.MODE_SECURE:
                        self.badge.configure(text=f"GÜVENLİ · {info['kex']}", text_color="#70d68a")
                        self.details.configure(text=(f"El sıkışma: {info['handshake_ms']:.1f} ms   ·   "
                                                      f"Anahtar parmak izi: {info['key_fingerprint']}"))
                    else:
                        self.details.configure(text="Güvensiz modda içerik ağda açık taşınır.")
            elif kind == "disconnect_done":
                self._set_connected(False)
                self.client = None
                self.status.configure(text="Bağlantı kapatıldı")
                self._mode_changed(self.mode_menu.get())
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
