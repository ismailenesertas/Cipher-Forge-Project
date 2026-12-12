"""Cipher Forge sunucusu (asyncio).

İstemciler birbirine bağlanmaz; her mesaj önce buraya gelir, sunucu ekrana yazar
(dosyaysa kaydeder) ve diğer istemciye iletir. Güvenli modda gönderenin anahtarıyla
çözer ve alıcının anahtarıyla yeniden şifreler.

Bir istemci el sıkışma sürerken yalnızca yer ayırır (client_modes); mesaj iletimine açık
olan clients sözlüğüne el sıkışma tamamlanınca girer.
"""

import argparse
import asyncio
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from common import protocol as P  # noqa: E402
from crypto.kex import base as kex_base  # noqa: E402
from crypto import kex as kex_package  # noqa: E402

MAX_CLIENTS = 2


class Server:
    def __init__(self, out_dir="received", log=print):
        self.out_dir = out_dir
        self.log = log
        self.clients = {}    # ad -> writer (yalnızca el sıkışması tamamlanmış istemciler)
        self.channels = {}   # ad -> SecureChannel (secure mode only)
        self.client_modes = {}  # ad -> mod; el sıkışması süren istemcilerin yer ayırması dahil
        self.mode = None
        self.transfers = {}  # (gönderen, aktarım id) -> {"name", "chunks": {index: bayt}, "total"}
        self._server = None

    async def start(self, host="0.0.0.0", port=P.DEFAULT_PORT):
        self._server = await asyncio.start_server(self.handle, host, port)
        return self._server

    @property
    def port(self):
        return self._server.sockets[0].getsockname()[1]

    async def close(self):
        self._server.close()
        await self._server.wait_closed()

    # ---- bağlantı yönetimi -------------------------------------------------
    async def handle(self, reader, writer):
        name = None
        try:
            name = await self._handshake(reader, writer)
            if name is None:
                return
            while True:
                header, payload = await P.read_frame(reader)
                if self.client_modes[name] == P.MODE_SECURE:
                    if header.get("type") != P.SECURE:
                        raise P.ProtocolError("güvenli modda SECURE çerçevesi gerekli")
                    try:
                        header, payload = self.channels[name].open(payload)
                    except ValueError as exc:
                        raise P.ProtocolError("güvenli kayıt doğrulanamadı") from exc
                elif header.get("type") == P.SECURE:
                    raise P.ProtocolError("güvensiz modda SECURE çerçevesi geçersiz")
                await self._dispatch(name, header, payload, writer)
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        except P.ProtocolError as exc:
            self.log(f"[!] protokol hatası ({name}): {exc}")
            await self._send_quiet(writer, {"type": P.ERROR, "reason": str(exc)})
        finally:
            if name is not None and self.clients.get(name) is writer:
                del self.clients[name]
                self.channels.pop(name, None)
                self.client_modes.pop(name, None)
                if not self.clients:
                    self.mode = None
                self._drop_transfers(name)
                self.log(f"[-] {name} ayrıldı")
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass

    async def _handshake(self, reader, writer):
        header, _ = await P.read_frame(reader)
        name = header.get("name")
        if header["type"] != P.HELLO or not isinstance(name, str) or not name:
            await self._send_quiet(writer, {"type": P.ERROR, "reason": "ilk mesaj HELLO olmalı"})
            return None
        mode = header.get("mode", P.MODE_INSECURE)
        if mode not in (P.MODE_INSECURE, P.MODE_SECURE):
            await self._send_quiet(writer, {"type": P.ERROR, "reason": "geçersiz iletişim modu"})
            return None
        if self.mode is not None and self.mode != mode:
            await self._send_quiet(writer, {"type": P.ERROR, "reason": "bağlı istemciler aynı modda olmalı"})
            return None
        if name in self.client_modes or len(self.client_modes) >= MAX_CLIENTS:
            await self._send_quiet(writer, {"type": P.ERROR, "reason": "ad kullanımda ya da sunucu dolu"})
            return None
        # Yer ayır: el sıkışma bitene kadar mesaj iletimine (clients) dahil edilmez.
        self.client_modes[name] = mode
        self.mode = mode
        if mode == P.MODE_SECURE:
            method = header.get("kex")
            try:
                kex_package.load_methods()
                exchange = kex_base.create(method)
                # Anahtar üretimi (RSA'da ~1 sn) olay döngüsünü dondurmasın diye ayrı iş parçacığında.
                server_msg = await asyncio.to_thread(exchange.server_start)
                await P.write_frame(writer, {"type": P.KEX_SERVER}, server_msg)
                client_header, client_msg = await asyncio.wait_for(P.read_frame(reader), P.HANDSHAKE_TIMEOUT)
                if client_header.get("type") != P.KEX_CLIENT:
                    raise ValueError("KEX_CLIENT bekleniyordu")
                shared_key = await asyncio.to_thread(exchange.server_finish, client_msg)
                from crypto.sha256 import sha256
                from common.secure_channel import SecureChannel
                transcript = sha256(method.encode("ascii") + server_msg + client_msg)
                channel = SecureChannel(shared_key, transcript, "server")
                self.channels[name] = channel
                await P.write_frame(writer, {"type": P.SECURE}, channel.seal(
                    {"type": P.ACK, "ref": "hello", "delivered": True}))
            except Exception as exc:
                self.channels.pop(name, None)
                self.client_modes.pop(name, None)
                self.mode = next(iter(self.client_modes.values()), None)
                reason = "el sıkışma zaman aşımı" if isinstance(exc, asyncio.TimeoutError) else "güvenli el sıkışma başarısız"
                self.log(f"[!] {name}: {reason} ({type(exc).__name__})")
                await self._send_quiet(writer, {"type": P.ERROR, "reason": reason})
                return None
        else:
            try:
                await P.write_frame(writer, {"type": P.ACK, "ref": "hello", "delivered": True})
            except BaseException:
                self.client_modes.pop(name, None)       # ayrılan yeri geri ver
                self.mode = next(iter(self.client_modes.values()), None)
                raise
        self.clients[name] = writer
        self.log(f"[+] {name} bağlandı ({mode} mod)")
        return name

    async def _write_client_frame(self, name, writer, header, payload=b""):
        if self.client_modes.get(name) == P.MODE_SECURE:
            await P.write_frame(writer, {"type": P.SECURE}, self.channels[name].seal(header, payload))
        else:
            await P.write_frame(writer, header, payload)

    @staticmethod
    async def _send_quiet(writer, header):
        try:
            await P.write_frame(writer, header)
        except ConnectionError:
            pass

    # ---- mesaj işleme --------------------------------------------------------
    async def _dispatch(self, sender, header, payload, writer):
        kind = header["type"]
        msg_id = header.get("id")
        if kind == P.TEXT:
            self.log(f"[{sender}] {payload.decode('utf-8', errors='replace')}")
            delivered = await self._forward(sender, header, payload)
        elif kind == P.FILE_CHUNK:
            self._store_chunk(sender, header, payload)
            delivered = await self._forward(sender, header, payload)
        else:
            raise P.ProtocolError(f"bilinmeyen mesaj tipi: {kind}")
        await self._write_client_frame(sender, writer, {"type": P.ACK, "ref": msg_id, "delivered": delivered})

    async def _forward(self, sender, header, payload):
        for name, peer in self.clients.items():
            if name != sender:
                out = dict(header)
                out["from"] = sender
                try:
                    await self._write_client_frame(name, peer, out, payload)
                    return True
                except ConnectionError:
                    return False
        return False

    def _drop_transfers(self, sender):
        """Bağlantısı kapanan istemcinin yarım kalmış aktarımlarını bellekten siler."""
        for key in [k for k in self.transfers if k[0] == sender]:
            del self.transfers[key]

    def _store_chunk(self, sender, header, payload):
        try:
            transfer_id, index, total = str(header["id"]), int(header["index"]), int(header["total"])
            filename = os.path.basename(str(header["name"]))
        except (KeyError, ValueError, TypeError) as exc:
            raise P.ProtocolError("FILE_CHUNK başlığı eksik") from exc
        max_chunks = -(-P.MAX_FILE_SIZE // P.CHUNK_SIZE)   # yukarı yuvarlanmış bölme
        if not filename or total < 1 or not 0 <= index < total:
            raise P.ProtocolError("FILE_CHUNK başlığı geçersiz")
        if total > max_chunks:
            raise P.ProtocolError(f"dosya çok büyük (en fazla {P.MAX_FILE_SIZE // (1024 * 1024)} MB)")
        if len(payload) > P.CHUNK_SIZE:
            raise P.ProtocolError("dosya parçası çok büyük")
        key = (sender, transfer_id)
        entry = self.transfers.get(key)
        if entry is None:
            active = sum(1 for k in self.transfers if k[0] == sender)
            if active >= P.MAX_ACTIVE_TRANSFERS:
                raise P.ProtocolError("aynı anda çok fazla dosya aktarımı")
            entry = self.transfers[key] = {"name": filename, "chunks": {}, "total": total}
        elif entry["total"] != total or entry["name"] != filename:
            raise P.ProtocolError("FILE_CHUNK başlığı aktarım boyunca değişti")
        if index in entry["chunks"]:
            raise P.ProtocolError("aynı dosya parçası iki kez gönderildi")
        entry["chunks"][index] = payload
        if len(entry["chunks"]) == entry["total"]:
            del self.transfers[(sender, transfer_id)]
            os.makedirs(self.out_dir, exist_ok=True)
            path = os.path.join(self.out_dir, f"{sender}_{entry['name']}")
            with open(path, "wb") as f:
                for i in range(entry["total"]):
                    f.write(entry["chunks"][i])
            self.log(f"[{sender}] dosya kaydedildi: {path}")


async def main():
    parser = argparse.ArgumentParser(description="Cipher Forge sunucusu")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=P.DEFAULT_PORT)
    parser.add_argument("--out", default="received", help="gelen dosyaların kaydedileceği klasör")
    args = parser.parse_args()
    server = Server(out_dir=args.out)
    await server.start(args.host, args.port)
    print(f"Sunucu dinliyor: {args.host}:{server.port}")
    await asyncio.Event().wait()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
