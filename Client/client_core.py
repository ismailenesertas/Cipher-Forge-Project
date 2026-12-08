"""İstemci çekirdeği: arayüzden bağımsız, hem CLI hem tkinter tarafından kullanılır."""

import asyncio
import math
import os
import sys
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from common import protocol as P  # noqa: E402


class ClientError(Exception):
    pass


class Client:
    def __init__(self, name, on_text=None, on_file=None, on_disconnect=None, out_dir="downloads"):
        self.name = name
        self.on_text = on_text or (lambda sender, text: None)
        self.on_file = on_file or (lambda sender, path: None)
        # Bağlantı beklenmedik biçimde kapanınca çağrılır: on_disconnect(neden). close() ile kapatınca çağrılmaz.
        self.on_disconnect = on_disconnect or (lambda reason: None)
        self.out_dir = out_dir
        self.mode = P.MODE_INSECURE
        self._reader = None
        self._writer = None
        self._acks = {}
        self._incoming = {}
        self._task = None
        self._closing = False
        self._channel = None
        self.session_info = {"mode": P.MODE_INSECURE, "kex": None,
                             "handshake_ms": 0.0, "key_fingerprint": None}

    async def connect(self, host, port=P.DEFAULT_PORT, mode=P.MODE_INSECURE, kex="RSA"):
        if mode not in (P.MODE_INSECURE, P.MODE_SECURE):
            raise ValueError("mode must be 'insecure' or 'secure'")
        self.mode = mode
        self._reader, self._writer = await asyncio.open_connection(host, port)
        hello = {"type": P.HELLO, "name": self.name, "mode": mode}
        if mode == P.MODE_SECURE:
            hello["kex"] = kex
        started = asyncio.get_running_loop().time()
        await P.write_frame(self._writer, hello)
        if mode == P.MODE_SECURE:
            header, server_msg = await P.read_frame(self._reader)
            if header.get("type") == P.ERROR:
                await self.close()
                raise ClientError(header.get("reason", "bağlantı reddedildi"))
            if header.get("type") != P.KEX_SERVER:
                await self.close()
                raise ClientError("KEX_SERVER bekleniyordu")
            try:
                from crypto import kex as kex_package
                from crypto.kex import base as kex_base
                from crypto.sha256 import sha256
                from common.secure_channel import SecureChannel
                kex_package.load_methods()
                exchange = kex_base.create(kex)
                client_msg, shared_key = exchange.client_respond(server_msg)
                await P.write_frame(self._writer, {"type": P.KEX_CLIENT}, client_msg)
                transcript = sha256(kex.encode("ascii") + server_msg + client_msg)
                self._channel = SecureChannel(shared_key, transcript, "client")
                header, record = await P.read_frame(self._reader)
                if header.get("type") != P.SECURE:
                    raise ClientError("güvenli anahtar onayı bekleniyordu")
                ack_header, _ = self._channel.open(record)
                if ack_header.get("type") != P.ACK or ack_header.get("ref") != "hello":
                    raise ClientError("güvenli anahtar onayı geçersiz")
            except Exception as exc:
                await self.close()
                raise ClientError(f"güvenli el sıkışma başarısız: {exc}") from exc
            self.session_info = {"mode": mode, "kex": kex,
                                 "handshake_ms": (asyncio.get_running_loop().time() - started) * 1000,
                                 "key_fingerprint": self._channel.key_fingerprint}
        else:
            header, _ = await P.read_frame(self._reader)
            self.session_info = {"mode": mode, "kex": None,
                                 "handshake_ms": (asyncio.get_running_loop().time() - started) * 1000,
                                 "key_fingerprint": None}
        if header["type"] == P.ERROR:
            await self.close()
            raise ClientError(header.get("reason", "bağlantı reddedildi"))
        self._task = asyncio.create_task(self._listen())

    async def close(self):
        self._closing = True
        if self._task:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        if self._writer:
            self._writer.close()
            try:
                await self._writer.wait_closed()
            except (ConnectionError, OSError):
                pass
        self._channel = None

    async def _write_frame(self, header, payload=b""):
        if self.mode == P.MODE_SECURE:
            if self._channel is None:
                raise ClientError("güvenli kanal kurulmamış")
            await P.write_frame(self._writer, {"type": P.SECURE},
                                self._channel.seal(header, payload))
        else:
            await P.write_frame(self._writer, header, payload)

    async def send_text(self, text, timeout=10):
        msg_id = uuid.uuid4().hex
        return await self._send({"type": P.TEXT, "id": msg_id}, text.encode("utf-8"), msg_id, timeout)

    async def send_file(self, path, timeout=30):
        name = os.path.basename(path)
        if os.path.getsize(path) > P.MAX_FILE_SIZE:
            raise ClientError(f"dosya çok büyük (en fazla {P.MAX_FILE_SIZE // (1024 * 1024)} MB)")
        with open(path, "rb") as f:
            data = f.read()
        transfer_id = uuid.uuid4().hex
        total = max(1, math.ceil(len(data) / P.CHUNK_SIZE))
        delivered = True
        for i in range(total):
            chunk = data[i * P.CHUNK_SIZE:(i + 1) * P.CHUNK_SIZE]
            header = {"type": P.FILE_CHUNK, "id": transfer_id, "name": name, "index": i, "total": total}
            delivered = await self._send(header, chunk, transfer_id, timeout)
        return delivered

    async def _send(self, header, payload, ack_key, timeout):
        fut = asyncio.get_running_loop().create_future()
        self._acks[ack_key] = fut
        await self._write_frame(header, payload)
        try:
            return await asyncio.wait_for(fut, timeout)
        finally:
            self._acks.pop(ack_key, None)

    async def _listen(self):
        reason = "bağlantı koptu"
        try:
            while True:
                header, payload = await P.read_frame(self._reader)
                if self.mode == P.MODE_SECURE:
                    if header.get("type") != P.SECURE:
                        reason = "güvenli modda SECURE çerçevesi gerekli"
                        break
                    try:
                        header, payload = self._channel.open(payload)
                    except ValueError:
                        reason = "güvenli kayıt doğrulanamadı"
                        break
                elif header.get("type") == P.SECURE:
                    reason = "güvensiz modda SECURE çerçevesi geçersiz"
                    break
                kind = header["type"]
                if kind == P.ACK:
                    fut = self._acks.get(header.get("ref"))
                    if fut and not fut.done():
                        fut.set_result(bool(header.get("delivered")))
                elif kind == P.TEXT:
                    self.on_text(header.get("from"), payload.decode("utf-8", errors="replace"))
                elif kind == P.FILE_CHUNK:
                    self._receive_chunk(header, payload)
                elif kind == P.ERROR:
                    reason = header.get("reason", "sunucu hatası")
                    break
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.CancelledError):
            pass
        except P.ProtocolError as exc:
            reason = f"protokol hatası: {exc}"
        finally:
            for fut in self._acks.values():
                if not fut.done():
                    fut.set_exception(ClientError(reason))
            if not self._closing:
                self.on_disconnect(reason)

    def _receive_chunk(self, header, payload):
        key = (header["from"], header["id"])
        entry = self._incoming.setdefault(key, {"name": os.path.basename(header["name"]), "chunks": {}})
        entry["chunks"][header["index"]] = payload
        if len(entry["chunks"]) == header["total"]:
            del self._incoming[key]
            os.makedirs(self.out_dir, exist_ok=True)
            path = os.path.join(self.out_dir, f"{header['from']}_{entry['name']}")
            with open(path, "wb") as f:
                for i in range(header["total"]):
                    f.write(entry["chunks"][i])
            self.on_file(header["from"], path)
