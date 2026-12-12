"""Sunucu el sıkışma testleri: yarım kalan güvenli el sıkışma diğer istemciyi etkilememeli."""

import asyncio
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from Client.client_core import Client, ClientError  # noqa: E402
from Server.server import Server  # noqa: E402
from common import protocol as P  # noqa: E402


class PendingHandshakeTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.server = Server(out_dir=self.tmp.name, log=lambda *_: None)
        await self.server.start("127.0.0.1", 0)
        self.reasons = []
        self.alice = Client("alice", on_disconnect=self.reasons.append, out_dir=self.tmp.name)
        await self.alice.connect("127.0.0.1", self.server.port, mode="secure", kex="ECC")
        self.extra = []

    async def asyncTearDown(self):
        for writer in self.extra:
            writer.close()
        await self.alice.close()
        await self.server.close()
        self.tmp.cleanup()

    async def _stalled_peer(self, name="bob"):
        """HELLO gönderip KEX_SERVER'ı alan ama KEX_CLIENT göndermeyen istemci."""
        reader, writer = await asyncio.open_connection("127.0.0.1", self.server.port)
        self.extra.append(writer)
        await P.write_frame(writer, {"type": P.HELLO, "name": name, "mode": "secure", "kex": "ECC"})
        header, _ = await P.read_frame(reader)
        self.assertEqual(header["type"], P.KEX_SERVER)
        return reader

    async def test_message_during_peer_handshake_keeps_sender_connected(self):
        await self._stalled_peer()
        self.assertNotIn("bob", self.server.clients)          # yalnızca yer ayırdı
        delivered = await self.alice.send_text("bob henüz hazır değil", timeout=2)
        self.assertFalse(delivered)                           # iletilmedi ama bağlantı sağlam
        await asyncio.sleep(0.1)
        self.assertFalse(self.alice._task.done())
        self.assertEqual(self.reasons, [])

    async def test_pending_handshake_counts_toward_capacity(self):
        await self._stalled_peer()
        carol = Client("carol")
        with self.assertRaises(ClientError):
            await carol.connect("127.0.0.1", self.server.port, mode="secure", kex="ECC")

    async def test_handshake_timeout_frees_slot(self):
        with mock.patch.object(P, "HANDSHAKE_TIMEOUT", 0.2):
            reader = await self._stalled_peer()
            header, _ = await asyncio.wait_for(P.read_frame(reader), 2)
        self.assertEqual(header["type"], P.ERROR)
        self.assertIn("zaman aşımı", header["reason"])
        await asyncio.sleep(0.05)
        self.assertNotIn("bob", self.server.client_modes)
        carol = Client("carol", out_dir=self.tmp.name)
        try:
            await carol.connect("127.0.0.1", self.server.port, mode="secure", kex="ECC")
            self.assertIn("carol", self.server.clients)
        finally:
            await carol.close()

    async def test_peer_receives_after_handshake_completes(self):
        inbox = []
        got = asyncio.Event()
        bob = Client("bob", on_text=lambda s, t: (inbox.append((s, t)), got.set()), out_dir=self.tmp.name)
        try:
            await bob.connect("127.0.0.1", self.server.port, mode="secure", kex="RSA")
            self.assertTrue(await self.alice.send_text("artık hazırsın"))
            await asyncio.wait_for(got.wait(), 2)
            self.assertEqual(inbox, [("alice", "artık hazırsın")])
        finally:
            await bob.close()


if __name__ == "__main__":
    unittest.main()
