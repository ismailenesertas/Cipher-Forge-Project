"""Secure envelope and secure client/server integration tests."""

import asyncio
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from Client.client_core import Client, ClientError  # noqa: E402
from Server.server import Server  # noqa: E402
from common.secure_channel import SecureChannel  # noqa: E402


class SecureChannelTests(unittest.TestCase):
    def setUp(self):
        key = b"K" * 16
        transcript = b"T" * 32
        self.client = SecureChannel(key, transcript, "client")
        self.server = SecureChannel(key, transcript, "server")

    def test_roundtrip_and_directional_counters(self):
        record = self.client.seal({"type": "TEXT", "id": "one"}, b"secret")
        self.assertEqual(record[:8], b"\x00" * 8)
        self.assertEqual(self.server.open(record), ({"type": "TEXT", "id": "one"}, b"secret"))
        reply = self.server.seal({"type": "ACK", "ref": "one"})
        self.assertEqual(int.from_bytes(reply[:8], "big"), 0)
        self.assertEqual(self.client.open(reply), ({"type": "ACK", "ref": "one"}, b""))

    def test_tamper_is_rejected_before_decryption(self):
        record = bytearray(self.client.seal({"type": "TEXT"}, b"payload"))
        record[-1] ^= 1
        with patch("common.secure_channel.cbc_decrypt") as decrypt:
            with self.assertRaises(ValueError):
                self.server.open(bytes(record))
            decrypt.assert_not_called()

    def test_replay_and_sequence_skip_are_rejected(self):
        first = self.client.seal({"type": "TEXT"}, b"first")
        self.server.open(first)
        with self.assertRaises(ValueError):
            self.server.open(first)

        next_client = SecureChannel(b"K" * 16, b"T" * 32, "client")
        skipped = next_client.seal({"type": "TEXT"}, b"skip")
        self.server._recv_seq = 3
        with self.assertRaises(ValueError):
            self.server.open(skipped)


class SecureModeIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_mixed_modes_are_rejected(self):
        server = Server(log=lambda _: None)
        await server.start("127.0.0.1", 0)
        host, port = server._server.sockets[0].getsockname()[:2]
        alice = Client("alice")
        bob = Client("bob")
        try:
            await alice.connect(host, port, mode="insecure")
            with self.assertRaises(ClientError):
                await bob.connect(host, port, mode="secure", kex="ECC")
        finally:
            await alice.close()
            await bob.close()
            await server.close()

    async def test_two_clients_exchange_text_with_every_key_exchange(self):
        for method in ("RSA", "DH", "ECC", "KYBER"):
            with self.subTest(kex=method):
                await self._exchange_text(method)

    async def test_secure_multichunk_pdf_transfer(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            source_path = os.path.join(temp_dir, "source.pdf")
            content = b"%PDF-1.7\n" + bytes(i % 251 for i in range(70_000))
            with open(source_path, "wb") as source:
                source.write(content)

            received = asyncio.Event()
            received_paths = []
            server = Server(out_dir=os.path.join(temp_dir, "server"), log=lambda _: None)
            await server.start("127.0.0.1", 0)
            host, port = server._server.sockets[0].getsockname()[:2]
            alice = Client("alice", out_dir=os.path.join(temp_dir, "alice"))
            bob = Client("bob", on_file=lambda _sender, path: (received_paths.append(path), received.set()),
                         out_dir=os.path.join(temp_dir, "bob"))
            try:
                await alice.connect(host, port, mode="secure", kex="ECC")
                await bob.connect(host, port, mode="secure", kex="ECC")
                self.assertTrue(await alice.send_file(source_path))
                await asyncio.wait_for(received.wait(), timeout=3)
                with open(received_paths[0], "rb") as received_file:
                    self.assertEqual(received_file.read(), content)
            finally:
                await alice.close()
                await bob.close()
                await server.close()

    async def _exchange_text(self, method):
        received = asyncio.Event()
        inbox = []
        server = Server(log=lambda _: None)
        await server.start("127.0.0.1", 0)
        host, port = server._server.sockets[0].getsockname()[:2]
        alice = Client("alice", out_dir="test-downloads")
        bob = Client("bob", on_text=lambda sender, text: (inbox.append((sender, text)), received.set()),
                     out_dir="test-downloads")
        try:
            await alice.connect(host, port, mode="secure", kex=method)
            await bob.connect(host, port, mode="secure", kex=method)
            self.assertEqual(alice.session_info["kex"], method)
            self.assertEqual(len(alice.session_info["key_fingerprint"]), 16)
            self.assertEqual(len(bob.session_info["key_fingerprint"]), 16)
            self.assertTrue(await alice.send_text("merhaba güvenli kanal"))
            await asyncio.wait_for(received.wait(), timeout=2)
            self.assertEqual(inbox, [("alice", "merhaba güvenli kanal")])
        finally:
            await alice.close()
            await bob.close()
            await server.close()


if __name__ == "__main__":
    unittest.main()
