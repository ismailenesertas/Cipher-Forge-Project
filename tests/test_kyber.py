"""ML-KEM-768 testleri.

Kaynak: NIST ACVP-Server, ML-KEM-keyGen-FIPS203 ve ML-KEM-encapDecap-FIPS203
(https://github.com/usnistgov/ACVP-Server, gen-val/json-files). Yalnızca ML-KEM-768
grupları tests/vectors/mlkem768_acvp.json dosyasına alınmıştır.
"""

import json
import os
import secrets
import sys
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from crypto.kex import base  # noqa: E402
from crypto.kex import kyber  # noqa: E402

with open(os.path.join(ROOT, "tests", "vectors", "mlkem768_acvp.json"), encoding="utf-8") as _f:
    VECTORS = json.load(_f)

h = bytes.fromhex


def _schoolbook(f, g):
    """Z_q[X]/(X^256 + 1) içinde doğrudan (negasiklik) çarpım: NTT'yi doğrulamak için."""
    res = [0] * 256
    for i, a in enumerate(f):
        for j, b in enumerate(g):
            if i + j < 256:
                res[i + j] += a * b
            else:
                res[i + j - 256] -= a * b
    return [x % kyber.Q for x in res]


def _random_poly():
    return [secrets.randbelow(kyber.Q) for _ in range(256)]


class ArithmeticTests(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(kyber.ZETAS[0], 1)
        self.assertEqual(kyber.ZETAS[1], 1729)                       # FIPS 203 Ek A
        self.assertEqual(kyber._mod_pow(17, 128, kyber.Q), kyber.Q - 1)  # 17 ilkel 256. kök
        self.assertEqual(kyber.N_INV * 128 % kyber.Q, 1)
        self.assertEqual((kyber.EK_LEN, kyber.DK_LEN, kyber.CT_LEN), (1184, 2400, 1088))

    def test_ntt_roundtrip(self):
        for _ in range(5):
            f = _random_poly()
            self.assertEqual(kyber._ntt_inv(kyber._ntt(f)), f)

    def test_ntt_multiplication_matches_schoolbook(self):
        for _ in range(3):
            f, g = _random_poly(), _random_poly()
            via_ntt = kyber._ntt_inv(kyber._multiply_ntts(kyber._ntt(f), kyber._ntt(g)))
            self.assertEqual(via_ntt, _schoolbook(f, g))

    def test_byte_encode_roundtrip(self):
        for d in (1, 4, 10, 12):
            limit = kyber.Q if d == 12 else 1 << d
            f = [secrets.randbelow(limit) for _ in range(256)]
            data = kyber._byte_encode(f, d)
            self.assertEqual(len(data), 32 * d)
            self.assertEqual(kyber._byte_decode(data, d), f)

    def test_decode12_reduces_mod_q(self):
        data = kyber._byte_encode([4095] * 256, 12)
        self.assertEqual(kyber._byte_decode(data, 12), [4095 % kyber.Q] * 256)

    def test_compress_error_bound(self):
        # |x − Decompress(Compress(x))| mod± q ≤ round(q / 2^(d+1))
        for d in (1, 4, 10):
            bound = (kyber.Q + (1 << d)) >> (d + 1)
            xs = list(range(kyber.Q))
            back = kyber._decompress(kyber._compress(xs, d), d)
            for x, y in zip(xs, back):
                diff = (x - y) % kyber.Q
                self.assertLessEqual(min(diff, kyber.Q - diff), bound)

    def test_cbd_range(self):
        poly = kyber._sample_cbd(secrets.token_bytes(128), 2)
        for x in poly:
            self.assertIn(x, (0, 1, 2, kyber.Q - 1, kyber.Q - 2))

    def test_sample_ntt_range(self):
        poly = kyber._sample_ntt(secrets.token_bytes(34))
        self.assertEqual(len(poly), 256)
        self.assertTrue(all(0 <= x < kyber.Q for x in poly))


class AcvpTests(unittest.TestCase):
    def test_keygen(self):
        for t in VECTORS["keyGen"]:
            with self.subTest(tcId=t["tcId"]):
                ek, dk = kyber.ml_kem_keygen(h(t["d"]), h(t["z"]))
                self.assertEqual(ek.hex().upper(), t["ek"].upper())
                self.assertEqual(dk.hex().upper(), t["dk"].upper())

    def test_encapsulation(self):
        for t in VECTORS["encapsulation"]:
            with self.subTest(tcId=t["tcId"]):
                shared, c = kyber.ml_kem_encaps(h(t["ek"]), h(t["m"]))
                self.assertEqual(c.hex().upper(), t["c"].upper())
                self.assertEqual(shared.hex().upper(), t["k"].upper())

    def test_decapsulation(self):
        # "modified ciphertext" durumları örtük reti (J(z ‖ c)) sınar.
        reasons = {t["reason"] for t in VECTORS["decapsulation"]}
        self.assertIn("modified ciphertext", reasons)
        for t in VECTORS["decapsulation"]:
            with self.subTest(tcId=t["tcId"], reason=t["reason"]):
                shared = kyber.ml_kem_decaps(h(t["dk"]), h(t["c"]))
                self.assertEqual(shared.hex().upper(), t["k"].upper())

    def test_encapsulation_key_check(self):
        for t in VECTORS["encapsulationKeyCheck"]:
            with self.subTest(tcId=t["tcId"], reason=t["reason"]):
                self.assertEqual(kyber.encapsulation_key_check(h(t["ek"])), t["testPassed"])

    def test_decapsulation_key_check(self):
        for t in VECTORS["decapsulationKeyCheck"]:
            with self.subTest(tcId=t["tcId"], reason=t["reason"]):
                self.assertEqual(kyber.decapsulation_key_check(h(t["dk"])), t["testPassed"])

    def test_vector_counts(self):
        counts = {k: len(v) for k, v in VECTORS.items() if isinstance(v, list)}
        self.assertEqual(counts, {"keyGen": 25, "encapsulation": 25, "decapsulation": 10,
                                  "decapsulationKeyCheck": 10, "encapsulationKeyCheck": 10})


class KeyExchangeTests(unittest.TestCase):
    def test_registered(self):
        self.assertIs(base.REGISTRY["KYBER"], kyber.KyberKeyExchange)

    def test_flow(self):
        server, client = base.create("KYBER"), base.create("KYBER")
        server_msg = server.server_start()
        client_msg, client_key = client.client_respond(server_msg)
        server_key = server.server_finish(client_msg)
        self.assertEqual(len(server_msg), 1184)
        self.assertEqual(len(client_msg), 1088)
        self.assertEqual(len(client_key), base.AES_KEY_LEN)
        self.assertEqual(client_key, server_key)

    def test_fresh_keys_each_time(self):
        keys = set()
        for _ in range(2):
            server, client = base.create("KYBER"), base.create("KYBER")
            _, key = client.client_respond(server.server_start())
            keys.add(key)
        self.assertEqual(len(keys), 2)

    def test_tampered_ciphertext_gives_different_key(self):
        server, client = base.create("KYBER"), base.create("KYBER")
        client_msg, client_key = client.client_respond(server.server_start())
        tampered = bytes([client_msg[0] ^ 1]) + client_msg[1:]
        self.assertNotEqual(server.server_finish(tampered), client_key)

    def test_invalid_inputs(self):
        server, client = base.create("KYBER"), base.create("KYBER")
        ek = server.server_start()
        with self.assertRaises(ValueError):
            client.client_respond(ek[:-1])                       # yanlış uzunluk
        bad_ek = b"\xff" * (384 * kyber.K) + ek[384 * kyber.K:]   # katsayılar ≥ q
        with self.assertRaises(ValueError):
            client.client_respond(bad_ek)
        with self.assertRaises(ValueError):
            server.server_finish(b"\x00" * 100)                  # yanlış uzunluk

    def test_finish_requires_start_and_is_single_use(self):
        server, client = base.create("KYBER"), base.create("KYBER")
        with self.assertRaises(ValueError):
            server.server_finish(b"\x00" * kyber.CT_LEN)
        client_msg, _ = client.client_respond(server.server_start())
        server.server_finish(client_msg)
        with self.assertRaises(ValueError):
            server.server_finish(client_msg)


if __name__ == "__main__":
    unittest.main()
