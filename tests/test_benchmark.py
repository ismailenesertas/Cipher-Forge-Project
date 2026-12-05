"""Benchmark betiği testi: hazır bir yöntemle (KYBER) kısa ölçüm ve CSV çıktıları."""

import contextlib
import csv
import io
import os
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "benchmark"))

import run_benchmark  # noqa: E402


def _quiet(func, *args):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return func(*args)


class BenchmarkTests(unittest.TestCase):
    def test_kyber_run_writes_csv(self):
        with tempfile.TemporaryDirectory() as out:
            _quiet(run_benchmark.main, ["--runs", "3", "--methods", "KYBER", "--out", out])
            with open(os.path.join(out, "runs.csv"), encoding="utf-8") as f:
                runs = list(csv.DictReader(f))
            with open(os.path.join(out, "results.csv"), encoding="utf-8") as f:
                results = list(csv.DictReader(f))
        self.assertEqual(len(runs), 3)
        self.assertEqual([r["run"] for r in runs], ["1", "2", "3"])
        self.assertEqual(len(results), 1)
        row = results[0]
        self.assertEqual(row["method"], "KYBER")
        self.assertEqual(row["runs"], "3")
        self.assertEqual((row["server_msg_bytes"], row["client_msg_bytes"], row["total_bytes"]),
                         ("1184", "1088", "2272"))
        self.assertGreater(float(row["keygen_ms_mean"]), 0)
        self.assertLessEqual(float(row["keygen_ms_min"]), float(row["keygen_ms_mean"]))
        self.assertLessEqual(float(row["keygen_ms_mean"]), float(row["keygen_ms_max"]))

    def test_summary_statistics(self):
        rows = [{"method": "X", "run": i, "keygen_ms": v, "exchange_ms": 2 * v,
                 "server_msg_bytes": 10, "client_msg_bytes": 20, "total_bytes": 30}
                for i, v in enumerate([1.0, 2.0, 3.0], 1)]
        s = run_benchmark.summarize(rows)
        self.assertEqual(s["keygen_ms_mean"], 2.0)
        self.assertEqual(s["keygen_ms_std"], 1.0)
        self.assertEqual((s["exchange_ms_min"], s["exchange_ms_max"]), (2.0, 6.0))
        self.assertEqual(s["total_bytes"], 30)

    def test_unknown_method_rejected(self):
        with self.assertRaises(SystemExit):
            _quiet(run_benchmark.main, ["--methods", "YOK"])


if __name__ == "__main__":
    unittest.main()
