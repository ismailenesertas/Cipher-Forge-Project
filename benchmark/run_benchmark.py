"""Anahtar dağıtım yöntemlerinin karşılaştırmalı ölçümü.

Her yöntem için `--runs` kez (varsayılan 10) tam bir anahtar dağıtımı yapılır:
    anahtar üretme süresi  = server_start() süresi
    anahtar değişim süresi = client_respond() + server_finish() süresi
    paket boyutu           = len(sunucu mesajı) + len(istemci mesajı)

Çıktılar:
    <out>/runs.csv     her ölçümün ham değerleri
    <out>/results.csv  yöntem başına ortalama, standart sapma, en küçük, en büyük

Kullanım:
    python benchmark/run_benchmark.py                 # hazır olan tüm yöntemler, 10 ölçüm
    python benchmark/run_benchmark.py --runs 3 --methods KYBER
"""

import argparse
import csv
import os
import platform
import statistics
import sys
import time

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from crypto import kex  # noqa: E402
from crypto.kex import base  # noqa: E402

TIMED = ("keygen_ms", "exchange_ms")
SIZES = ("server_msg_bytes", "client_msg_bytes", "total_bytes")


def measure(name, runs):
    """Bir yöntem için `runs` ölçüm yapar ve her biri için bir satır döner."""
    rows = []
    for i in range(1, runs + 1):
        server, client = base.create(name), base.create(name)
        t0 = time.perf_counter()
        server_msg = server.server_start()
        t1 = time.perf_counter()
        client_msg, client_key = client.client_respond(server_msg)
        server_key = server.server_finish(client_msg)
        t2 = time.perf_counter()
        if client_key != server_key or len(client_key) != base.AES_KEY_LEN:
            raise RuntimeError(f"{name}: iki tarafın anahtarı uyuşmadı (ölçüm {i})")
        rows.append({
            "method": name,
            "run": i,
            "keygen_ms": (t1 - t0) * 1000,
            "exchange_ms": (t2 - t1) * 1000,
            "server_msg_bytes": len(server_msg),
            "client_msg_bytes": len(client_msg),
            "total_bytes": len(server_msg) + len(client_msg),
        })
    return rows


def summarize(rows):
    """Bir yöntemin ham ölçümlerinden özet satırı üretir."""
    summary = {"method": rows[0]["method"], "runs": len(rows)}
    for field in TIMED:
        values = [r[field] for r in rows]
        summary[f"{field}_mean"] = statistics.mean(values)
        summary[f"{field}_std"] = statistics.stdev(values) if len(values) > 1 else 0.0
        summary[f"{field}_min"] = min(values)
        summary[f"{field}_max"] = max(values)
    for field in SIZES:
        summary[field] = rows[0][field]   # boyutlar her ölçümde aynıdır
    return summary


def _write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        for row in rows:
            writer.writerow({k: round(v, 3) if isinstance(v, float) else v for k, v in row.items()})


def main(argv=None):
    parser = argparse.ArgumentParser(description="Anahtar dağıtım yöntemleri benchmark")
    parser.add_argument("--runs", type=int, default=10)
    parser.add_argument("--methods", nargs="*", help="ör. RSA DH ECC KYBER (varsayılan: hazır olanların hepsi)")
    parser.add_argument("--out", default=os.path.dirname(os.path.abspath(__file__)))
    args = parser.parse_args(argv)

    available = kex.load_methods()
    methods = args.methods or available
    missing = [m for m in methods if m not in available]
    if missing:
        parser.error(f"hazır olmayan yöntem: {', '.join(missing)} (hazır: {', '.join(available) or 'yok'})")
    if args.runs < 1:
        parser.error("--runs en az 1 olmalı")

    print(f"Python {platform.python_version()} · {platform.system()} {platform.release()} · {platform.processor()}")
    print(f"Yöntemler: {', '.join(methods)} · ölçüm sayısı: {args.runs}")
    all_runs, summaries = [], []
    for name in methods:
        rows = measure(name, args.runs)
        all_runs += rows
        s = summarize(rows)
        summaries.append(s)
        print(f"  {name:6s} anahtar üretme {s['keygen_ms_mean']:9.2f} ms · "
              f"değişim {s['exchange_ms_mean']:9.2f} ms · paket {s['total_bytes']} B")

    os.makedirs(args.out, exist_ok=True)
    _write_csv(os.path.join(args.out, "runs.csv"), all_runs)
    _write_csv(os.path.join(args.out, "results.csv"), summaries)
    print(f"Kaydedildi: {os.path.join(args.out, 'results.csv')}")
    return summaries


if __name__ == "__main__":
    main()
