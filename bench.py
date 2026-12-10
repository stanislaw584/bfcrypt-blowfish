"""Тест скорости: bfcrypt (CBC + HMAC), чистый CBC из библиотеки, OpenSSL bf-cbc и учебная реализация на Python.

Запуск: python3 bench.py. Печатает таблицу в markdown и пишет bench_results.md
"""
import os
import subprocess
import tempfile
import time

from Crypto.Cipher import Blowfish

from bfcrypt import core
from bfcrypt.blowfish_edu import Blowfish as Edu

SIZES_MB = [1, 10, 100]
EDU_BYTES = 64 * 1024
KEY = os.urandom(32)
IV = os.urandom(8)


def timed(fn, repeat=3):
    best = float("inf")
    for _ in range(repeat):
        t = time.perf_counter()
        fn()
        best = min(best, time.perf_counter() - t)
    return best


def openssl_enc(path):
    subprocess.run(
        ["openssl", "enc", "-provider", "legacy", "-provider", "default", "-bf-cbc",
         "-K", KEY.hex(), "-iv", IV.hex(), "-in", path, "-out", os.devnull],
        check=True, capture_output=True,
    )


def main():
    rows = []
    with tempfile.TemporaryDirectory() as d:
        for mb in SIZES_MB:
            path = os.path.join(d, f"{mb}.bin")
            with open(path, "wb") as f:
                f.write(os.urandom(mb << 20))
            enc = os.path.join(d, f"{mb}.bfc")
            dec = os.path.join(d, f"{mb}.out")

            def run_enc():
                core.encrypt_file(path, enc, KEY, b"\x00\x00\x00\x01", force=True)

            def run_dec():
                core.decrypt_file(enc, dec, KEY, force=True)

            def run_raw():
                with open(path, "rb") as f:
                    c = Blowfish.new(KEY, Blowfish.MODE_CBC, IV)
                    for chunk in core.read_chunks(f):
                        c.encrypt(chunk[: len(chunk) - len(chunk) % 8])

            t_enc, t_dec, t_raw = timed(run_enc), timed(run_dec), timed(run_raw)
            try:
                t_ossl = timed(lambda: openssl_enc(path))
            except Exception:
                t_ossl = None
            rows.append((f"{mb} МБ", t_enc, t_dec, t_raw, t_ossl))

        data = os.urandom(EDU_BYTES)
        edu = Edu(KEY)
        t_edu = timed(lambda: edu.encrypt_cbc(data, IV), repeat=1)
        t_ref = timed(lambda: Blowfish.new(KEY, Blowfish.MODE_CBC, IV).encrypt(data))

    def mbs(mb, t):
        return "н/д" if t is None else f"{mb / t:,.0f}"

    lines = [
        "| Размер | bfcrypt шифрование, с | bfcrypt расшифровка, с | только CBC библиотеки, с | OpenSSL bf-cbc, с | bfcrypt шифрование, МБ/с |",
        "|---|---|---|---|---|---|",
    ]
    for (label, te, td, tr, to), mb in zip(rows, SIZES_MB):
        o = "н/д" if to is None else f"{to:.3f}"
        lines.append(f"| {label} | {te:.3f} | {td:.3f} | {tr:.3f} | {o} | {mbs(mb, te)} |")
    lines += [
        "",
        f"Учебная реализация на чистом Python, {EDU_BYTES // 1024} КБ: {t_edu:.2f} с "
        f"({EDU_BYTES / (1 << 20) / t_edu:.3f} МБ/с) против библиотеки {t_ref * 1000:.2f} мс "
        f"(примерно в {t_edu / t_ref:,.0f} раз медленнее).",
    ]
    text = "\n".join(lines)
    print(text)
    with open(os.path.join(os.path.dirname(__file__), "bench_results.md"), "w", encoding="utf-8") as f:
        f.write(text + "\n")


if __name__ == "__main__":
    main()
