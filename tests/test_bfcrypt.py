import os
import stat
import subprocess
import sys

import pytest
from Crypto.Cipher import Blowfish as RefBlowfish

from bfcrypt import core, cli
from bfcrypt.blowfish_edu import Blowfish as EduBlowfish, _init_tables
from bfcrypt.keystore import FileKeyStore


@pytest.fixture
def store(tmp_path):
    s = FileKeyStore(tmp_path / "keys")
    s.generate(32)
    return s


def roundtrip(tmp_path, store, data, name="f.bin"):
    src = tmp_path / name
    src.write_bytes(data)
    enc = tmp_path / (name + ".bfc")
    kid = store.active_id()
    core.encrypt_file(str(src), str(enc), store.get(kid), bytes.fromhex(kid))
    dec = tmp_path / (name + ".out")
    core.decrypt_file(str(enc), str(dec), store.get(kid))
    return enc, dec.read_bytes()


# ---- Корректность алгоритма ------------------------------------------------

def test_pi_constants():
    p, s = _init_tables()
    assert p[0] == 0x243F6A88 and p[17] == 0x8979FB1B
    assert s[0][0] == 0xD1310BA6 and s[3][255] == 0x3AC372E6


# (ключ, открытый текст, шифртекст) из тестовых векторов Blowfish Эрика Янга
VECTORS = [
    ("0000000000000000", "0000000000000000", "4EF997456198DD78"),
    ("FFFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFF", "51866FD5B85ECB8A"),
    ("3000000000000000", "1000000000000001", "7D856F9A613063F2"),
    ("1111111111111111", "1111111111111111", "2466DD878B963C9D"),
    ("0123456789ABCDEF", "1111111111111111", "61F9C3802281B096"),
]


@pytest.mark.parametrize("key,pt,ct", VECTORS)
def test_known_vectors_edu_and_library(key, pt, ct):
    k, p, c = bytes.fromhex(key), bytes.fromhex(pt), bytes.fromhex(ct)
    assert EduBlowfish(k).encrypt_block(p) == c
    assert EduBlowfish(k).decrypt_block(c) == p
    assert RefBlowfish.new(k, RefBlowfish.MODE_ECB).encrypt(p) == c


@pytest.mark.parametrize("klen", [4, 7, 16, 32, 56])
def test_edu_matches_library_cbc(klen):
    key, iv, data = os.urandom(klen), os.urandom(8), os.urandom(8 * 20)
    ref = RefBlowfish.new(key, RefBlowfish.MODE_CBC, iv).encrypt(data)
    edu = EduBlowfish(key)
    assert edu.encrypt_cbc(data, iv) == ref
    assert edu.decrypt_cbc(ref, iv) == data


# ---- Функциональные --------------------------------------------------------

@pytest.mark.parametrize("size", [0, 1, 7, 8, 9, 15, 16, 1000, (1 << 20) - 1, 1 << 20, (1 << 20) + 5, 3 * (1 << 20) + 3])
def test_roundtrip_sizes(tmp_path, store, size):
    data = os.urandom(size)
    enc, out = roundtrip(tmp_path, store, data)
    assert out == data
    # размер контейнера = заголовок + шифртекст с набивкой + подпись
    assert enc.stat().st_size == core.HEADER_LEN + (size // 8 + 1) * 8 + core.TAG_LEN


def test_text_file_utf8(tmp_path, store):
    data = "Конфиденциально: отчет за Q3\n".encode() * 100
    _, out = roundtrip(tmp_path, store, data, "r.txt")
    assert out == data


@pytest.mark.parametrize("bits", [32, 40, 128, 256, 448])
def test_key_lengths(tmp_path, bits):
    s = FileKeyStore(tmp_path / "k")
    s.generate(bits // 8)
    assert s.bits(s.active_id()) == bits
    _, out = roundtrip(tmp_path, s, b"hello blowfish")
    assert out == b"hello blowfish"


@pytest.mark.parametrize("bits", [24, 456, 0])
def test_bad_key_length_rejected(tmp_path, bits):
    store = FileKeyStore(tmp_path / "k")
    with pytest.raises(core.BfError):
        store.generate(bits // 8)
    assert os.listdir(store.root) == []  # в каталоге ключей ничего не осталось


def test_iv_unique_per_file(tmp_path, store):
    data = b"same plaintext" * 10
    e1, _ = roundtrip(tmp_path, store, data, "a")
    e2, _ = roundtrip(tmp_path, store, data, "b")
    assert core.read_header(str(e1))[1] != core.read_header(str(e2))[1]
    assert e1.read_bytes() != e2.read_bytes()


def test_interop_with_openssl(tmp_path):
    """Чистый CBC должен давать тот же результат, что и bf-cbc в OpenSSL."""
    key, iv, data = os.urandom(16), os.urandom(8), os.urandom(4096)
    ref = RefBlowfish.new(key, RefBlowfish.MODE_CBC, iv).encrypt(data)
    (tmp_path / "p").write_bytes(data)
    r = subprocess.run(
        ["openssl", "enc", "-provider", "legacy", "-provider", "default", "-bf-cbc", "-nopad",
         "-K", key.hex(), "-iv", iv.hex(), "-in", str(tmp_path / "p")],
        capture_output=True,
    )
    if r.returncode != 0:
        pytest.skip("openssl legacy provider unavailable")
    assert r.stdout == ref


# ---- Ошибки ----------------------------------------------------------------

def test_wrong_key_detected(tmp_path, store):
    enc, _ = roundtrip(tmp_path, store, b"secret" * 50)
    other = os.urandom(32)
    with pytest.raises(core.AuthError):
        core.decrypt_file(str(enc), str(tmp_path / "x"), other)
    assert not (tmp_path / "x").exists()  # ни открытого текста, ни недописанного файла


@pytest.mark.parametrize("pos", ["header_iv", "middle", "tag"])
def test_tamper_detected(tmp_path, store, pos):
    enc, _ = roundtrip(tmp_path, store, os.urandom(500))
    raw = bytearray(enc.read_bytes())
    idx = {"header_iv": 10, "middle": 100, "tag": len(raw) - 1}[pos]
    raw[idx] ^= 0x01
    enc.write_bytes(raw)
    kid = store.active_id()
    with pytest.raises(core.AuthError):
        core.decrypt_file(str(enc), str(tmp_path / "x"), store.get(kid))


def test_truncated_and_garbage(tmp_path, store):
    enc, _ = roundtrip(tmp_path, store, os.urandom(500))
    kid = store.active_id()
    raw = enc.read_bytes()
    enc.write_bytes(raw[:-9])
    with pytest.raises(core.BfError):  # длина не подходит под формат или MAC не сходится
        core.decrypt_file(str(enc), str(tmp_path / "x"), store.get(kid))
    (tmp_path / "junk").write_bytes(b"hello world" * 10)
    with pytest.raises(core.FormatError):
        core.read_header(str(tmp_path / "junk"))
    (tmp_path / "tiny").write_bytes(b"BFC1")
    with pytest.raises(core.FormatError):
        core.read_header(str(tmp_path / "tiny"))


def test_refuses_overwrite(tmp_path, store):
    enc, _ = roundtrip(tmp_path, store, b"x")
    kid = store.active_id()
    with pytest.raises(core.BfError):
        core.encrypt_file(str(tmp_path / "f.bin"), str(enc), store.get(kid), bytes.fromhex(kid))


# ---- Управление ключами ------------------------------------------------------

@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_key_file_permissions(tmp_path):
    s = FileKeyStore(tmp_path / "keys")
    kid = s.generate(16)
    assert stat.S_IMODE(os.stat(s._path(kid)).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(s.root).st_mode) == 0o700
    os.chmod(s._path(kid), 0o644)
    with pytest.raises(core.BfError):
        s.get(kid)


def test_keys_are_random_and_unique(tmp_path):
    s = FileKeyStore(tmp_path / "keys")
    keys = {s.get(s.generate(32)) for _ in range(20)}
    assert len(keys) == 20


def test_rotation(tmp_path, store):
    data = os.urandom(3000)
    enc, _ = roundtrip(tmp_path, store, data)
    old = store.active_id()
    new = store.generate(32)
    core.rotate_file(str(enc), store.get(old), store.get(new), bytes.fromhex(new))
    assert core.read_header(str(enc))[0] == bytes.fromhex(new)
    core.decrypt_file(str(enc), str(tmp_path / "r"), store.get(new))
    assert (tmp_path / "r").read_bytes() == data
    with pytest.raises(core.AuthError):  # старый ключ его уже не открывает
        core.decrypt_file(str(enc), str(tmp_path / "r2"), store.get(old))


# ---- Командная строка, утечки ключа ---------------------------------------------

def test_cli_end_to_end_no_key_leak(tmp_path, capsys):
    home = str(tmp_path / "home")
    base = ["--store", "file", "--home", home]
    assert cli.main(base + ["keygen", "--bits", "256"]) == 0
    f = tmp_path / "doc.txt"
    f.write_bytes(b"payroll data\n" * 100)
    assert cli.main(base + ["encrypt", "--input", str(f)]) == 0
    f.unlink()
    assert cli.main(base + ["decrypt", "--input", str(tmp_path / "doc.txt.bfc")]) == 0
    assert f.read_bytes() == b"payroll data\n" * 100
    assert cli.main(base + ["keys"]) == 0
    captured = capsys.readouterr()
    key_hex = open(os.path.join(home, os.listdir(home)[0] if os.listdir(home)[0].endswith(".key") else
                                [n for n in os.listdir(home) if n.endswith(".key")][0])).read().strip()
    assert key_hex not in captured.out + captured.err


def test_cli_exit_codes(tmp_path):
    base = ["--store", "file", "--home", str(tmp_path / "home")]
    assert cli.main(base + ["encrypt", "--input", "nofile"]) == cli.EXIT_ERROR  # активного ключа нет
    cli.main(base + ["keygen"])
    assert cli.main(base + ["encrypt", "--input", str(tmp_path / "missing")]) == cli.EXIT_ERROR
    (tmp_path / "junk.bfc").write_bytes(b"x" * 100)
    assert cli.main(base + ["decrypt", "--input", str(tmp_path / "junk.bfc")]) == cli.EXIT_FORMAT
    # в заголовке неизвестный идентификатор ключа
    other = ["--store", "file", "--home", str(tmp_path / "other")]
    cli.main(other + ["keygen"])
    (tmp_path / "a.txt").write_bytes(b"data")
    cli.main(other + ["encrypt", "--input", str(tmp_path / "a.txt")])
    assert cli.main(base + ["decrypt", "--input", str(tmp_path / "a.txt.bfc"), "--output", str(tmp_path / "z")]) == cli.EXIT_NOKEY
    # код 0 и --key-id у decrypt (FR-11, FR-12)
    (tmp_path / "b.txt").write_bytes(b"data")
    assert cli.main(base + ["encrypt", "--input", str(tmp_path / "b.txt")]) == cli.EXIT_OK
    enc = tmp_path / "b.txt.bfc"
    kid = core.read_header(str(enc))[0].hex()
    assert cli.main(base + ["decrypt", "--input", str(enc), "--output", str(tmp_path / "b1"), "--key-id", kid]) == cli.EXIT_OK
    assert cli.main(base + ["decrypt", "--input", str(enc), "--output", str(tmp_path / "b2"), "--key-id", "00000000"]) == cli.EXIT_NOKEY
    assert not (tmp_path / "b2").exists()
    # код 2: поврежден шифртекст (HMAC не сошелся)
    raw = bytearray(enc.read_bytes())
    raw[20] ^= 1
    enc.write_bytes(bytes(raw))
    assert cli.main(base + ["decrypt", "--input", str(enc), "--output", str(tmp_path / "b3")]) == cli.EXIT_AUTH
    assert not (tmp_path / "b3").exists()
    # keygen с неверной длиной не оставляет файла ключа (FR-2)
    assert cli.main(["--store", "file", "--home", str(tmp_path / "h2"), "keygen", "--bits", "24"]) == cli.EXIT_ERROR
    assert [n for n in os.listdir(tmp_path / "h2") if n.endswith(".key")] == []


def test_no_hardcoded_key_in_source():
    root = os.path.join(os.path.dirname(__file__), "..", "bfcrypt")
    for name in os.listdir(root):
        if name.endswith(".py") and name != "blowfish_edu.py":
            text = open(os.path.join(root, name), encoding="utf-8").read()
            assert "ntn_" not in text and "password" not in text.lower().replace("get_password", "").replace("set_password", "")


# ---- Пункты, добавленные после сверки с техническим заданием --------------------

def test_size_limit_fr8(tmp_path, store, monkeypatch):
    monkeypatch.setattr(core, "MAX_PLAINTEXT_BYTES", 16)
    src = tmp_path / "big.bin"
    src.write_bytes(b"x" * 17)
    kid = store.active_id()
    with pytest.raises(core.BfError, match="too large"):
        core.encrypt_file(str(src), str(tmp_path / "big.bfc"), store.get(kid), bytes.fromhex(kid))
    assert not (tmp_path / "big.bfc").exists()


def test_short_key_warning_fr2(tmp_path, capsys):
    base = ["--store", "file", "--home", str(tmp_path / "home")]
    assert cli.main(base + ["keygen", "--bits", "32"]) == 0
    assert "not recommended" in capsys.readouterr().err
    assert cli.main(base + ["keygen", "--bits", "128"]) == 0
    assert "not recommended" not in capsys.readouterr().err
    assert cli.main(base + ["keygen", "--bits", "256"]) == 0
    assert "not recommended" not in capsys.readouterr().err
    assert cli.main(base + ["keygen", "--bits", "24"]) == cli.EXIT_ERROR
    assert cli.main(base + ["keygen", "--bits", "456"]) == cli.EXIT_ERROR


def test_help_fr11(capsys):
    assert cli.main(["help"]) == 0
    out = capsys.readouterr().out
    assert "examples:" in out and "encrypt --input" in out and "warning" in out


def test_bad_parameters_exit_1(tmp_path):
    base = ["--store", "file", "--home", str(tmp_path / "home")]
    assert cli.main(base + ["encrypt"]) == cli.EXIT_ERROR  # --input обязателен
    assert cli.main(base + ["nonsense"]) == cli.EXIT_ERROR


def test_rotate_accepts_force_fr11(tmp_path):
    base = ["--store", "file", "--home", str(tmp_path / "home")]
    cli.main(base + ["keygen"])
    f = tmp_path / "a.txt"
    f.write_bytes(b"data")
    cli.main(base + ["encrypt", "--input", str(f)])
    assert cli.main(base + ["rotate", "--input", str(tmp_path / "a.txt.bfc"), "--force"]) == 0


def test_log_fr13(tmp_path):
    home = tmp_path / "home"
    base = ["--store", "file", "--home", str(home)]
    cli.main(base + ["keygen"])
    f = tmp_path / "secret.txt"
    f.write_bytes(b"top secret content")
    cli.main(base + ["encrypt", "--input", str(f)])
    cli.main(base + ["decrypt", "--input", str(tmp_path / "missing.bfc")])
    log = (home / "bfcrypt.log").read_text()
    key_hex = next(home.glob("*.key")).read_text().strip()
    lines = log.splitlines()
    assert len(lines) == 3
    assert lines[1].split()[1:] == ["encrypt", str(f), "0"]
    assert lines[2].split()[-1] == "1"
    assert key_hex not in log and "top secret" not in log


# ---- По одной проверке на каждое оставшееся требование ТЗ -----------------------

def test_keys_command_fr3(tmp_path, capsys):
    base = ["--store", "file", "--home", str(tmp_path / "home")]
    cli.main(base + ["keygen", "--bits", "128"])
    cli.main(base + ["keygen", "--bits", "256"])
    capsys.readouterr()
    assert cli.main(base + ["keys"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 2
    assert sum("(active)" in x for x in lines) == 1
    assert all(len(x.split()[0]) == 8 and "bit" in x for x in lines)  # только идентификатор и длина


def test_container_layout_fr7(tmp_path, store):
    enc, _ = roundtrip(tmp_path, store, b"x" * 20)
    raw = enc.read_bytes()
    kid = store.active_id()
    assert raw[:4] == b"BFC1" and raw[4:8].hex() == kid
    assert len(raw) == 4 + 4 + 8 + 24 + 32  # из 20 байт получается 24 байта шифртекста с набивкой


def test_key_selection_fr12(tmp_path):
    base = ["--store", "file", "--home", str(tmp_path / "home")]
    cli.main(base + ["keygen"])
    store = FileKeyStore(tmp_path / "home")
    first = store.active_id()
    f = tmp_path / "a.txt"
    f.write_bytes(b"data")
    cli.main(base + ["encrypt", "--input", str(f)])
    assert core.read_header(str(tmp_path / "a.txt.bfc"))[0].hex() == first
    cli.main(base + ["keygen"])  # активный ключ меняется
    assert store.active_id() != first
    f.unlink()
    assert cli.main(base + ["decrypt", "--input", str(tmp_path / "a.txt.bfc")]) == 0  # ключ берется по заголовку
    assert f.read_bytes() == b"data"


def test_plaintext_and_key_not_in_container_sr1(tmp_path, store):
    data = b"CONFIDENTIAL-CLIENT-LIST " * 20
    enc, _ = roundtrip(tmp_path, store, data)
    raw = enc.read_bytes()
    assert b"CONFIDENTIAL" not in raw
    assert store.get(store.active_id()) not in raw


def test_key_not_accepted_as_parameter_sr3(tmp_path):
    base = ["--store", "file", "--home", str(tmp_path / "home")]
    assert cli.main(base + ["encrypt", "--input", "x", "--key", "00112233"]) == cli.EXIT_ERROR


def test_mac_key_separate_sr6():
    enc_key, mac_key = core.derive_keys(os.urandom(32))
    assert enc_key != mac_key and len(mac_key) == 32


def test_same_message_for_wrong_key_and_tamper_sr9(tmp_path, store):
    enc, _ = roundtrip(tmp_path, store, b"secret" * 50)
    msgs = []
    with pytest.raises(core.AuthError) as e1:
        core.decrypt_file(str(enc), str(tmp_path / "x"), os.urandom(32))
    msgs.append(str(e1.value))
    raw = bytearray(enc.read_bytes())
    raw[30] ^= 1
    enc.write_bytes(bytes(raw))
    kid = store.active_id()
    with pytest.raises(core.AuthError) as e2:
        core.decrypt_file(str(enc), str(tmp_path / "y"), store.get(kid))
    msgs.append(str(e2.value))
    assert msgs[0] == msgs[1]
