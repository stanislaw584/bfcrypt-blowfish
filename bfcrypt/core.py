"""Формат файла и потоковое шифрование Blowfish-CBC с HMAC-SHA256 (сначала шифруем, потом считаем MAC).

Структура контейнера (поля фиксированной длины):

    MAGIC "BFC1" (4) | key_id (4) | IV (8) | шифртекст (n * 8) | HMAC-SHA256 (32)

Подпись считается по заголовку и шифртексту. Файл проверяется до того, как
выдан хотя бы один байт открытого текста, поэтому неверный ключ или
поврежденный файл отсекаются сразу.
"""
import hmac
import hashlib
import os
import tempfile
from contextlib import contextmanager

from Crypto.Cipher import Blowfish
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

MAGIC = b"BFC1"
KEY_ID_LEN = 4
IV_LEN = 8
BLOCK = Blowfish.block_size  # 8 байт
TAG_LEN = 32
HEADER_LEN = len(MAGIC) + KEY_ID_LEN + IV_LEN
MIN_KEY, MAX_KEY = 4, 56  # 32..448 бит
CHUNK = 1 << 20  # 1 МиБ, кратно 8
# Блок 64 бита: 2^32 блоков (32 ГиБ) это уже граница парадокса дней рождения, а не запас прочности.
# Лимит лишь не дает одному файлу выйти за нее; объем на одном ключе ограничивается сменой ключа.
MAX_PLAINTEXT_BYTES = 2**32 * BLOCK - BLOCK


class BfError(Exception):
    """Базовый класс всех ошибок, которые видит пользователь."""


class FormatError(BfError):
    """Файл не является контейнером (неверная сигнатура, обрезан)."""


class AuthError(BfError):
    """Проверка HMAC не прошла: неверный ключ или файл поврежден/изменен."""


class KeyNotFound(BfError):
    """Идентификатора ключа из заголовка нет в хранилище."""


def check_key(key):
    if not isinstance(key, (bytes, bytearray)) or not MIN_KEY <= len(key) <= MAX_KEY:
        raise BfError(f"key must be {MIN_KEY}..{MAX_KEY} bytes ({MIN_KEY*8}..{MAX_KEY*8} bits)")


def derive_keys(master):
    """Возвращает (ключ шифрования, ключ MAC). Ключ Blowfish совпадает с основным ключом
    (так результат можно сверить через `openssl enc -bf-cbc`), ключ MAC получается из него отдельно."""
    check_key(master)
    mac_key = hmac.new(bytes(master), b"bfcrypt-mac-v1", hashlib.sha256).digest()
    return bytes(master), mac_key


@contextmanager
def atomic_output(dst, force=False):
    """Пишет во временный файл (права 0600) рядом с dst, потом переименовывает. При ошибке недописанного файла не остается."""
    if os.path.exists(dst) and not force:
        raise BfError(f"{dst} already exists (use --force to overwrite)")
    directory = os.path.dirname(os.path.abspath(dst))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".bfc-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            yield f
        os.replace(tmp, dst)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def read_chunks(f, size=CHUNK):
    while True:
        data = f.read(size)
        if not data:
            return
        yield data


def encrypt_chunks(plain_chunks, master, key_id, iv=None):
    """Отдает байты контейнера по кускам открытого текста."""
    if len(key_id) != KEY_ID_LEN:
        raise BfError("key id must be 4 bytes")
    enc_key, mac_key = derive_keys(master)
    iv = iv if iv is not None else get_random_bytes(IV_LEN)  # новый IV для каждого файла
    header = MAGIC + key_id + iv
    cipher = Blowfish.new(enc_key, Blowfish.MODE_CBC, iv)
    mac = hmac.new(mac_key, header, hashlib.sha256)
    yield header
    buf = b""
    total = 0
    for chunk in plain_chunks:
        total += len(chunk)
        if total > MAX_PLAINTEXT_BYTES:
            raise BfError("input too large for a single key/IV with a 64-bit block cipher")
        buf += chunk
        full = len(buf) - len(buf) % BLOCK
        if full:
            ct = cipher.encrypt(buf[:full])
            buf = buf[full:]
            mac.update(ct)
            yield ct
    ct = cipher.encrypt(pad(buf, BLOCK))  # PKCS#7: всегда добавляет 1..8 байт
    mac.update(ct)
    yield ct
    yield mac.digest()


def parse_header(head, size):
    """Возвращает (key_id, iv) по заголовку и размеру файла, проверяя сигнатуру и размер."""
    if size < HEADER_LEN + BLOCK + TAG_LEN:
        raise FormatError("file is too short to be a bfcrypt container")
    if head[: len(MAGIC)] != MAGIC:
        raise FormatError("not a bfcrypt file (bad magic)")
    if (size - HEADER_LEN - TAG_LEN) % BLOCK:
        raise FormatError("ciphertext length is not a multiple of the block size")
    off = len(MAGIC)
    return head[off : off + KEY_ID_LEN], head[off + KEY_ID_LEN :]


def read_header(path):
    """Возвращает (key_id, iv) из контейнера."""
    with open(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        return parse_header(f.read(HEADER_LEN), size)


def _file_state(f):
    st = os.fstat(f.fileno())
    return st.st_size, st.st_mtime_ns


def decrypt_chunks(path, master):
    """Сначала проверяет весь файл, потом отдает открытый текст кусками. AuthError вылетает до первого куска."""
    enc_key, mac_key = derive_keys(master)
    # файл открывается один раз: проверка подписи и расшифровка идут по одному и тому же дескриптору
    with open(path, "rb") as f:
        state = _file_state(f)
        head = f.read(HEADER_LEN)
        _, iv = parse_header(head, state[0])  # IV берется из того заголовка, который проверяется подписью
        ct_len = state[0] - HEADER_LEN - TAG_LEN

        mac = hmac.new(mac_key, head, hashlib.sha256)
        left = ct_len
        while left:
            data = f.read(min(CHUNK, left))
            if not data:
                raise FormatError("unexpected end of file")
            mac.update(data)
            left -= len(data)
        tag = f.read(TAG_LEN)
        if _file_state(f) != state or not hmac.compare_digest(mac.digest(), tag):
            raise AuthError("authentication failed: wrong key or file is damaged/modified")

        cipher = Blowfish.new(enc_key, Blowfish.MODE_CBC, iv)
        f.seek(HEADER_LEN)
        left = ct_len
        held = b""
        while left:
            data = f.read(min(CHUNK, left))
            if not data:
                raise FormatError("unexpected end of file")
            left -= len(data)
            plain = cipher.decrypt(data)
            if left:
                if held:
                    yield held
                held = plain
            else:
                # последний кусок: убираем набивку только в последнем блоке
                if _file_state(f) != state:  # файл менялся во время расшифровки
                    raise AuthError("authentication failed: wrong key or file is damaged/modified")
                tail = held + plain
                try:
                    yield unpad(tail, BLOCK)
                except ValueError as e:  # после верного MAC сюда не попасть; оставлено на всякий случай
                    raise AuthError("invalid padding") from e
                return


def encrypt_file(src, dst, master, key_id, force=False):
    with open(src, "rb") as fin, atomic_output(dst, force) as fout:
        for part in encrypt_chunks(read_chunks(fin), master, key_id):
            fout.write(part)


def decrypt_file(src, dst, master, force=False):
    chunks = decrypt_chunks(src, master)
    first = next(chunks, b"")  # проверка выполняется до создания выходного файла
    with atomic_output(dst, force) as fout:
        fout.write(first)
        for part in chunks:
            fout.write(part)


def rotate_file(path, old_master, new_master, new_key_id):
    """Перешифровывает `path` на месте под новым ключом. Старый файл остается, пока новый не записан целиком."""
    chunks = decrypt_chunks(path, old_master)
    first = next(chunks, b"")

    def plain():
        yield first
        yield from chunks

    with atomic_output(path, force=True) as fout:
        for part in encrypt_chunks(plain(), new_master, new_key_id):
            fout.write(part)
