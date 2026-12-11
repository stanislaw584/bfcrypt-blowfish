"""Управление ключами: генерация через CSPRNG, защищенное хранение, смена ключа.

Два хранилища с одинаковым интерфейсом:
  * FileKeyStore    - каталог 0700, один файл на ключ с правами 0600 (по умолчанию, работает везде)
  * KeyringKeyStore - хранилище ОС через `keyring` (связка ключей macOS, Диспетчер учетных данных Windows)

Ключи нигде не печатаются и не пишутся в журнал. Идентификатор ключа это 4 случайных байта (8 hex-символов), с самим ключом он не связан.
"""
import os
import secrets
import stat
import sys

from .core import BfError, KeyNotFound, KEY_ID_LEN, MIN_KEY, MAX_KEY

DEFAULT_KEY_BYTES = 32  # 256 бит


def _new_key(nbytes):
    if not MIN_KEY <= nbytes <= MAX_KEY:
        raise BfError(f"key length must be {MIN_KEY*8}..{MAX_KEY*8} bits")
    return secrets.token_bytes(nbytes)  # CSPRNG операционной системы


def _from_hex(text, where):
    try:
        return bytes.fromhex(text.strip())
    except ValueError:
        raise BfError(f"key {where} is damaged (not a hex string)") from None


def _new_id(existing):
    while True:
        kid = secrets.token_hex(KEY_ID_LEN)
        if kid not in existing:
            return kid


class FileKeyStore:
    def __init__(self, root):
        self.root = os.path.abspath(root)
        os.makedirs(self.root, mode=0o700, exist_ok=True)
        os.chmod(self.root, 0o700)

    def _path(self, key_id):
        return os.path.join(self.root, f"{key_id}.key")

    def ids(self):
        return sorted(n[:-4] for n in os.listdir(self.root) if n.endswith(".key"))

    def active_id(self):
        p = os.path.join(self.root, "ACTIVE")
        if not os.path.exists(p):
            raise BfError("no active key: run `keygen` first")
        with open(p) as f:
            return f.read().strip()

    def _set_active(self, key_id):
        p = os.path.join(self.root, "ACTIVE")
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(key_id)

    def generate(self, nbytes=DEFAULT_KEY_BYTES, activate=True):
        key = _new_key(nbytes)  # длина проверяется здесь, до создания файла
        key_id = _new_id(self.ids())
        fd = os.open(self._path(key_id), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(key.hex())
        if activate:
            self._set_active(key_id)
        return key_id

    def add(self, key_id, key):
        """Сохраняет ключ, созданный на другом компьютере, и делает его активным."""
        fd = os.open(self._path(key_id), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(key.hex())
        self._set_active(key_id)

    def get(self, key_id):
        p = self._path(key_id)
        if not os.path.exists(p):
            raise KeyNotFound(f"key {key_id} not found in store")
        # на Windows нет POSIX-прав на файлы (ключи там хранятся в Диспетчере учетных данных)
        if sys.platform != "win32" and os.stat(p).st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise BfError(f"refusing to use {p}: permissions too open (need 0600)")
        with open(p) as f:
            return _from_hex(f.read(), p)

    def bits(self, key_id):
        return len(self.get(key_id)) * 8


class KeyringKeyStore:
    SERVICE = "bfcrypt"

    def __init__(self):
        import keyring  # необязательная зависимость

        self.kr = keyring

    def _index(self):
        raw = self.kr.get_password(self.SERVICE, "__index__") or ""
        return [x for x in raw.split(",") if x]

    def ids(self):
        return sorted(self._index())

    def active_id(self):
        kid = self.kr.get_password(self.SERVICE, "__active__")
        if not kid:
            raise BfError("no active key: run `keygen` first")
        return kid

    def generate(self, nbytes=DEFAULT_KEY_BYTES, activate=True):
        key = _new_key(nbytes)  # длина проверяется до сохранения
        index = self._index()
        key_id = _new_id(index)
        self.kr.set_password(self.SERVICE, key_id, key.hex())
        self.kr.set_password(self.SERVICE, "__index__", ",".join(index + [key_id]))
        if activate:
            self.kr.set_password(self.SERVICE, "__active__", key_id)
        return key_id

    def add(self, key_id, key):
        """Сохраняет ключ, созданный на другом компьютере, и делает его активным."""
        index = self._index()
        if key_id in index:
            raise BfError(f"key {key_id} already exists")
        self.kr.set_password(self.SERVICE, key_id, key.hex())
        self.kr.set_password(self.SERVICE, "__index__", ",".join(index + [key_id]))
        self.kr.set_password(self.SERVICE, "__active__", key_id)

    def get(self, key_id):
        raw = self.kr.get_password(self.SERVICE, key_id)
        if raw is None:
            raise KeyNotFound(f"key {key_id} not found in keyring")
        return _from_hex(raw, f"key {key_id}")

    def bits(self, key_id):
        return len(self.get(key_id)) * 8


def default_home(root=None):
    return root or os.environ.get("BFCRYPT_HOME") or os.path.expanduser("~/.bfcrypt")


def open_store(kind=None, root=None):
    # Windows: системное хранилище через keyring (п. 3.4 ТЗ); macOS и Linux: файлы с POSIX-правами
    kind = kind or ("keyring" if sys.platform == "win32" else "file")
    if kind == "keyring":
        return KeyringKeyStore()
    return FileKeyStore(default_home(root))
