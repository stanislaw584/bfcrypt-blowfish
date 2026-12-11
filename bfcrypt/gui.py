"""Простое окно для bfcrypt: ключи, шифрование и расшифровка файла, самопроверка.

Запуск: python -m bfcrypt.gui
"""
import hashlib
import os
import shutil
import tempfile
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import core
from .keystore import open_store

EXT = ".bfc"


# ---- операции (без окон, чтобы их можно было проверять без экрана) ----

def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def free_name(path):
    """Если файл с таким именем уже есть, добавляет номер: имя (2).ext. Чужие файлы не затираем."""
    base, ext = os.path.splitext(path)
    new, n = path, 1
    while os.path.lexists(new):
        n += 1
        new = f"{base} ({n}){ext}"
    return new


def encrypt_path(store, path):
    key_id = store.active_id()
    dst = free_name(path + EXT)
    core.encrypt_file(path, dst, store.get(key_id), bytes.fromhex(key_id))
    return dst, key_id


def decrypt_path(store, path):
    key_id, _ = core.read_header(path)  # в заголовке файла записано, какой ключ нужен
    name = path[: -len(EXT)] if path.endswith(EXT) else path
    base, ext = os.path.splitext(name)
    dst = free_name(base + "_расшифрован" + ext)
    core.decrypt_file(path, dst, store.get(key_id.hex()))
    return dst, key_id.hex()


def export_key(store, key_id, path):
    # файл ключа доступен только владельцу (как и сами ключи в хранилище)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)  # не идем по ссылке
    fd = os.open(path, flags, 0o600)
    if hasattr(os, "fchmod"):  # на Windows прав в стиле POSIX нет
        os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(f"{key_id}:{store.get(key_id).hex()}")


def import_key(store, path):
    try:
        with open(path, encoding="utf-8") as f:
            key_id, key_hex = f.read(1000).strip().split(":")  # файл ключа маленький, лишнее не читаем
        key = bytes.fromhex(key_hex)
        id_bytes = bytes.fromhex(key_id)
        ok_id = len(id_bytes) == core.KEY_ID_LEN
        key_id = id_bytes.hex()  # приводим к одному виду: без пробелов и в нижнем регистре
    except ValueError:
        raise core.BfError("это не файл ключа bfcrypt") from None
    if not ok_id:
        raise core.BfError("это не файл ключа bfcrypt")
    core.check_key(key)
    if key_id in store.ids():  # чужой файл ключа не должен подменить уже сохраненный ключ
        raise core.BfError(f"ключ {key_id} уже есть в хранилище")
    store.add(key_id, key)
    return key_id


def self_test(store):
    """Шифрует и расшифровывает небольшой текст и сравнивает хеши (во временной папке)."""
    folder = tempfile.mkdtemp()
    try:
        src = os.path.join(folder, "test.txt")
        with open(src, "w", encoding="utf-8") as f:
            f.write("Проверка Blowfish: этот текст должен вернуться без изменений.\n" * 100)
        enc, _ = encrypt_path(store, src)
        dec, _ = decrypt_path(store, enc)
        return sha256_of(src) == sha256_of(dec)
    finally:
        shutil.rmtree(folder, ignore_errors=True)


# ---- window ----

class App:
    def __init__(self, root):
        self.root = root
        self.store = open_store()
        self.path = None
        root.title("bfcrypt: шифрование Blowfish")
        root.geometry("720x520")

        keys = ttk.LabelFrame(root, text="1. Ключ", padding=8)
        keys.pack(fill="x", padx=10, pady=(10, 4))
        self.key_label = ttk.Label(keys, text="")
        self.key_label.pack(anchor="w")
        row = ttk.Frame(keys)
        row.pack(anchor="w", pady=(6, 0))
        self.bits = ttk.Combobox(row, values=[128, 256, 448], width=5, state="readonly")
        self.bits.set(256)
        self.bits.pack(side="left")
        ttk.Button(row, text="Создать ключ", command=self.new_key).pack(side="left", padx=4)
        ttk.Button(row, text="Сохранить ключ в файл", command=self.save_key).pack(side="left", padx=4)
        ttk.Button(row, text="Загрузить ключ из файла", command=self.load_key).pack(side="left", padx=4)

        files = ttk.LabelFrame(root, text="2. Файл", padding=8)
        files.pack(fill="x", padx=10, pady=4)
        self.file_label = ttk.Label(files, text="файл не выбран")
        self.file_label.pack(anchor="w")
        row = ttk.Frame(files)
        row.pack(anchor="w", pady=(6, 0))
        ttk.Button(row, text="Выбрать файл", command=self.pick_file).pack(side="left")
        ttk.Button(row, text="Зашифровать", command=self.encrypt).pack(side="left", padx=4)
        ttk.Button(row, text="Расшифровать", command=self.decrypt).pack(side="left", padx=4)

        ttk.Button(root, text="Самопроверка (зашифровать и расшифровать тестовый текст)",
                   command=self.test).pack(padx=10, pady=4, anchor="w")

        self.log = tk.Text(root, height=14, state="disabled", wrap="word")
        self.log.pack(fill="both", expand=True, padx=10, pady=(4, 10))
        self.show_key()

    def say(self, text):
        self.log.config(state="normal")
        self.log.insert("end", text + "\n")
        self.log.see("end")
        self.log.config(state="disabled")

    def show_key(self):
        try:
            kid = self.store.active_id()
            self.key_label.config(text=f"Активный ключ: {kid} ({self.store.bits(kid)} бит)")
        except core.BfError:
            self.key_label.config(text="Ключа пока нет: создайте или загрузите его")

    def run(self, action):
        """Выполняет действие, а ошибку показывает в окне."""
        try:
            action()
        except Exception as e:  # любая ошибка (в том числе хранилища ключей) должна дойти до окна, а не пропасть
            self.say(f"Ошибка: {e}")
            messagebox.showerror("Ошибка", str(e))

    def new_key(self):
        def go():
            kid = self.store.generate(int(self.bits.get()) // 8)
            self.say(f"Создан ключ {kid}, он стал активным")
            self.show_key()
        self.run(go)

    def save_key(self):
        def go():
            kid = self.store.active_id()
            path = filedialog.asksaveasfilename(initialfile=f"{kid}.bfkey")
            if path:
                export_key(self.store, kid, path)
                self.say(f"Ключ {kid} сохранен в {path}. Храните файл отдельно от зашифрованных данных")
        self.run(go)

    def load_key(self):
        def go():
            path = filedialog.askopenfilename()
            if path:
                self.say(f"Ключ {import_key(self.store, path)} загружен и стал активным")
                self.show_key()
        self.run(go)

    def pick_file(self):
        path = filedialog.askopenfilename()
        if path:
            self.path = path
            self.file_label.config(text=path)

    def need_file(self):
        if not self.path:
            raise core.BfError("сначала выберите файл")

    def encrypt(self):
        def go():
            self.need_file()
            before = sha256_of(self.path)
            dst, kid = encrypt_path(self.store, self.path)
            self.say(f"Зашифровано: {dst}\n  ключ {kid}\n  SHA-256 исходного файла: {before}")
        self.run(go)

    def decrypt(self):
        def go():
            self.need_file()
            dst, kid = decrypt_path(self.store, self.path)
            self.say(f"Расшифровано: {dst}\n  ключ {kid}\n  SHA-256 результата:      {sha256_of(dst)}\n"
                     "  Если хеш совпал с хешем исходного файла, файл вернулся без изменений")
        self.run(go)

    def test(self):
        def go():
            ok = self_test(self.store)
            self.say("Самопроверка пройдена: текст вернулся без изменений" if ok else "Самопроверка НЕ пройдена")
        self.run(go)


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
