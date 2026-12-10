"""Командная строка: keygen | keys | encrypt | decrypt | rotate | help."""
import argparse
import datetime
import os
import sys

from . import core
from .keystore import open_store, default_home, DEFAULT_KEY_BYTES

EXIT_OK, EXIT_ERROR, EXIT_AUTH, EXIT_FORMAT, EXIT_NOKEY = 0, 1, 2, 3, 4
EXT = ".bfc"
WEAK_KEY_BITS = 128

EXAMPLES = """examples:
  python -m bfcrypt keygen --bits 256
  python -m bfcrypt keys
  python -m bfcrypt encrypt --input backup.sql --output backup.sql.bfc
  python -m bfcrypt decrypt --input backup.sql.bfc --output backup.sql
  python -m bfcrypt decrypt --input backup.sql.bfc --key-id 1a2b3c4d
  python -m bfcrypt rotate --input backup.sql.bfc

warning: keys are stored in the key directory (~/.bfcrypt) or the system key store.
Do not copy keys next to encrypted files, do not send them to the cloud, make a separate
backup of the keys: without the key a file cannot be decrypted."""


def build_parser():
    p = argparse.ArgumentParser(
        prog="python -m bfcrypt",
        description="Blowfish-CBC file encryption with HMAC-SHA256",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--store", choices=["file", "keyring"], help="key storage (default: keyring on Windows, file otherwise)")
    p.add_argument("--home", help="key directory for the file store (default: $BFCRYPT_HOME or ~/.bfcrypt)")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="generate a new key and make it active")
    k.add_argument("--bits", type=int, default=DEFAULT_KEY_BYTES * 8, help="32..448, multiple of 8 (default 256)")

    sub.add_parser("keys", help="list key ids (never prints key material)")
    sub.add_parser("help", help="show help with examples")

    for name, help_ in (("encrypt", "encrypt a file"), ("decrypt", "decrypt a file")):
        s = sub.add_parser(name, help=help_)
        s.add_argument("--input", required=True)
        s.add_argument("--output")
        s.add_argument("--force", action="store_true", help="overwrite existing output")
        if name == "encrypt":
            s.add_argument("--key-id", help="use this key instead of the active one")
        else:
            s.add_argument("--key-id", help="expected key id; must match the id in the file header (default: taken from the header)")

    r = sub.add_parser("rotate", help="re-encrypt a file under the active (or given) key")
    r.add_argument("--input", required=True)
    r.add_argument("--key-id", help="target key id (default: active key)")
    r.add_argument("--force", action="store_true", help="accepted for consistency; rotate always replaces the file")
    for sp in (p, *sub.choices.values()):
        sp.allow_abbrev = False  # без сокращений параметров: --key не должен превращаться в --key-id
    return p


def run(args, out=None):
    out = out or sys.stdout
    store = open_store(args.store, args.home)

    if args.cmd == "keygen":
        if args.bits % 8:
            raise core.BfError("--bits must be a multiple of 8")
        kid = store.generate(args.bits // 8)
        if args.bits < WEAK_KEY_BITS:
            print(f"warning: a key shorter than {WEAK_KEY_BITS} bits is not recommended", file=sys.stderr)
        print(f"created key {kid} ({args.bits} bit), now active", file=out)
    elif args.cmd == "keys":
        try:
            active = store.active_id()
        except core.BfError:
            active = None
        for kid in store.ids():
            print(f"{kid}  {store.bits(kid)} bit{'  (active)' if kid == active else ''}", file=out)
    elif args.cmd == "encrypt":
        kid = args.key_id or store.active_id()
        dst = args.output or args.input + EXT
        core.encrypt_file(args.input, dst, store.get(kid), bytes.fromhex(kid), args.force)
        print(f"{args.input} -> {dst} (key {kid})", file=out)
    elif args.cmd == "decrypt":
        key_id, _ = core.read_header(args.input)
        if args.key_id and args.key_id.lower() != key_id.hex():
            raise core.KeyNotFound(f"key {args.key_id} is not the key of this file (header key {key_id.hex()})")
        master = store.get(key_id.hex())
        dst = args.output or (args.input[: -len(EXT)] if args.input.endswith(EXT) else args.input + ".dec")
        core.decrypt_file(args.input, dst, master, args.force)
        print(f"{args.input} -> {dst}", file=out)
    elif args.cmd == "rotate":
        old_id, _ = core.read_header(args.input)
        new_id = args.key_id or store.active_id()
        core.rotate_file(args.input, store.get(old_id.hex()), store.get(new_id), bytes.fromhex(new_id))
        print(f"{args.input}: key {old_id.hex()} -> {new_id}", file=out)
    return EXIT_OK


def write_log(args, code):
    """Одна строка на операцию: время, операция, имя файла, код возврата. Без ключей и содержимого файлов."""
    try:
        home = default_home(args.home)
        os.makedirs(home, mode=0o700, exist_ok=True)
        line = "{} {} {} {}\n".format(
            datetime.datetime.now().isoformat(timespec="seconds"),
            args.cmd,
            getattr(args, "input", None) or "-",
            code,
        )
        fd = os.open(os.path.join(home, "bfcrypt.log"), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8", errors="replace") as f:
            f.write(line)
    except OSError:
        pass  # журнал не должен ломать операцию


def main(argv=None):
    # имя файла с символами, которых нет в кодировке консоли, не должно ронять программу после операции
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:  # argparse при неверных параметрах выходит с кодом 2, а по ТЗ нужен 1
        return EXIT_OK if e.code == 0 else EXIT_ERROR
    if args.cmd == "help":
        parser.print_help()
        return EXIT_OK
    try:
        code = run(args)
    except core.AuthError as e:
        print(f"error: {e}", file=sys.stderr)
        code = EXIT_AUTH
    except core.FormatError as e:
        print(f"error: {e}", file=sys.stderr)
        code = EXIT_FORMAT
    except core.KeyNotFound as e:
        print(f"error: {e}", file=sys.stderr)
        code = EXIT_NOKEY
    except (core.BfError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        code = EXIT_ERROR
    write_log(args, code)
    return code


if __name__ == "__main__":
    sys.exit(main())
