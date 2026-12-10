"""Учебная реализация Blowfish на чистом Python (медленная, нужна только для понимания и сверки).

Начальный P-массив (18 слов) и четыре S-блока (4 x 256 слов) это первые
1042 32-битных слова дробной части числа пи. Здесь они вычисляются
по формуле Мэчина, а не вставлены таблицей, чтобы ничего не было спрятано.
"""
MASK = 0xFFFFFFFF
ROUNDS = 16


def _arctan_inv(x, one):
    """arctan(1/x) * one, целочисленная арифметика."""
    power = one // x
    total = power
    x2 = x * x
    n = 1
    sign = -1
    while power:
        power //= x2
        n += 2
        total += sign * (power // n)
        sign = -sign
    return total


def _pi_words(count):
    hex_digits = count * 8 + 16  # запасные разряды
    one = 1 << (4 * hex_digits)
    pi = 4 * (4 * _arctan_inv(5, one) - _arctan_inv(239, one))  # Machin
    frac = pi - 3 * one
    words = []
    for i in range(count):
        shift = 4 * (hex_digits - 8 * (i + 1))
        words.append((frac >> shift) & MASK)
    return words


_INIT = None


def _init_tables():
    global _INIT
    if _INIT is None:
        w = _pi_words(18 + 4 * 256)
        _INIT = (w[:18], [w[18 + 256 * i : 18 + 256 * (i + 1)] for i in range(4)])
    return _INIT


class Blowfish:
    block_size = 8

    def __init__(self, key):
        if not 4 <= len(key) <= 56:
            raise ValueError("key must be 4..56 bytes")
        p0, s0 = _init_tables()
        self.P = list(p0)
        self.S = [list(box) for box in s0]
        # накладываем ключ (по кругу) на P-массив через XOR
        k = 0
        for i in range(18):
            word = 0
            for _ in range(4):
                word = (word << 8) | key[k % len(key)]
                k += 1
            self.P[i] ^= word
        # заменяем P и S, шифруя нулевой блок раз за разом
        l = r = 0
        for i in range(0, 18, 2):
            l, r = self._encrypt_words(l, r)
            self.P[i], self.P[i + 1] = l, r
        for box in self.S:
            for i in range(0, 256, 2):
                l, r = self._encrypt_words(l, r)
                box[i], box[i + 1] = l, r

    def _f(self, x):
        s = self.S
        return ((((s[0][x >> 24] + s[1][(x >> 16) & 0xFF]) & MASK) ^ s[2][(x >> 8) & 0xFF]) + s[3][x & 0xFF]) & MASK

    def _encrypt_words(self, l, r):
        p = self.P
        for i in range(ROUNDS):
            l ^= p[i]
            r ^= self._f(l)
            l, r = r, l
        l, r = r, l  # отменяем последний обмен
        r ^= p[16]
        l ^= p[17]
        return l, r

    def _decrypt_words(self, l, r):
        p = self.P
        for i in range(17, 1, -1):
            l ^= p[i]
            r ^= self._f(l)
            l, r = r, l
        l, r = r, l
        r ^= p[1]
        l ^= p[0]
        return l, r

    def encrypt_block(self, block):
        l, r = int.from_bytes(block[:4], "big"), int.from_bytes(block[4:], "big")
        l, r = self._encrypt_words(l, r)
        return l.to_bytes(4, "big") + r.to_bytes(4, "big")

    def decrypt_block(self, block):
        l, r = int.from_bytes(block[:4], "big"), int.from_bytes(block[4:], "big")
        l, r = self._decrypt_words(l, r)
        return l.to_bytes(4, "big") + r.to_bytes(4, "big")

    def encrypt_cbc(self, data, iv):
        """данные уже должны быть кратны 8 байтам."""
        out, prev = [], iv
        for i in range(0, len(data), 8):
            block = bytes(a ^ b for a, b in zip(data[i : i + 8], prev))
            prev = self.encrypt_block(block)
            out.append(prev)
        return b"".join(out)

    def decrypt_cbc(self, data, iv):
        out, prev = [], iv
        for i in range(0, len(data), 8):
            block = data[i : i + 8]
            out.append(bytes(a ^ b for a, b in zip(self.decrypt_block(block), prev)))
            prev = block
        return b"".join(out)
