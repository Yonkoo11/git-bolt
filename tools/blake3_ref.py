"""BLAKE3 in plain Python, written from its specification. It shares no code with the library that git-bolt uses.

    python3 tools/blake3_ref.py FILE...    # prints the hash of each file, as b3sum does

As a module, it has `hash(data)` and `derive_key(context, data)`, with 32 bytes of output.
"""

import sys

IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
CHUNK_START, CHUNK_END, PARENT, ROOT, DERIVE_KEY_CONTEXT, DERIVE_KEY_MATERIAL = 1, 2, 4, 8, 32, 64
CHUNK_LEN = 1024
PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)


def _compress_source():
    """The compression function without a loop, which would cost Python several times as much."""
    lines = [
        "def compress(cv, m, counter, block_len, flags):",
        "    v0, v1, v2, v3, v4, v5, v6, v7 = cv",
        "    v8, v9, v10, v11 = 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A",
        "    v12, v13, v14, v15 = counter & M, counter >> 32, block_len, flags",
    ]
    order = list(range(16))
    quarter_rounds = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15), (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))
    for _ in range(7):
        for i, (a, b, c, d) in enumerate(quarter_rounds):
            x, y = order[2 * i], order[2 * i + 1]
            lines += [
                f"    v{a} = (v{a} + v{b} + m[{x}]) & M",
                f"    t = v{d} ^ v{a}; v{d} = (t >> 16 | t << 16) & M",
                f"    v{c} = (v{c} + v{d}) & M",
                f"    t = v{b} ^ v{c}; v{b} = (t >> 12 | t << 20) & M",
                f"    v{a} = (v{a} + v{b} + m[{y}]) & M",
                f"    t = v{d} ^ v{a}; v{d} = (t >> 8 | t << 24) & M",
                f"    v{c} = (v{c} + v{d}) & M",
                f"    t = v{b} ^ v{c}; v{b} = (t >> 7 | t << 25) & M",
            ]
        order = [order[p] for p in PERMUTATION]
    lines.append("    return (v0 ^ v8, v1 ^ v9, v2 ^ v10, v3 ^ v11, v4 ^ v12, v5 ^ v13, v6 ^ v14, v7 ^ v15)")
    return "\n".join(lines)


_namespace = {"M": 0xFFFFFFFF}
exec(_compress_source(), _namespace)
compress = _namespace["compress"]


def _words(block):
    padded = block + bytes(64 - len(block))
    return [int.from_bytes(padded[i : i + 4], "little") for i in range(0, 64, 4)]


def _chunk(key, chunk, index, flags, root):
    cv = key
    blocks = [chunk[i : i + 64] for i in range(0, len(chunk), 64)] or [b""]
    for i, block in enumerate(blocks):
        here = flags | (CHUNK_START if i == 0 else 0) | (CHUNK_END | root if i == len(blocks) - 1 else 0)
        cv = compress(cv, _words(block), index, len(block), here)
    return cv


def _subtree(key, data, first_chunk, flags, root):
    """The eight words for `data`, whose first chunk has the number `first_chunk`. `root` is ROOT or 0."""
    if len(data) <= CHUNK_LEN:
        return _chunk(key, data, first_chunk, flags, root)
    # On the left is the largest power of two of chunks that leaves something for the right.
    left_chunks = 1
    while left_chunks * 2 * CHUNK_LEN < len(data):
        left_chunks *= 2
    left = _subtree(key, data[: left_chunks * CHUNK_LEN], first_chunk, flags, 0)
    right = _subtree(key, data[left_chunks * CHUNK_LEN :], first_chunk + left_chunks, flags, 0)
    return compress(key, left + right, 0, 64, flags | PARENT | root)


def _hash(key, data, flags):
    return b"".join(word.to_bytes(4, "little") for word in _subtree(key, bytes(data), 0, flags, ROOT))


def hash(data):
    return _hash(IV, data, 0)


def derive_key(context, data):
    return _hash(_subtree(IV, context.encode(), 0, DERIVE_KEY_CONTEXT, ROOT), data, DERIVE_KEY_MATERIAL)


if __name__ == "__main__":
    for name in sys.argv[1:]:
        with open(name, "rb") as file:
            print(f"{hash(file.read()).hex()}  {name}")
