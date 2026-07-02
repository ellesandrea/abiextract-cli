"""Keccak-256 as used by Ethereum, implemented without third party modules."""

RATE = 136
MASK = (1 << 64) - 1

ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

ROTATIONS = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def _rotl(value, shift):
    """Rotate a 64 bit lane left by *shift* bits."""
    shift %= 64
    if shift == 0:
        return value
    return ((value << shift) | (value >> (64 - shift))) & MASK


def _permute(state):
    """Apply the 24 round Keccak-f permutation to the 25 lane state."""
    for round_index in range(24):
        columns = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        for x in range(5):
            delta = columns[(x - 1) % 5] ^ _rotl(columns[(x + 1) % 5], 1)
            for y in range(5):
                state[x + 5 * y] ^= delta
        moved = [0] * 25
        for x in range(5):
            for y in range(5):
                target = y + 5 * ((2 * x + 3 * y) % 5)
                moved[target] = _rotl(state[x + 5 * y], ROTATIONS[x][y])
        for x in range(5):
            for y in range(5):
                current = moved[x + 5 * y]
                ahead_one = moved[(x + 1) % 5 + 5 * y]
                ahead_two = moved[(x + 2) % 5 + 5 * y]
                state[x + 5 * y] = current ^ ((~ahead_one & MASK) & ahead_two)
        state[0] ^= ROUND_CONSTANTS[round_index]


def keccak256(data):
    """Return the 32 byte Keccak-256 digest of a bytes-like object."""
    state = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % RATE:
        padded.append(0x00)
    padded[-1] |= 0x80
    for offset in range(0, len(padded), RATE):
        block = padded[offset:offset + RATE]
        for lane in range(RATE // 8):
            start = lane * 8
            state[lane] ^= int.from_bytes(block[start:start + 8], "little")
        _permute(state)
    return b"".join(state[lane].to_bytes(8, "little") for lane in range(4))
