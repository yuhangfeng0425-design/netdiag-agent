"""Independent NDGP vectors and field oracle. No network access."""
import os
from pathlib import Path
import random
import struct
import subprocess

import pytest

DRIVER = Path(__file__).resolve().parents[1] / os.getenv("WIRE_DRIVER", "build/test_probe_wire")
KNOWN = bytes.fromhex("4e 44 47 50 01 01 00 00 01 02 03 04 00 01 02 03 04 05 06 07 08 09 0a 0b")


def expected(wire: bytes) -> bytes:
    if len(wire) != 24:
        return b"\0"
    magic, version, kind, reserved, seq, nonce = struct.unpack("!4sBBHI12s", wire)
    if (magic, version, reserved) != (b"NDGP", 1, 0) or kind not in (1, 2) or not seq:
        return b"\0"
    return bytes([kind]) + f"{seq:08x}".encode() + nonce + wire * 2


def check(*frames: bytes) -> None:
    data = b"".join(struct.pack("!H", len(frame)) + frame for frame in frames)
    run = subprocess.run([DRIVER], input=data, capture_output=True, timeout=10)
    assert (run.returncode, run.stderr) == (0, b"")
    assert run.stdout == b"".join(map(expected, frames))


@pytest.mark.parametrize("kind", [1, 2])
@pytest.mark.parametrize("seq", [1, 100, 101, 0x01020304, 2**32 - 1])
def test_vectors(kind: int, seq: int) -> None:
    vector = struct.pack("!4sBBHI12s", b"NDGP", 1, kind, 0, seq, bytes(range(12)))
    if seq == 0x01020304:
        assert vector == KNOWN[:5] + bytes([kind]) + KNOWN[6:]
    check(vector, vector)


@pytest.mark.parametrize("n", [*range(26), 256, 1024])
def test_lengths(n: int) -> None:
    check(KNOWN[:n].ljust(n, b"x"))


@pytest.mark.parametrize("offset", range(8))
def test_header(offset: int) -> None:
    check(*(KNOWN[:offset] + bytes([v]) + KNOWN[offset+1:] for v in range(256)))


def test_zero_sequence() -> None:
    check(KNOWN[:8] + bytes(4) + KNOWN[12:])


def test_seeded_mutations() -> None:
    rng = random.Random(0x531)
    frames = []
    for i in range(2048):
        if i % 2:
            frames.append(rng.randbytes(rng.randrange(65)))
        else:
            data = bytearray(KNOWN[:12] + rng.randbytes(12))
            data[rng.randrange(24)] ^= rng.randrange(1, 256)
            frames.append(bytes(data))
    check(*frames)
