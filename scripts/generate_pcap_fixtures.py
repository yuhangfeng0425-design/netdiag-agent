"""Generate only synthetic classic PCAP test inputs (no captured traffic)."""

import argparse
from pathlib import Path
from struct import pack

DEFAULT_DIR = Path(__file__).resolve().parents[1] / "fixtures/synthetic/pcap_header"


def header(
    endian: str = "<",
    magic: int = 0xA1B2C3D4,
    major: int = 2,
    minor: int = 4,
    reserved1: int = 0,
    reserved2: int = 0,
    snaplen: int = 65535,
    link: int = 1,
) -> bytes:
    return pack(
        endian + "IHHIIII", magic, major, minor, reserved1, reserved2, snaplen, link
    )


def samples() -> dict[str, bytes]:
    base = header()
    # A complete, empty PCAPNG Section Header Block (little endian).
    section = pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    return {
        "h01_le_us": base,
        "h02_be_us": header(">"),
        "h03_le_ns": header("<", 0xA1B23C4D),
        "h04_be_ns": header(">", 0xA1B23C4D),
        "h05_empty": b"",
        **{f"h06_short_{n:02d}": base[:n] for n in range(1, 24)},
        "h07_bad_magic": header(magic=0xDEADBEEF),
        "h08_pcapng": section,
        "h09_major": header(major=3),
        "h09_minor": header(">", minor=3),
        "h10_zero_snaplen": header(snaplen=0),
        "h11_raw": header(link=101),
        "h12_sentinel": base + b"\xA5\x5A",
        "snap_min": header(snaplen=1),
        "snap_over_mib": header(">", snaplen=1048577),
        "snap_max": header(snaplen=0xFFFFFFFF),
        "legacy_reserved": header(reserved1=0xFFFFFFFF, reserved2=17),
        "fcs_four": header(">", link=0x24000001),
        "fcs_zero": header(link=0x04000001),
        "fcs_unknown": header(link=0x20000001),
        "fcs_max": header(link=0xF4000001),
        "link_r": header(link=0x08000001),
        "link_reserved_low": header(link=0x00010001),
        "link_reserved_high": header(">", link=0x02000001),
        "link_non_eth_fcs": header(link=0x24000101),
    }


def record_samples() -> dict[str, bytes]:
    """Payload byte i is i modulo 251, starting over for each record."""
    limit = 1 << 20
    maximum = 0xFFFFFFFF

    def record(
        size: int, original: int | None = None, *, seconds: int = 0,
        fraction: int = 0, order: str = "<", stored: int | None = None,
    ) -> bytes:
        prefix = pack(order + "IIII", seconds, fraction, size,
                      size if original is None else original)
        count = size if stored is None else stored
        return prefix + (bytes(range(251)) * (count // 251 + 1))[:count]

    base = header()
    nano = header(magic=0xA1B23C4D)
    first = record(3, 9, seconds=2)
    partial = record(4, stored=2)
    return {
        "empty_capture": base,
        "le_us": base + record(5, seconds=123, fraction=456789),
        "be_us": header(">") + record(5, seconds=123, fraction=456789, order=">"),
        "le_ns": nano + record(5, seconds=123, fraction=456789),
        "be_ns": header(">", 0xA1B23C4D) + record(
            5, seconds=123, fraction=456789, order=">"),
        "max_us": base + record(1, seconds=maximum, fraction=999999),
        "max_ns": nano + record(1, seconds=maximum, fraction=999999999),
        "bad_us": base + record(1, fraction=1000000),
        "bad_ns": nano + record(1, fraction=1000000000),
        "bad_fraction": nano + record(1, fraction=maximum),
        "multiple": base + first + record(0) + record(257, seconds=1, fraction=1),
        "zero_capture": base + record(0, 14),
        "snap_equal": header(snaplen=4) + record(4, maximum),
        "snap_exceeded": header(snaplen=4) + record(5),
        "original_too_small": base + record(4, 3),
        "at_limit": header(snaplen=limit) + record(limit),
        "over_limit": header(snaplen=maximum) + record(limit + 1, stored=0),
        "huge": header(snaplen=maximum) + record(maximum, stored=0),
        "missing_data": base + record(1, stored=0),
        "short_data": base + partial,
        "late_bad_data": base + first + partial,
        "late_bad_header": base + first + partial[:15],
        **{f"short_header_{n}": base + partial[:n] for n in range(1, 16)},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--records", action="store_true")
    args = parser.parse_args()
    directory = args.output_dir or (
        DEFAULT_DIR.with_name("pcap_record") if args.records else DEFAULT_DIR
    )
    directory.mkdir(parents=True, exist_ok=True)
    fixtures = record_samples() if args.records else samples()
    for name, data in fixtures.items():
        (directory / f"{name}.pcap").write_bytes(data)
    print(f"Generated {len(fixtures)} synthetic fixtures")


if __name__ == "__main__":
    main()
