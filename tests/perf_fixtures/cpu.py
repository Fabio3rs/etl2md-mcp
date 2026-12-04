import struct


def fixture(endian, target=100, attr_flags=(), config_extensions=(0, 0, 0), nested_hotspot=False):
    def pack(fmt, *values):
        return struct.pack(endian + fmt, *values)

    def record(kind, payload=b"", misc=0):
        return pack("IHH", kind, misc, 8 + len(payload)) + payload

    extended = any(config_extensions[1:])
    attr_size = 136 if extended else 64

    def attr(config, layout, ids_offset):
        flags = bytearray(8)
        if config == 0:
            for bit in attr_flags:
                flags[bit // 8] |= 1 << (bit % 8 if endian == "<" else 7 - bit % 8)
        config1, config2, config3 = config_extensions if config == 0 else (0, 0, 0)
        extension = pack("Q56xQ", config2, config3) if extended else b""
        return (pack("IIQQQQ", 1, attr_size, config, target if config == 0 else 100, layout, 0)
                + flags + pack("QQ", 0, config1) + extension + pack("2Q", ids_offset, 8))

    def sample(identifier, tick, address, period):
        if identifier == 7:  # Identifier first, CPU and callchain present.
            frames = (2**64 - 512, address)
            if nested_hotspot and address == 0x1020:
                frames += (0x1040,)
            return record(9, pack(f"QQIIQIIQQ{len(frames)}Q", 7, address, 12, 12, tick,
                                  1, 0, period, len(frames), *frames))
        # A different attribute carries its ID after IP, TID and timestamp.
        return record(9, pack("QIIQQ", address, 12, 12, tick, identifier))

    ids = pack("QQ", 7, 8)
    attrs_at = 104 + len(ids)
    common = 1 | 2 | 4
    attrs = attr(0, common | 32 | 128 | 256 | 65536, 104) + attr(1, common | 64, 112)
    data_at = attrs_at + len(attrs)
    data = (record(7, pack("IIIIQ", 12, 1, 12, 1, 100)) +
            sample(7, 130, 0x1010, 2**53 + 1) + sample(8, 120, 0x4040, 0) +
            sample(7, 120, 0x1020, 5) + sample(7, 120, 0x1020, 7) +
            record(13, pack("Q", 17)))
    magic = b"PERFILE2" if endian == "<" else b"2ELIFREP"
    header = pack("8s12Q", magic, 104, attr_size + 16, attrs_at, len(attrs), data_at,
                  len(data), 0, 0, 0, 0, 0, 0)
    return header + ids + attrs + data


def hotspot_fixture(groups):
    tids = 20, 21, 22, 23
    data = bytearray()
    tick = 100
    for group in reversed(range(groups)):
        tid = tids[group % len(tids)]
        address = 0x1000 + group * 16
        for _ in range(group % 5 + 1):
            data.extend(struct.pack("<IHHQIIQQ", 9, 0, 40, address, tid, tid, tick, group % 7 + 1))
            tick += 10
    header = struct.pack("<8s12Q", b"PERFILE2", 104, 80, 112, 80, 192, len(data), 0, 0, 0, 0, 0, 0)
    layout = 1 | 2 | 4 | 256  # IP, TID, TIME, PERIOD.
    attrs = struct.pack("<IIQQQQQ", 1, 64, 0, 1, layout, 0, 0) + bytes(16) + struct.pack("<QQ", 104, 8)
    return header + struct.pack("<Q", 7) + attrs + data
