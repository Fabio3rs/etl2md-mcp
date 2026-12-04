import struct


def counter_fixture(endian, grouped, members=2, truncated=False):
    def pack(fmt, *values):
        return struct.pack(endian + fmt, *values)

    layout = 1 | 2 | 4 | 16 | 32 | 256 | 65536  # IP, TID, TIME, READ, CHAIN, PERIOD, IDENTIFIER.
    read_format = 1 | 2 | 4 | 16 | (8 if grouped else 0)
    attrs = b"".join(pack("IIQQQQQ", 1, 64, i, 1, layout, read_format, 0) + bytes(16) +
                     pack("QQ", 104 + i * 8, 8) for i in range(2))
    if grouped:
        counts = pack("QQQ", 65536 if truncated else members, 300, 250)
        counts += b"".join(pack("QQQ", 2**53 + 1 + i, (7, 8)[i] if i < 2 else 900 + i, i + 3)
                           for i in range(members))
    else:
        counts = pack("QQQQQ", 2**53 + 1, 300, 250, 7, 3)
    data = pack("QQIIQQ", 7, 0x1234, 20, 21, 1000, 2) + counts + pack("QQQ", 2, 0x1234, 0x5678)
    record = pack("IHH", 9, 0, 8 + len(data)) + data
    magic = b"PERFILE2" if endian == "<" else b"2ELIFREP"
    return pack("8s12Q", magic, 104, 80, 120, len(attrs), 120 + len(attrs), len(record),
                0, 0, 0, 0, 0, 0) + pack("QQ", 7, 8) + attrs + record


def read_record_fixture(endian, grouped, trailer, ambiguous=False, extra=False):
    def pack(fmt, *values):
        return struct.pack(endian + fmt, *values)

    layout = 2 | 4 | 64  # TID, TIME, ID in the trailer.
    read_format = 1 | 2 | 4 | 16 | (8 if grouped else 0)
    mode = bytes((0, 0, 0x04 if endian == "<" else 0x20)) + bytes(5) if trailer else bytes(8)
    attrs = b"".join(pack("IIQQQQ", 1, 64, i, 1, layout, read_format ^ (1 if ambiguous and i else 0)) +
                     mode + bytes(16) + pack("QQ", 104 + i * 8, 8) for i in range(2))
    counts = (pack("QQQQQQQQQ", 2, 300, 250, 123, 7, 3, 456, 8, 4) if grouped
              else pack("QQQQQ", 456, 300, 250, 8, 4))
    footer = pack("IIQQ", 20, 21, 4000, 7 if grouped else 8) if trailer else b""
    data = pack("II", 20, 21) + counts + (bytes(8) if extra else b"") + footer
    record = pack("IHH", 8, 0, 8 + len(data)) + data
    magic = b"PERFILE2" if endian == "<" else b"2ELIFREP"
    return pack("8s12Q", magic, 104, 80, 120, len(attrs), 120 + len(attrs), len(record),
                0, 0, 0, 0, 0, 0) + pack("QQ", 7, 8) + attrs + record


def stat_fixture(endian, mixed=False, backwards=False, deltas=False,
                 first_delta=7, first_full=False, config=2, extra_cpu=None, enabled_delta=400):
    def pack(fmt, *values):
        return struct.pack(endian + fmt, *values)

    def record(kind, body):
        return pack("IHH", kind, 0, 8 + len(body)) + body

    # Single software attribute with a sample layout usable in a mixed file.
    attrs = pack("IIQQQQQ", 1, 64, config, 1, 1 | 2 | 4 | 256, 0, 0) + bytes(16) + pack("QQ", 104, 8)
    counters = (record(73, pack("QQ16s", 1, 42, b"worker")) +
                record(75, pack("QQQQQQQ", 3, 0, 1, 1, 250, 2, 1)) +
                record(76, pack("QIIQQQ", 7, 3, 0, 4, 200, 190)) +
                record(77, pack("QQ", 0, 250_000_000)) +
                record(76, pack("QIIQQQ", 7, 0xffffffff, 0, 2**53+1, 400, 380)) +
                record(77, pack("QQ", 1, 125_000_000 if backwards else 500_000_000)) +
                record(76, pack("QIIQQQ", 7, 4, 99, 91, 500, 490)))
    if deltas:
        rounds = (
            ((3, 2**53+1, 1000, 900),),
            ((3, 2**53+1+first_delta, 1000 + enabled_delta, 900 + (enabled_delta if first_full else 200)),),
            ((3, 4, 10, 8),),  # Reset.
            ((3, 9, 110, 88),),
            ((3, 10, 120, 100), (3, 12, 130, 110)),  # Ambiguous pair.
            ((3, 20, 240, 140),),
            ((4, 2, 400, 200),),  # Another CPU.
            ((3, 25, 440, 220),),
            ((3, 25, 450, 220),),  # Known zero delta.
        )
        counters = record(73, pack("QQ16s", 1, 42, b"worker"))
        for number, readings in enumerate(rounds, 1):
            if extra_cpu is not None and number <= 2:
                readings += ((extra_cpu, number * 100, number * 500, number * 500),)
            counters += b"".join(record(76, pack("QIIQQQ", 7, cpu, 0, value, enabled, running))
                                 for cpu,value,enabled,running in readings)
            counters += record(77, pack("QQ", 0, number*1000))
        counters += record(76, pack("QIIQQQ", 7, 3, 0, 31, 500, 225))  # Unclosed.
    if mixed:
        counters += record(9, pack("QIIQQ", 0x1234, 42, 42, 50_000_000_000, 2))
    magic = b"PERFILE2" if endian == "<" else b"2ELIFREP"
    header = pack("8s12Q", magic, 104, 80, 112, len(attrs), 192, len(counters), 0, 0, 0, 0, 0, 0)
    return header + pack("Q", 7) + attrs + counters
