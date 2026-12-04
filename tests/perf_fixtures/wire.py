import struct


def trace_fixture(endian, system, formats, data_records, include_tid=False, callchains=False,
                  switch_printing=None, counter_value=None, event_systems=None, profile=False):
    def pack(fmt, *values):
        return struct.pack(endian + fmt, *values)

    def record(identifier, time, raw, identity=(0, 0), frames=(), ip=None):
        body = pack("Q", identifier)
        if ip is not None:
            body += pack("Q", ip)
        if include_tid:
            body += pack("II", *identity)
        body += pack("QII", time, 2, 0)
        if counter_value is not None:
            body += pack("Q", counter_value)
        if callchains:
            body += pack("Q" * (1 + len(frames)), len(frames), *frames)
        if ip is None:
            body += pack("I", len(raw)) + raw
        body += bytes((-len(body)) % 8)
        return pack("IHH", 9, 0, 8 + len(body)) + body

    def fmt(name, identifier, fields):
        text = f"name: {name}\nID: {identifier}\nformat:\n"
        text += "\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n"
        offset = 4
        for field in fields:
            decl, signed, *sizes = (f"int {field}", 1) if isinstance(field, str) else field
            size = sizes[0] if sizes else 4
            text += f"\tfield:{decl};\toffset:{offset};\tsize:{size};\tsigned:{signed};\n"
            offset += size
        if name == "sched_switch" and switch_printing is not None:
            text += f"print fmt: {switch_printing}\n"
        encoded = text.encode()
        return pack("Q", len(encoded)) + encoded

    systems = {}
    for i, (name, fields) in enumerate(formats):
        category = event_systems.get(name, system) if event_systems else system
        systems.setdefault(category, []).append(fmt(name, 101 + i, fields))
    metadata = (b"\x17\x08\x44tracing0.6\0" + pack("BBI", endian == ">", 8, 4096) +
                b"header_page\0" + pack("Q", 0) + b"header_event\0" + pack("QI", 0, 0) +
                pack("I", len(systems)) +
                b"".join(name.encode() + b"\0" + pack("I", len(events)) + b"".join(events)
                         for name, events in systems.items()))
    attributes = len(formats) + int(profile)
    ids = b"".join(pack("Q", 7 + i) for i in range(attributes))
    attrs = b""
    for i in range(attributes):
        trace = i < len(formats)
        flags = (1 << 2) | (1 << 7) | (1 << 16) | ((1 << 10) if trace else 1)
        if include_tid:
            flags |= 1 << 1
        if callchains:
            flags |= 1 << 5
        if counter_value is not None:
            flags |= 1 << 4
        attrs += pack("IIQQQQQ", 2 if trace else 1, 64, 101 + i if trace else 0, 1, flags, 0, 0) + bytes(16)
        attrs += pack("QQ", 104 + i * 8, 8)
    data = data_records(record, pack)
    data_at = 104 + len(ids) + len(attrs)
    feature_at = data_at + len(data) + 16
    magic = b"PERFILE2" if endian == "<" else b"2ELIFREP"
    header = pack("8s12Q", magic, 104, 80, 104 + len(ids), len(attrs), data_at,
                  len(data), 0, 0, 2, 0, 0, 0)
    return header + ids + attrs + data + pack("QQ", feature_at, len(metadata)) + metadata
